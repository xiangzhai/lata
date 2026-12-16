/*
 * AOT multithreaded lookup/fork regression test.
 *
 * Multiple threads concurrently enter shared code on the first execution
 * after AOT load, forcing concurrent lookups for the same cached units.
 * A forked child then executes the same code again; it must inherit the AOT
 * mapping safely without trying to regenerate caches.
 */
#define _GNU_SOURCE
#include <pthread.h>
#include <stdatomic.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <sys/wait.h>
#include <unistd.h>

#define NTHREADS 4
#define NITERS 2500

static _Atomic int start_flag;
static _Atomic int failures;
static _Atomic uint64_t total;

__attribute__((noinline)) static uint64_t helper0(uint64_t x, uint64_t y)
{
    uint64_t v = x ^ y;
    for (int i = 0; i < 8; i++) {
        v = (v * 33) + (uint64_t)i + (x >> (i & 7));
    }
    return v;
}

__attribute__((noinline)) static uint64_t helper1(uint64_t x, uint64_t y)
{
    uint64_t v = x + y;
    for (int i = 0; i < 8; i++) {
        if ((v & 3) == (uint64_t)(i & 3)) {
            v += (x & 0xffff) ^ (y << 2);
        } else {
            v ^= v >> 7;
        }
    }
    return v;
}

__attribute__((noinline)) static uint64_t helper2(uint64_t x, uint64_t y)
{
    uint64_t v = 0;
    for (int i = 0; i < 8; i++) {
        switch ((x + (uint64_t)i) & 3) {
        case 0: v += y + 11; break;
        case 1: v ^= x + 7; break;
        case 2: v -= y * 3; break;
        default: v = (v << 5) | (v >> 59); break;
        }
        x = x * 5 + 1;
    }
    return v;
}

__attribute__((noinline)) static uint64_t workload(uint64_t id, uint64_t i)
{
    uint64_t x = (id << 32) ^ (i * 0x9e3779b97f4a7c15ULL);
    uint64_t y = (i << 17) ^ (id + 0x12345678ULL);
    uint64_t v = helper0(x, y);

    if ((i & 1) == 0) {
        v ^= helper1(v, y);
    } else {
        v += helper2(x, v);
    }
    return v;
}

static uint64_t thread_result(uint64_t id)
{
    uint64_t acc = 0;

    for (uint64_t i = 0; i < NITERS; i++) {
        acc ^= workload(id, i);
    }
    return acc;
}

static void *worker(void *arg)
{
    uint64_t id = (uintptr_t)arg;
    uint64_t expected = thread_result(id);
    uint64_t again = thread_result(id);

    while (!atomic_load_explicit(&start_flag, memory_order_acquire)) {
        __asm__ __volatile__("" ::: "memory");
    }
    if (expected != again || expected == 0) {
        atomic_fetch_add(&failures, 1);
    }
    atomic_fetch_add(&total, expected);
    return NULL;
}

static int child_run(void)
{
    uint64_t v = thread_result(17);

    return v == 0;
}

int main(void)
{
    pthread_t threads[NTHREADS];
    pid_t pid;
    int status;

    atomic_store(&start_flag, 0);
    atomic_store(&failures, 0);
    atomic_store(&total, 0);

    for (uintptr_t i = 0; i < NTHREADS; i++) {
        if (pthread_create(&threads[i], NULL, worker, (void *)i) != 0) {
            perror("pthread_create");
            return 2;
        }
    }
    atomic_store_explicit(&start_flag, 1, memory_order_release);
    for (int i = 0; i < NTHREADS; i++) {
        if (pthread_join(threads[i], NULL) != 0) {
            perror("pthread_join");
            return 2;
        }
    }
    if (atomic_load(&failures) != 0) {
        printf("FAIL: thread mismatch failures=%d\n",
               atomic_load(&failures));
        return 1;
    }

    pid = fork();
    if (pid < 0) {
        perror("fork");
        return 2;
    }
    if (pid == 0) {
        _exit(child_run());
    }
    if (waitpid(pid, &status, 0) != pid ||
        !WIFEXITED(status) || WEXITSTATUS(status) != 0) {
        printf("FAIL: forked child status=%d\n", status);
        return 1;
    }
    printf("lata-aot-concurrency: all tests passed\n");
    return 0;
}
