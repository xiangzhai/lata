#!/usr/bin/env python3
"""Smoke gate for real AArch64 Linux applications under LATA.

This is intentionally separate from ``make check-tcg``: it needs the external
codex/claude binaries and an AArch64 sysroot.  The script skips cleanly when
they are unavailable; set LATA_APP_GATE_REQUIRE=1 in CI to turn a skip into a
failure.

The codex check drives the TUI through a pty (including the terminal queries
the TUI waits for), submits a short prompt and verifies that the event loop
processes it.  That catches both the fork/start_exclusive deadlock and the TU
overlap child crash, without depending on a particular model response.
"""

import argparse
import copy
import fcntl
import json
import os
import pty
import re
import resource
import select
import signal
import struct
import subprocess
import sys
import tempfile
import termios
import time
import shutil


REPO_ROOT = os.path.dirname(os.path.dirname(os.path.dirname(
    os.path.abspath(__file__))))
DEFAULT_SYSROOT = "/usr/gnemul/lata-aarch64"


def expand(path):
    return os.path.abspath(os.path.expanduser(path))


def skip(msg):
    print("SKIP: " + msg)
    return 0 if os.environ.get("LATA_APP_GATE_REQUIRE") != "1" else 1


def check_binfmt_packaging():
    """Guard the packaged handler's argv[0] preservation.

    codex re-executes itself through the codex-linux-sandbox symlink and
    dispatches on argv[0].  binfmt_misc without the P flag drops the original
    argv[0], so the helper starts as the normal codex CLI and every sandboxed
    shell command fails.  Keep the packaged entry on POCF.
    """
    path = os.path.join(REPO_ROOT, "latabuild", "lata-opt.sh")
    try:
        with open(path, encoding="utf-8") as f:
            lines = f.readlines()
    except OSError as exc:
        print("FAIL: cannot read %s: %s" % (path, exc))
        return 1

    def find_entry(prefix):
        for line in lines:
            line = line.strip()
            if line.startswith(prefix):
                return line
        return None

    entry = find_entry(":lata-aarch64:M::")
    if entry is None:
        print("FAIL: latabuild/lata-opt.sh has no aarch64 binfmt entry")
        return 1

    fields = entry.split(":")
    flags = fields[-1] if len(fields) >= 8 else ""
    if "P" not in flags:
        print("FAIL: packaged binfmt entry does not preserve argv[0]: %s" %
              entry)
        return 1

    darwin_entry = find_entry(":lata-darwin-aarch64:M::")
    if darwin_entry is None:
        print("FAIL: latabuild/lata-opt.sh has no Mach-O AArch64 binfmt entry")
        return 1
    fields = darwin_entry.split(":")
    flags = fields[-1] if len(fields) >= 8 else ""
    if "P" not in flags:
        print("FAIL: packaged Mach-O binfmt entry does not preserve "
              "argv[0]: %s" % darwin_entry)
        return 1
    if len(fields) < 8 or fields[6] != "/usr/bin/lata-darwin":
        print("FAIL: packaged Mach-O binfmt entry must use the standalone "
              "lata-darwin launcher: %s" % darwin_entry)
        return 1
    print("ok: binfmt packaging preserves argv[0] and uses lata-darwin")
    return 0


def check_default_ld_prefix(args):
    """Guard the built-in -L default used by binfmt_misc execution.

    Directly executing an AArch64 binary through binfmt_misc cannot pass
    -L, so the sysroot must already be the built-in interpreter prefix.
    """
    if not os.path.isfile(args.qemu):
        return skip("LATA qemu binary not found: %s" % args.qemu)
    try:
        proc = subprocess.run([args.qemu, "--help"], text=True,
                              stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=10)
    except (OSError, subprocess.TimeoutExpired) as exc:
        print("FAIL: cannot query %s: %s" % (args.qemu, exc))
        return 1
    m = re.search(r"QEMU_LD_PREFIX\s*=\s*(\S+)", proc.stdout)
    if not m or m.group(1) != DEFAULT_SYSROOT:
        print("FAIL: default QEMU_LD_PREFIX is %s, expected %s" %
              (m.group(1) if m else "<missing>", DEFAULT_SYSROOT))
        return 1
    print("ok: default -L prefix is %s" % DEFAULT_SYSROOT)
    return 0


def check_macho_dispatch(args):
    """A Mach-O target must go to the Darling launcher, not the ELF loader.

    This needs no Darling stage: pointing the launcher at a missing root makes
    it fail with its own diagnostic.  The regular ELF loader would instead
    reject the file as an invalid ELF image.

    Both invocation forms are checked.  A direct `lata-darwin <target>`
    spends argv[1] on the target, while binfmt_misc with the P flag preserves
    the original executable as argv[0] and puts the application arguments in
    argv[1..], so the launcher must look at argv[0] too.
    """
    if not os.path.isfile(args.lata_darwin):
        return skip("lata-darwin launcher not found: %s" % args.lata_darwin)

    fd, path = tempfile.mkstemp(prefix="lata-macho-")
    try:
        os.write(fd, b"\xcf\xfa\xed\xfe" + b"\0" * 12)
        os.close(fd)
        env = os.environ.copy()
        env["NBL_DARWIN_ROOT"] = "/nonexistent-lata-darwin-root"
        cases = [
            ("direct", [args.lata_darwin, path], None),
            ("binfmt", [path, "--no-daemon"], args.lata_darwin),
        ]
        for label, argv, executable in cases:
            proc = subprocess.run(argv, executable=executable,
                                  stdout=subprocess.PIPE,
                                  stderr=subprocess.STDOUT, timeout=10,
                                  env=env)
            output = proc.stdout.decode("utf-8", "replace")
            if "cannot find a Darling root" not in output:
                print("FAIL: %s Mach-O target was not dispatched to "
                      "Darling: %s" % (label, output[-500:]))
                return 1
    except (OSError, subprocess.TimeoutExpired) as exc:
        print("FAIL: cannot test Mach-O dispatch: %s" % exc)
        return 1
    finally:
        try:
            os.close(fd)
        except OSError:
            pass
        os.unlink(path)

    print("ok: Mach-O dispatch uses the Darling launcher")
    return 0


def check_prereqs(args):
    if not os.path.isfile(args.qemu) or not os.access(args.qemu, os.X_OK):
        return skip("LATA qemu binary not found: %s" % args.qemu)
    if not os.path.isdir(args.sysroot):
        return skip("AArch64 sysroot not found: %s" % args.sysroot)
    if not os.path.isfile(args.codex) and \
       not os.path.isfile(args.claude) and \
       not os.path.isfile(args.codex_darwin):
        return skip("codex/claude binaries not found")
    return None


def aot_env_for(args, label, generate=False, stats=False):
    if not getattr(args, "aot", False):
        return None
    cache = os.path.join(args.aot_cache, label)
    os.makedirs(cache, exist_ok=True)
    env = os.environ.copy()
    env["LATA_AOT"] = "1"
    env["LATA_AOT_DIR"] = cache
    env["LATA_AOT_GENERATE"] = "1" if generate else "0"
    env["LATA_AOT_LOAD"] = "1"
    env["LATA_AOT_STATS"] = "1" if stats else "0"
    return env


def warm_aot_version(args, binary, label):
    """Populate an isolated AOT cache from a --version run."""
    env = aot_env_for(args, label, generate=True, stats=False)
    cmd = [args.qemu, "-L", args.sysroot, binary, "--version"]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=args.timeout,
                              env=env)
    except subprocess.TimeoutExpired:
        print("FAIL: AOT warm %s --version timed out" % label)
        return 1
    output = proc.stdout.decode("utf-8", "replace")
    if proc.returncode != 0:
        print("FAIL: AOT warm %s --version rc=%d: %s" %
              (label, proc.returncode, output[-500:]))
        return 1
    if "[LATA AOT] enabled" not in output:
        print("FAIL: AOT warm %s did not report enabled: %s" %
              (label, output[-500:]))
        return 1
    cache = os.path.join(args.aot_cache, label)
    if not any(name.endswith(".aot") for name in os.listdir(cache)):
        print("FAIL: AOT warm %s did not produce a cache file" % label)
        return 1
    print("ok: AOT warm %s --version" % label)
    return 0


def run_version(args, binary, label):
    if not os.path.isfile(binary):
        return skip("%s binary not found: %s" % (label, binary))

    env = aot_env_for(args, label, generate=False, stats=True)
    cmd = [args.qemu, "-L", args.sysroot, binary, "--version"]
    try:
        proc = subprocess.run(cmd, stdout=subprocess.PIPE,
                              stderr=subprocess.STDOUT, timeout=args.timeout,
                              env=env)
    except subprocess.TimeoutExpired:
        print("FAIL: %s --version timed out" % label)
        return 1
    output = proc.stdout.decode("utf-8", "replace")
    if proc.returncode != 0:
        print("FAIL: %s --version rc=%d: %s" %
              (label, proc.returncode, output[-500:]))
        return 1
    if env is not None:
        if "[LATA AOT] enabled" not in output:
            print("FAIL: AOT %s --version missing enabled message" % label)
            return 1
        if not re.search(r"loaded_units=[1-9][0-9]*", output) or \
           not re.search(r"loaded_tbs=[1-9][0-9]*", output):
            print("FAIL: AOT %s --version did not load cache: %s" %
                  (label, output[-500:]))
            return 1
        print("ok: AOT %s --version loaded cache" % label)
    print("ok: %s --version" % label)
    return 0


class PtyApp:
    def __init__(self, argv, cwd=None, env=None):
        self.pid, self.fd = pty.fork()
        if self.pid == 0:
            try:
                resource.setrlimit(resource.RLIMIT_CORE, (0, 0))
            except (ValueError, OSError):
                pass
            if cwd:
                os.chdir(cwd)
            if env is not None:
                os.environ.clear()
                os.environ.update(env)
            os.environ["TERM"] = "xterm-256color"
            os.execvp(argv[0], argv)
            os._exit(127)

        fcntl.ioctl(self.fd, termios.TIOCSWINSZ,
                    struct.pack("HHHH", 40, 120, 0, 0))
        self.buf = b""
        self.eof = False

    def poll(self, timeout):
        end = time.time() + timeout

        while time.time() < end:
            r, _, _ = select.select([self.fd], [], [], min(0.1, end - time.time()))
            if not r:
                continue
            try:
                data = os.read(self.fd, 65536)
            except OSError:
                self.eof = True
                return False
            if not data:
                self.eof = True
                return False
            self.buf += data
            self._answer_queries(data)
        return True

    def _answer_queries(self, data):
        replies = []
        if b"\x1b[>c" in data:
            replies.append(b"\x1b[>0;95;0c")
        elif b"\x1b[c" in data:
            replies.append(b"\x1b[?62;c")
        if b"\x1b[6n" in data:
            replies.append(b"\x1b[1;1R")
        if b"\x1b[?u" in data:
            replies.append(b"\x1b[?0u")
        if b"\x1b]10;?" in data:
            replies.append(b"\x1b]10;rgb:ffff/ffff/ffff\x1b\\")
        if b"\x1b]11;?" in data:
            replies.append(b"\x1b]11;rgb:0000/0000/0000\x1b\\")
        for reply in replies:
            try:
                os.write(self.fd, reply)
            except OSError:
                pass

    def wait_for(self, patterns, timeout):
        rx = re.compile(b"|".join(patterns))
        end = time.time() + timeout
        while time.time() < end:
            if rx.search(self.buf):
                return True
            if not self.poll(min(0.5, end - time.time())):
                return False
        return bool(rx.search(self.buf))

    def send(self, data):
        try:
            os.write(self.fd, data)
        except OSError:
            pass

    def alive(self):
        pid, _ = os.waitpid(self.pid, os.WNOHANG)
        return pid == 0

    def close(self):
        try:
            os.kill(self.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            os.waitpid(self.pid, 0)
        except OSError:
            pass
        try:
            os.close(self.fd)
        except OSError:
            pass


def plain(text):
    text = re.sub(rb"\x1b\[[0-9;?<>]*[a-zA-Z]", b"", text)
    text = re.sub(rb"\x1b\][^\x07\x1b]*(\x07|\x1b\\)", b"", text)
    return text.decode("utf-8", "replace")


def run_codex_tui(args):
    if not os.path.isfile(args.codex):
        return skip("codex binary not found: %s" % args.codex)

    argv = [args.qemu, "-L", args.sysroot, args.codex, "--no-daemon"]
    env = aot_env_for(args, "codex", generate=False, stats=False)
    app = PtyApp(argv, cwd=REPO_ROOT, env=env)
    try:
        ready = app.wait_for(
            [rb"state=idle:app=codex", rb"Ask Codex to do anything"],
            args.startup_timeout)
        if not ready or not app.alive():
            print("FAIL: codex TUI did not reach idle: %s" %
                  plain(app.buf)[-500:])
            return 1

        if getattr(args, "aot", False):
            # AOT TUI smoke must not depend on a model reply or keybinding
            # timing.  Version checks above already assert cache hits; here
            # verify the TUI stays alive with AOT enabled through startup.
            app.poll(1.0)
            if not app.alive():
                print("FAIL: codex AOT TUI exited during startup: %s" %
                      plain(app.buf)[-500:])
                return 1
            if "[LATA AOT] enabled" not in plain(app.buf):
                print("FAIL: codex AOT TUI missing enabled message: %s" %
                      plain(app.buf)[-500:])
                return 1
            print("ok: codex AOT interactive startup")
            return 0

        # Let the final screen settle before submitting.
        app.poll(2.0)
        app.buf = b""
        # Type first and submit later.  Writing "hi\r" in one go makes the
        # TUI coalesce the carriage return into the text event, so the prompt
        # stays in the composer and nothing is ever sent.  The old gate then
        # matched the echoed "hi" and passed without a reply.
        app.send(b"hi")
        app.poll(1.0)
        app.send(b"\r")
        submitted = app.wait_for(
            [rb"state=working:app=codex", rb"Worked for", rb"Hi!",
             rb"error", rb"Error"], min(3.0, args.input_timeout))
        if not submitted:
            # A startup overlay can consume the first Return; a human
            # would simply press it again.
            app.send(b"\r")
            submitted = app.wait_for(
                [rb"state=working:app=codex", rb"Worked for", rb"Hi!",
                 rb"error", rb"Error"], args.input_timeout)
        if not submitted:
            print("FAIL: codex TUI did not submit input: %s" %
                  plain(app.buf)[-500:])
            return 1
        completed = app.wait_for(
            [rb"Worked for", rb"Hi!", rb"error", rb"Error"],
            args.input_timeout)
        if not completed:
            print("FAIL: codex TUI did not produce a reply: %s" %
                  plain(app.buf)[-500:])
            return 1
        if not app.alive():
            print("FAIL: codex TUI exited while processing input")
            return 1
        print("ok: codex interactive input and reply")
        return 0
    finally:
        app.close()


def read_server_pid(prefix):
    try:
        with open(os.path.join(prefix, ".lata-darwin-server.pid"),
                  encoding="utf-8") as f:
            return int(f.read().strip())
    except (OSError, ValueError):
        return None


def pid_alive(pid):
    if not pid:
        return False
    try:
        os.kill(pid, 0)
        return True
    except OSError:
        return False


def run_darwin_version(args):
    if not os.path.isfile(args.lata_darwin):
        return skip("lata-darwin launcher not found: %s" % args.lata_darwin)
    if not os.path.isfile(args.codex_darwin):
        return skip("Darwin codex binary not found: %s" % args.codex_darwin)

    prefix = tempfile.mkdtemp(prefix="lata-darwin-gate-")
    env = os.environ.copy()
    env["NBL_DARWIN_PREFIX"] = prefix
    if args.darling_root:
        env["NBL_DARWIN_ROOT"] = args.darling_root
    extra_libs = os.environ.get("LATA_DARWIN_LD_LIBRARY_PATH")
    if extra_libs:
        old_path = env.get("LD_LIBRARY_PATH", "")
        env["LD_LIBRARY_PATH"] = extra_libs + (":" + old_path if old_path else "")

    cmd = [args.lata_darwin, args.codex_darwin, "--version"]
    stale = None
    try:
        first = subprocess.run(cmd, stdout=subprocess.PIPE,
                               stderr=subprocess.STDOUT, timeout=args.timeout,
                               env=env)
        first_pid = read_server_pid(prefix)
        second = subprocess.run(cmd, stdout=subprocess.PIPE,
                                stderr=subprocess.STDOUT, timeout=args.timeout,
                                env=env)
        second_pid = read_server_pid(prefix)
        # The second run must replace the first session's darlingserver.
        # /proc/<pid>/cmdline is NUL-separated, so a naive strstr() over it
        # misses the server and leaves the old process behind.
        if first_pid and first_pid != second_pid:
            for _ in range(20):
                if not pid_alive(first_pid):
                    break
                time.sleep(0.1)
            if pid_alive(first_pid):
                stale = first_pid
    except subprocess.TimeoutExpired:
        print("FAIL: Darwin codex --version timed out")
        return 1
    finally:
        for pid in (read_server_pid(prefix), stale):
            if pid:
                try:
                    os.kill(pid, signal.SIGTERM)
                except OSError:
                    pass
        shutil.rmtree(prefix, ignore_errors=True)

    for label, proc in (("first", first), ("second", second)):
        output = proc.stdout.decode("utf-8", "replace")
        if "Cannot load lib" in output:
            return skip("Darwin runtime dependency missing: %s" %
                        output.strip().splitlines()[-1])
        if proc.returncode != 0 or "codex-cli" not in output:
            print("FAIL: Darwin codex --version (%s) rc=%d: %s" %
                  (label, proc.returncode, output[-500:]))
            return 1
    if stale:
        print("FAIL: stale darlingserver %d survived a new run" % stale)
        return 1
    print("ok: Darwin codex --version (stale server replaced)")
    return 0


def run_darwin_tui(args):
    if not os.path.isfile(args.lata_darwin):
        return skip("lata-darwin launcher not found: %s" % args.lata_darwin)
    if not os.path.isfile(args.codex_darwin):
        return skip("Darwin codex binary not found: %s" % args.codex_darwin)

    prefix = tempfile.mkdtemp(prefix="lata-darwin-tui-")
    env = os.environ.copy()
    env["NBL_DARWIN_PREFIX"] = prefix
    if args.darling_root:
        env["NBL_DARWIN_ROOT"] = args.darling_root

    app = PtyApp([args.lata_darwin, args.codex_darwin, "--no-daemon"],
                 cwd=REPO_ROOT, env=env)
    try:
        ready = app.wait_for(
            [rb"Ask Codex", rb"Trust this folder", rb"state=idle"],
            args.startup_timeout)
        if not ready or not app.alive():
            print("FAIL: Darwin codex TUI did not become ready: %s" %
                  plain(app.buf)[-500:])
            return 1
        noise = [b"NSForwardSignatureError", b"Stub called:", b"mldr:",
                 b"assertion failed", b"alloc ftemp"]
        if any(marker in app.buf for marker in noise):
            print("FAIL: Darwin codex TUI output contains runtime logging")
            return 1
        before = len(app.buf)
        app.send(b"hi\r")
        app.poll(3.0)
        if len(app.buf) <= before:
            print("FAIL: Darwin codex TUI did not accept input")
            return 1
        if b"Trust this folder" in app.buf:
            before = len(app.buf)
            app.send(b"\r")
            app.poll(5.0)
            if not app.alive():
                print("FAIL: Darwin codex TUI crashed after folder trust: %s" %
                      plain(app.buf)[-800:])
                return 1
            if len(app.buf) <= before:
                print("FAIL: Darwin codex TUI ignored folder trust")
                return 1
        print("ok: Darwin codex interactive input")
        return 0
    finally:
        app.close()
        pid_path = os.path.join(prefix, ".lata-darwin-server.pid")
        try:
            with open(pid_path, encoding="utf-8") as f:
                pid = int(f.read().strip())
            os.kill(pid, signal.SIGTERM)
        except (OSError, ValueError):
            pass
        shutil.rmtree(prefix, ignore_errors=True)


UNSET = object()


def read_claude_config():
    path = os.path.expanduser("~/.claude.json")
    try:
        with open(path, encoding="utf-8") as f:
            return path, json.load(f)
    except (OSError, ValueError):
        return path, None


def write_claude_config(path, data):
    if data is None:
        return
    try:
        with open(path, "w", encoding="utf-8") as f:
            json.dump(data, f, separators=(",", ":"))
    except OSError:
        pass


def run_claude_tui(args):
    if not os.path.isfile(args.claude):
        return skip("claude binary not found: %s" % args.claude)

    # The fullscreen renderer is the path that loads the native module and
    # exercises BLR/RET with PSTATE.BTYPE set.  After an earlier startup
    # failure claude records boot strikes and silently uses the classic
    # renderer, which hides that regression.  Force a fullscreen attempt and
    # restore the user's state afterwards.
    cfg_path, cfg = read_claude_config()
    saved = {}
    if cfg is not None:
        for key in ("fullscreenBootStrikes", "fullscreenBootPending"):
            if key in cfg:
                saved[key] = copy.deepcopy(cfg[key])
            else:
                saved[key] = UNSET
        strikes = cfg.get("fullscreenBootStrikes")
        strikes = dict(strikes) if isinstance(strikes, dict) else {}
        strikes["count"] = 0
        cfg["fullscreenBootStrikes"] = strikes
        cfg.pop("fullscreenBootPending", None)
        write_claude_config(cfg_path, cfg)

    argv = [args.qemu, "-L", args.sysroot, args.claude]
    env = aot_env_for(args, "claude", generate=False, stats=False)
    app = PtyApp(argv, cwd=REPO_ROOT, env=env)
    try:
        # Claude's TUI varies with auth/config.  A configured terminal must
        # at least start and keep running; immediate crashes are caught.
        app.poll(args.startup_timeout)
        if app.eof or not app.alive():
            print("FAIL: claude TUI exited during startup: %s" %
                  plain(app.buf)[-500:])
            return 1
        if not app.buf:
            print("FAIL: claude TUI produced no output")
            return 1
        print("ok: claude interactive startup")
        return 0
    finally:
        app.close()
        if cfg is not None:
            for key, value in saved.items():
                if value is UNSET:
                    cfg.pop(key, None)
                else:
                    cfg[key] = value
            write_claude_config(cfg_path, cfg)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--qemu", default="lata-aarch64")
    parser.add_argument("--lata-darwin",
                        default=os.path.join(REPO_ROOT, "build_aarch64",
                                             "tools", "lata-darwin"))
    parser.add_argument("--sysroot", default=DEFAULT_SYSROOT)
    parser.add_argument("--codex",
                        default="~/codex-aarch64-unknown-linux-musl")
    parser.add_argument("--claude", default="/usr/gnemul/lata-aarch64/bin/claude")
    parser.add_argument("--codex-darwin",
                        default="~/codex-aarch64-apple-darwin")
    parser.add_argument("--darling-root", default="")
    parser.add_argument("--timeout", type=float, default=60.0)
    parser.add_argument("--startup-timeout", type=float, default=45.0)
    parser.add_argument("--input-timeout", type=float, default=30.0)
    parser.add_argument("--no-codex", action="store_true")
    parser.add_argument("--no-claude", action="store_true")
    parser.add_argument("--aot", action="store_true",
                        help="warm/verify LATA AOT caches for codex/claude")
    args = parser.parse_args()

    args.qemu = expand(args.qemu)
    args.lata_darwin = expand(args.lata_darwin)
    args.sysroot = expand(args.sysroot)
    args.codex = expand(args.codex)
    args.claude = expand(args.claude)
    args.codex_darwin = expand(args.codex_darwin)

    rc = check_binfmt_packaging()
    if rc != 0:
        return rc

    rc = check_default_ld_prefix(args)
    if rc != 0:
        return rc

    rc = check_macho_dispatch(args)
    if rc != 0:
        return rc

    rc = check_prereqs(args)
    if rc is not None:
        return rc

    args.aot_cache = None
    if args.aot:
        args.aot_cache = tempfile.mkdtemp(prefix="lata-aot-gate-")
    try:
        rc = 0
        if args.aot and not args.no_codex and os.path.isfile(args.codex):
            rc |= warm_aot_version(args, args.codex, "codex")
        if args.aot and rc == 0 and not args.no_claude and \
                os.path.isfile(args.claude):
            rc |= warm_aot_version(args, args.claude, "claude")
        if not args.no_codex and rc == 0:
            rc |= run_version(args, args.codex, "codex")
            if rc == 0:
                rc |= run_codex_tui(args)
        if not args.no_claude and rc == 0:
            rc |= run_version(args, args.claude, "claude")
            rc |= run_claude_tui(args)
        if rc == 0:
            rc |= run_darwin_version(args)
        if rc == 0:
            rc |= run_darwin_tui(args)
        return 0 if rc == 0 else 1
    finally:
        if args.aot_cache:
            shutil.rmtree(args.aot_cache, ignore_errors=True)


if __name__ == "__main__":
    sys.exit(main())
