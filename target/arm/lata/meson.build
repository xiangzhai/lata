arm_ss.add(files(
  'lata.c',
  'lata-debug.c',
  'lata-options.c',
  'mem.c',
))
subdir('ir1')
subdir('ir2')
subdir('optimization')
subdir('translator')

arm_ss.add(when: 'CONFIG_LATA', if_true: files('aot.c'))
