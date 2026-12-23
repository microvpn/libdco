project('libdco', 'c',
  version         : '0.1.0',
  license         : 'MPL-2.0',
  default_options : [
    'c_std=c11',
    'warning_level=2',
    'b_ndebug=if-release',
  ])

cc = meson.get_compiler('c')
is_windows = host_machine.system() == 'windows'
is_darwin  = host_machine.system() == 'darwin'

inc = include_directories('include', 'src')

if is_windows
    # Windows, with MSVC or mingw-w64: two backends, each a static library
    # whose public names are renamed after libdco.def; src/front_win.c picks
    # one per process (LIBDCO_BACKEND).  ovpn-dco-win does the data plane in
    # the driver; udco does it here, over the driver's packet mode, with
    # libcrypto.  src/win/ovpn-dco.h is the driver's uapi header (MIT, see
    # src/win/COPYRIGHT.MIT).  src/win/libdco.def lists the exports: MSVC
    # exports nothing unmarked.
    c_args   = ['-D_WIN32_WINNT=0x0A00', '-DWIN32_LEAN_AND_MEAN']
    deps     = [cc.find_library('ws2_32'), cc.find_library('setupapi'),
                cc.find_library('cfgmgr32'), cc.find_library('iphlpapi'),
                dependency('libcrypto')]

    dwin_args = []
    uw_args   = ['-DLIBDCO_USERSPACE_ONLY', '-D_CRT_SECURE_NO_WARNINGS']
    foreach l : import('fs').read('src/win/libdco.def').split('\n')
        f = l.strip()
        if f.startswith('ldco_')
            dwin_args += '-D@0@=dwin_@0@'.format(f)
            uw_args   += '-D@0@=uw_@0@'.format(f)
        endif
    endforeach

    dwin = static_library('dco-win',
      sources             : ['src/dco_win.c'],
      include_directories : inc,
      c_args              : c_args + dwin_args,
      dependencies        : deps)
    udco = static_library('dco-udco',
      sources             : ['src/udco.c', 'src/socket.c', 'src/wire.c',
                             'src/dco_userspace_only.c', 'src/udco_udp.c',
                             'src/udco_udp_win.c',
                             'src/udco_win.c', 'src/socket_win.c',
                             'src/udco_tun_win.c'],
      include_directories : inc,
      c_args              : c_args + uw_args,
      dependencies        : deps)

    sources  = ['src/front_win.c']
    lib_args = {'vs_module_defs' : 'src/win/libdco.def',
                'link_with'      : [dwin, udco]}
else
    # crypto for the userspace data plane (udco.c)
    c_args = []
    crypto_deps = [dependency('libcrypto')]

    # each platform's halves of socket.c, udco.c and udco_udp.c
    os = is_darwin ? 'darwin' : 'linux'
    if os == 'linux' and host_machine.system() != 'linux'
        error('libdco builds for Linux, Darwin and Windows only')
    endif
    sources = ['src/udco.c', 'src/socket.c', 'src/wire.c', 'src/udco_udp.c',
               'src/udco_pktio.c', 'src/udco_udp_@0@.c'.format(os),
               'src/udco_@0@.c'.format(os), 'src/socket_@0@.c'.format(os)]
    # the packet interface takes packets from another thread
    deps    = crypto_deps + [dependency('threads')]
    if os == 'linux'
        sources += ['src/udco_tun_linux.c']
    endif
    # only Linux has the ovpn kernel module
    if get_option('userspace_only') or is_darwin
        # udco alone: neither the kernel backend nor libnl
        sources += ['src/dco_userspace_only.c']
        c_args  += ['-DLIBDCO_USERSPACE_ONLY']
    else
        sources += ['src/dco.c']
        deps    += [dependency('libnl-3.0',      required : true),
                    dependency('libnl-genl-3.0', required : true)]
    endif
    # export the API only, not socket.c's or udco's internals
    if is_darwin
        lib_args = {'link_args'    : ['-Wl,-exported_symbols_list,' +
                                      meson.current_source_dir() / 'src/libdco.exp'],
                    'link_depends' : 'src/libdco.exp'}
    else
        lib_args = {'link_args'    : ['-Wl,--version-script=' +
                                      meson.current_source_dir() / 'src/libdco.map'],
                    'link_depends' : 'src/libdco.map'}
    endif
endif

libdco = library('dco',
  sources             : sources,
  include_directories : inc,
  c_args              : c_args,
  dependencies        : deps,
  version             : meson.project_version(),
  soversion           : '0',
  install             : true,
  kwargs              : lib_args)

install_headers('include/libdco.h')

pkg = import('pkgconfig')
pkg.generate(libdco,
  name        : 'libdco',
  filebase    : 'libdco',
  description : 'OpenVPN-compatible data channel offload: Linux ovpn, userspace or ovpn-dco-win',
  version     : meson.project_version())

# Unit tests: `meson test -C build`.  They run the userspace backend without a
# tun device, so they need no privileges.
# On Windows the smoke test needs the ovpn-dco-win driver and skips without it.
if is_windows
    test_win = executable('test-win',
      sources             : ['tests/test_win.c'],
      include_directories : inc,
      c_args              : c_args,
      link_with           : libdco,
      dependencies        : deps,
      build_by_default    : false)
    test('win', test_win, timeout : 60)
    test_udco_tun = executable('test-udco-tun',
      sources             : ['tests/test_udco_tun.c'],
      include_directories : inc,
      c_args              : c_args,
      build_by_default    : false)
    test('udco-tun', test_udco_tun)
    test_udco_udp = executable('test-udco-udp',
      sources             : ['tests/test_udco_udp.c', 'src/udco_udp.c',
                             'src/udco_udp_win.c'],
      include_directories : inc,
      c_args              : c_args + ['-D_CRT_SECURE_NO_WARNINGS'],
      dependencies        : deps,
      build_by_default    : false)
    test('udco-udp', test_udco_udp)
    test_udco_tcp = executable('test-udco-tcp',
      sources             : ['tests/test_udco_tcp.c'],
      include_directories : inc,
      c_args              : c_args + ['-D_CRT_SECURE_NO_WARNINGS'],
      link_with           : libdco,
      dependencies        : deps,
      build_by_default    : false)
    test('udco-tcp', test_udco_tcp, env : ['LIBDCO_BACKEND=userspace'])
else
    test_sockets = executable('test-sockets',
      sources             : ['tests/test_sockets.c'],
      include_directories : inc,
      link_with           : libdco,
      build_by_default    : false)
    test('sockets', test_sockets, timeout : 60)
    test_routes = executable('test-routes',
      sources             : ['tests/test_routes.c'],
      include_directories : inc,
      link_with           : libdco,
      build_by_default    : false)
    test('routes', test_routes, timeout : 60)
    test_udco_udp = executable('test-udco-udp',
      sources             : ['tests/test_udco_udp.c', 'src/udco_udp.c',
                             'src/udco_udp_@0@.c'.format(os)],
      include_directories : inc,
      build_by_default    : false)
    test('udco-udp', test_udco_udp)
    test_packet_io = executable('test-packet-io',
      sources             : ['tests/test_packet_io.c'],
      include_directories : inc,
      link_with           : libdco,
      dependencies        : [dependency('threads')],
      build_by_default    : false)
    test('packet-io', test_packet_io, timeout : 60)
    test_snat = executable('test-snat',
      sources             : ['tests/test_snat.c'],
      include_directories : inc,
      link_with           : libdco,
      build_by_default    : false)
    test('snat', test_snat, timeout : 60)
    if os == 'linux'
        test_tun_linux = executable('test-udco-tun-linux',
          sources             : ['tests/test_udco_tun_linux.c',
                                 'src/udco_tun_linux.c'],
          include_directories : inc,
          build_by_default    : false)
        test('udco-tun-linux', test_tun_linux, timeout : 60)
        # they include some of udco's files, and the kernel backend is not in them
        offload_args = {
          'include_directories' : inc,
          'c_args'              : ['-DLIBDCO_USERSPACE_ONLY'],
          'dependencies'        : crypto_deps + [dependency('threads')],
          'build_by_default'    : false}
        offload_sources = files('src/socket.c', 'src/wire.c',
                                'src/udco_udp.c', 'src/udco_pktio.c',
                                'src/udco_udp_linux.c', 'src/socket_linux.c',
                                'src/dco_userspace_only.c')
        test_offload = executable('test-udco-offload',
          ['tests/test_udco_offload.c', 'src/udco_tun_linux.c',
           offload_sources],
          kwargs : offload_args)
        test('udco-offload', test_offload, timeout : 60)
        # needs a tun, in network namespaces of its own: skipped without,
        # but for LDCO_NEED_TUN=1
        test_tun_open = executable('test-udco-tun-open',
          ['tests/test_udco_tun_open.c', 'src/udco.c', offload_sources],
          kwargs : offload_args)
        test('udco-tun-open', test_tun_open, timeout : 60)
    endif
    # examples/: built and tested, not installed
    wire_examples = static_library('wire-examples',
      sources             : ['examples/wire_xor.c', 'examples/wire_pad.c',
                             'examples/wire_relay.c'],
      include_directories : inc)
    test_wire = executable('test-wire',
      sources             : ['tests/test_wire.c'],
      include_directories : [inc, include_directories('examples')],
      link_with           : [libdco, wire_examples],
      build_by_default    : false)
    test('wire', test_wire, timeout : 60)
endif

# Static analysis: `meson compile -C build cppcheck`.  It checks what this
# build compiles, with its flags, from the compile database.
cppcheck = find_program('cppcheck', required : false)
# It reads the top-level build's compile database, so not as a subproject.
if cppcheck.found() and not meson.is_subproject()
  # The compile database carries no macro the compiler predefines; without
  # the host's, cppcheck would check the other platforms' halves instead.
  if is_windows
    cppcheck_args = ['-D_WIN32']
    if cc.get_id() != 'msvc'
      cppcheck_args += ['-D__MINGW32__']
    endif
  elif is_darwin
    cppcheck_args = ['-D__APPLE__']
  else
    cppcheck_args = ['-D__linux__']
  endif
  # The dependencies' headers are not ours to fix.  Only the finding they
  # have is suppressed there: an error in a header stops the analysis of
  # every file that includes it, and has to show.  The pattern ends in a
  # dot for cppcheck not to read a drive letter's colon as the one before a
  # line number.
  dep_incdirs = []
  foreach d : deps
    if d.type_name() == 'pkgconfig'
      incdir = d.get_variable(pkgconfig : 'includedir', default_value : '')
      if incdir != '' and incdir not in dep_incdirs
        dep_incdirs   += incdir
        cppcheck_args += ['--suppress=constParameterPointer:' + incdir / '**.h']
      endif
    endif
  endforeach
  run_target('cppcheck',
    command : [cppcheck,
               '--project=' + meson.project_build_root() / 'compile_commands.json',
               '--enable=warning,style,performance,portability',
               '--inline-suppr',
               '--suppress=missingIncludeSystem',
               '--error-exitcode=1',
               '--quiet'] + cppcheck_args)
elif not cppcheck.found()
  message('cppcheck not found: no cppcheck target')
endif

# Optional: a minimal example / smoke-test binary (not installed)
if get_option('examples')
  executable('dco-version',
    sources             : ['examples/dco_version.c'],
    include_directories : inc,
    link_with           : libdco,
    dependencies        : deps)
endif
