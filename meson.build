# meson.build for the buildroot android-adb / android-adbd packages.
#
# Builds the adb client (ADB_HOST=1) and the adbd daemon (ADB_HOST=0)
# from the platform-tools 34.0.5 tree, bundling the in-tree Android
# libraries (libbase, liblog, libcutils, libziparchive, libcrypto_utils
# and the adb crypto/tls/pairing modules) statically into the binaries.

project(
  'adb',
  ['c', 'cpp'],
  version : '34.0.5',
  meson_version : '>=0.50.0',
  default_options : [
    'cpp_std=gnu++2a',
    'c_std=gnu11',
    'default_library=static',
    'warning_level=1',
    'optimization=2',
  ],
)

cc = meson.get_compiler('c')
cxx = meson.get_compiler('cpp')

no_ssl = get_option('no_ssl')
with_compression = get_option('compression')
with_client = get_option('client')
with_daemon = get_option('daemon')

threads_dep = dependency('threads')

# The vendored spake2 code is word size sensitive
if target_machine.cpu_family() in ['aarch64', 'x86_64', 'riscv64', 'mips64', 'loongarch64', 'powerpc64', 's390x']
  spake2_word_size = 64
else
  spake2_word_size = 32
endif

common_c_args = ['-ffunction-sections', '-fdata-sections']
common_cpp_args = common_c_args + [
  '-D_GNU_SOURCE',
  '-DPLATFORM_TOOLS_VERSION="' + meson.project_version() + '"',
  '-DADB_VERSION="' + meson.project_version() + '"',
  '-DNDEBUG',
  '-Wno-narrowing',
  '-Wno-attributes',
  '-D_Nonnull=',
  '-D_Nullable=',
  '-fno-exceptions',
  '-fno-strict-aliasing',
]

link_args = ['-Wl,--gc-sections']

# In-tree Android libraries
libbase_src = files(
  'system/libbase/abi_compatibility.cpp',
  'system/libbase/chrono_utils.cpp',
  'system/libbase/cmsg.cpp',
  'system/libbase/file.cpp',
  'system/libbase/hex.cpp',
  'system/libbase/logging.cpp',
  'system/libbase/mapped_file.cpp',
  'system/libbase/parsebool.cpp',
  'system/libbase/parsenetaddress.cpp',
  'system/libbase/posix_strerror_r.cpp',
  'system/libbase/process.cpp',
  'system/libbase/properties.cpp',
  'system/libbase/stringprintf.cpp',
  'system/libbase/strings.cpp',
  'system/libbase/threads.cpp',
  'system/libbase/errors_unix.cpp',
)

liblog_src = files(
  'system/logging/liblog/log_event_list.cpp',
  'system/logging/liblog/log_event_write.cpp',
  'system/logging/liblog/logger_name.cpp',
  'system/logging/liblog/logger_read.cpp',
  'system/logging/liblog/logger_write.cpp',
  'system/logging/liblog/logprint.cpp',
  'system/logging/liblog/properties.cpp',
  'system/logging/liblog/event_tag_map.cpp',
)

libcutils_src = files(
  'system/core/libcutils/sockets.cpp',
  'system/core/libcutils/socket_inaddr_any_server_unix.cpp',
  'system/core/libcutils/socket_local_client_unix.cpp',
  'system/core/libcutils/socket_local_server_unix.cpp',
  'system/core/libcutils/socket_network_client_unix.cpp',
  'system/core/libcutils/sockets_unix.cpp',
  'system/core/libcutils/fs.cpp',
  'system/core/libcutils/hashmap.cpp',
  'system/core/libcutils/multiuser.cpp',
  'system/core/libcutils/str_parms.cpp',
  'system/core/libcutils/config_utils.cpp',
  'system/core/libcutils/iosched_policy.cpp',
  'system/core/libcutils/load_file.cpp',
  'system/core/libcutils/native_handle.cpp',
  'system/core/libcutils/properties.cpp',
  'system/core/libcutils/record_stream.cpp',
  'system/core/libcutils/strlcpy.c',
  'system/core/libcutils/ashmem-host.cpp',
  'system/core/libcutils/canned_fs_config.cpp',
  'system/core/libcutils/fs_config.cpp',
  'system/core/libcutils/trace-host.cpp',
)

android_libs_inc = include_directories(
  'system/core/include',
  'system/core/libcutils/include',
  'system/libbase/include',
  'system/logging/liblog/include',
)

android_libs_lib = static_library(
  'android_libs',
  libbase_src + liblog_src + libcutils_src,
  include_directories : android_libs_inc,
  c_args : common_c_args,
  cpp_args : common_cpp_args,
  dependencies : [threads_dep],
)

android_libs_dep = declare_dependency(
  link_with : android_libs_lib,
  include_directories : android_libs_inc,
)

# adb core, compiled separately for the client and the daemon
adb_core_src = files(
  'packages/modules/adb/adb.cpp',
  'packages/modules/adb/adb_io.cpp',
  'packages/modules/adb/adb_listeners.cpp',
  'packages/modules/adb/adb_trace.cpp',
  'packages/modules/adb/adb_utils.cpp',
  'packages/modules/adb/adb_unique_fd.cpp',
  'packages/modules/adb/services.cpp',
  'packages/modules/adb/sockets.cpp',
  'packages/modules/adb/socket_spec.cpp',
  'packages/modules/adb/transport.cpp',
  'packages/modules/adb/transport_fd.cpp',
  'packages/modules/adb/types.cpp',
  'packages/modules/adb/shell_service_protocol.cpp',
  'packages/modules/adb/fdevent/fdevent.cpp',
  'packages/modules/adb/fdevent/fdevent_epoll.cpp',
  'packages/modules/adb/sysdeps_unix.cpp',
  'packages/modules/adb/sysdeps/env.cpp',
  'packages/modules/adb/sysdeps/errno.cpp',
  'packages/modules/adb/sysdeps/posix/network.cpp',
)

adb_inc = include_directories(
  'packages/modules/adb',
  'system/core/diagnose_usb/include',
  'system/core/libcrypto_utils/include',
  'packages/modules/adb/crypto/include',
  'packages/modules/adb/tls/include',
  'packages/modules/adb/pairing_auth/include',
  'packages/modules/adb/pairing_connection/include',
  'packages/modules/adb/proto',
)

if no_ssl
  ssl_deps = []
else
  ssl_deps = [dependency('libcrypto'), dependency('libssl')]
endif
ssl_src = files(
  'packages/modules/adb/crypto/key.cpp',
  'packages/modules/adb/crypto/rsa_2048_key.cpp',
  'packages/modules/adb/crypto/x509_generator.cpp',
  'packages/modules/adb/tls/tls_connection.cpp',
  'packages/modules/adb/tls/adb_ca_list.cpp',
  'packages/modules/adb/pairing_auth/pairing_auth.cpp',
  'packages/modules/adb/pairing_auth/aes_128_gcm.cpp',
  'packages/modules/adb/pairing_connection/pairing_connection.cpp',
  'packages/modules/adb/pairing_connection/pairing_server.cpp',
  'system/core/libcrypto_utils/android_pubkey.cpp',
)
if no_ssl
  # spake2 (pairing) needs OpenSSL SHA-512; skip it in no-SSL builds
  spake2_dep = declare_dependency()
else
  spake2_lib = static_library(
    'spake2',
    ['packages/modules/adb/spake2/curve25519.c',
     'packages/modules/adb/spake2/spake25519.c'],
    c_args : common_c_args + ['-DOPENSSL_' + (spake2_word_size == 64 ? '64' : '32') + '_BIT=1'],
    include_directories : ['packages/modules/adb/spake2'],
  )
  spake2_dep = declare_dependency(link_with : spake2_lib)
endif

# The daemon can be built without SSL, dropping RSA and TLS support
if no_ssl
  daemon_ssl_src = []
  daemon_ssl_deps = []
  daemon_ssl_cpp_args = ['-DADBD_NO_SSL=1']
else
  daemon_ssl_src = ssl_src + files('packages/modules/adb/daemon/adb_wifi.cpp')
  daemon_ssl_deps = ssl_deps
  daemon_ssl_cpp_args = []
endif

if with_compression
  compression_deps = [dependency('libzstd'), dependency('liblz4'),
                      dependency('libbrotlidec'), dependency('libbrotlienc')]
  compression_cpp_args = []
else
  compression_deps = []
  compression_cpp_args = ['-DADB_NO_COMPRESSION=1']
endif

adb_dep = declare_dependency(
  include_directories : adb_inc,
  compile_args : common_cpp_args + compression_cpp_args,
  dependencies : compression_deps + [threads_dep, android_libs_dep],
)

util_lib = cxx.find_library('util', required : false)
udev_lib = cc.find_library('udev', required : false)

# The adb client always needs OpenSSL; only build it when SSL is enabled.
if with_client
# ---------------------------------------------------------------- client
client_src = adb_core_src + files(
  'packages/modules/adb/client/adb_client.cpp',
  'packages/modules/adb/client/auth.cpp',
  'packages/modules/adb/client/bugreport.cpp',
  'packages/modules/adb/client/commandline.cpp',
  'packages/modules/adb/client/console.cpp',
  'packages/modules/adb/client/file_sync_client.cpp',
  'packages/modules/adb/client/incremental.cpp',
  'packages/modules/adb/client/incremental_server.cpp',
  'packages/modules/adb/client/incremental_utils.cpp',
  'packages/modules/adb/client/adb_install.cpp',
  'packages/modules/adb/client/fastdeploycallbacks.cpp',
  'packages/modules/adb/client/line_printer.cpp',
  'packages/modules/adb/client/main.cpp',
  'packages/modules/adb/client/mdns_stub.cpp',
  'packages/modules/adb/client/adb_wifi.cpp',
  'packages/modules/adb/client/pairing/pairing_client.cpp',
  'packages/modules/adb/client/transport_local.cpp',
  'packages/modules/adb/client/transport_usb.cpp',
  'packages/modules/adb/client/usb_libusb.cpp',
  'packages/modules/adb/client/usb_linux.cpp',
  'packages/modules/adb/crypto/key.cpp',
  'packages/modules/adb/crypto/rsa_2048_key.cpp',
  'packages/modules/adb/crypto/x509_generator.cpp',
  'packages/modules/adb/tls/tls_connection.cpp',
  'packages/modules/adb/tls/adb_ca_list.cpp',
  'packages/modules/adb/pairing_auth/pairing_auth.cpp',
  'packages/modules/adb/pairing_auth/aes_128_gcm.cpp',
  'packages/modules/adb/pairing_connection/pairing_connection.cpp',
  'packages/modules/adb/pairing_connection/pairing_server.cpp',
  'system/core/diagnose_usb/diagnose_usb.cpp',
  'system/core/libcrypto_utils/android_pubkey.cpp',
  'system/libziparchive/zip_archive.cc',
  'system/libziparchive/zip_archive_stream_entry.cc',
  'system/libziparchive/zip_cd_entry_map.cc',
  'system/libziparchive/zip_error.cpp',
  'system/libziparchive/zip_writer.cc',
)

client_dep = declare_dependency(
  dependencies : [
    dependency('libusb-1.0'),
    dependency('zlib'),
    util_lib,
    udev_lib,
    adb_dep,
    spake2_dep,
  ] + ssl_deps,
  compile_args : ['-DADB_HOST=1', '-DADB_HOST_ON_TARGET=1', '-DINCFS_SUPPORT_DISABLED=1', '-DZLIB_CONST'],
  include_directories : [
    include_directories('system/libziparchive/include'),
    include_directories('system/libziparchive/incfs_support/include'),
    include_directories('packages/modules/adb/compat'),
  ],
)

executable(
  'adb',
  client_src,
  dependencies : client_dep,
  cpp_args : ['-DADB_HOST=1', '-DADB_HOST_ON_TARGET=1', '-DANDROID_BASE_UNIQUE_FD_DISABLE_IMPLICIT_CONVERSION=1'],
  link_args : link_args,
  install : true,
)
endif # not no_ssl

# ---------------------------------------------------------------- daemon
daemon_src = adb_core_src + daemon_ssl_src + files(
  'packages/modules/adb/daemon/auth.cpp',
  'packages/modules/adb/daemon/main.cpp',
  'packages/modules/adb/daemon/services.cpp',
  'packages/modules/adb/daemon/shell_service.cpp',
  'packages/modules/adb/daemon/file_sync_service.cpp',
  'packages/modules/adb/daemon/logging.cpp',
  'packages/modules/adb/daemon/transport_local.cpp',
  'packages/modules/adb/daemon/usb.cpp',
  'packages/modules/adb/daemon/usb_ffs.cpp',
  'frameworks/native/libs/adbd_auth/adbd_auth.cpp',
  'packages/modules/adb/libs/adbconnection/adbconnection_server.cpp',
  'packages/modules/adb/libs/libadbd_fs/adbd_fs.cpp',
  'packages/modules/adb/shell_service_protocol.cpp',
  'system/core/diagnose_usb/diagnose_usb.cpp',
  'system/core/libasyncio/AsyncIO.cpp',
)

daemon_dep = declare_dependency(
  dependencies : [adb_dep, daemon_ssl_deps, spake2_dep, util_lib],
  compile_args : daemon_ssl_cpp_args + ['-DADB_HOST=0', '-DPAGE_SIZE=4096'],
  include_directories : [
    include_directories('system/core/diagnose_usb/include'),
    include_directories('system/core/libcrypto_utils/include'),
    include_directories('system/core/libasyncio/include'),
    include_directories('frameworks/native/libs/adbd_auth/include'),
    include_directories('packages/modules/adb/libs/adbconnection/include'),
    include_directories('packages/modules/adb/libs/libadbd_fs/include'),
  ],
)

if with_daemon
executable(
  'adbd',
  daemon_src,
  dependencies : daemon_dep,
  cpp_args : ['-DADB_HOST=0', '-DANDROID_BASE_UNIQUE_FD_DISABLE_IMPLICIT_CONVERSION=1'],
  link_args : link_args,
  install : true,
)
endif
