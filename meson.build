project('otp-validator', 'c',
	version: '0.1.0',
	default_options: ['warning_level=2', 'c_std=gnu11'])

fs = import('fs')

# Per SoC: vendor (arch/<vendor>), the image format it boots and its
# default key driver
socs = {
	'imx8m': { 'vendor': 'imx', 'format': 'hab', 'key': 'optee' },
	'imx95': { 'vendor': 'imx', 'format': 'ahab', 'key': 'ele' },
}

soc = get_option('soc')
key = get_option('key')
if key == 'default'
	key = socs[soc]['key']
endif
vendor = socs[soc]['vendor']
format = socs[soc]['format']

key_src = 'arch' / vendor / soc + '-key-' + key + '.c'
format_src = 'arch' / vendor / vendor + '-' + format + '.c'

if not fs.is_file(key_src)
	error('@0@ has no \'@1@\' key driver (@2@ missing)'.format(soc, key, key_src))
endif

message('SoC: @0@, key driver: @1@, image format: @2@'.format(soc, key, format))

# What a key driver needs on top of the regular toolchain: libraries
# (pkg-config names) and vendor headers (e.g. kernel uapi, OP-TEE TA dev kit).
# These are supplied by the BSP; extra include paths go in c_args.
key_needs = {
	'imx95-ele': { 'headers': ['linux/se_ioctl.h'] },
	'imx8m-optee': { 'deps': ['teec'], 'headers': ['pta_imx_ocotp.h'] },
}
needs = key_needs.get(soc + '-' + key, {})

deps = [dependency('libcrypto')]
foreach d : needs.get('deps', [])
	deps += dependency(d)
endforeach

cc = meson.get_compiler('c')
foreach h : needs.get('headers', [])
	if not cc.has_header(h, dependencies: deps)
		error('@0@ key driver \'@1@\' needs <@2@>, supplied by the BSP'.format(soc, key, h))
	endif
endforeach

src = [
	'common/main.c',
	'common/key.c',
	'common/util.c',
	key_src,
	format_src,
]

executable('otpv', src,
	include_directories: include_directories('common', 'arch' / vendor),
	c_args: ['-DOTPV_SOC="@0@"'.format(soc)],
	dependencies: deps,
	install: true)

