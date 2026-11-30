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

cc = meson.get_compiler('c')
crypto = dependency('libcrypto')

if not get_option('fuzz') and key != 'none'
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

	deps = [crypto]
	foreach d : needs.get('deps', [])
		deps += dependency(d)
	endforeach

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
endif

# Tests: every image format is built against a stub key driver
# (tests/stubs.c), independent of -Dsoc. Not built by 'ninja', only by
# 'meson test'.
test_formats = {
	'imx-hab': 'arch/imx/imx-hab.c',
	'imx-ahab': 'arch/imx/imx-ahab.c',
}

test_inc = include_directories('common', 'arch/imx', 'tests')
test_common = ['tests/stubs.c', 'common/key.c', 'common/util.c']

# Catch memory errors and undefined behaviour in the parsers
test_sanitize = ['-fsanitize=address,undefined', '-fno-sanitize-recover=undefined']
if not cc.has_multi_link_arguments(test_sanitize)
	test_sanitize = []
endif

foreach name, fsrc : test_formats
	t = executable('test-' + name,
		['tests/test-' + name + '.c', fsrc] + test_common,
		include_directories: test_inc,
		c_args: test_sanitize,
		link_args: test_sanitize,
		dependencies: crypto,
		build_by_default: false)
	test(name, t, suite: 'unit')

	r = executable('replay-' + name,
		['tests/replay.c', 'tests/fuzz.c', fsrc] + test_common,
		include_directories: test_inc,
		c_args: test_sanitize,
		link_args: test_sanitize,
		dependencies: crypto,
		build_by_default: false)
	test('replay-' + name, r, suite: 'fuzz-corpus',
		args: [meson.current_source_dir() / 'tests' / 'corpus' / name])

	if get_option('fuzz')
		fuzz_args = ['-fsanitize=fuzzer,address,undefined', '-fno-sanitize-recover=undefined']
		executable('fuzz-' + name,
			['tests/fuzz.c', fsrc] + test_common,
			include_directories: test_inc,
			c_args: fuzz_args,
			link_args: fuzz_args,
			dependencies: crypto)
	endif
endforeach
