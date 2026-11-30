#include <stdbool.h>
#include <stdlib.h>
#include <unistd.h>

#include "image.h"
#include "key.h"
#include "log.h"
#include "util.h"

//#include "version.h"

#ifndef OTPV_SOC
#define OTPV_SOC "unknown"
#endif

bool log_verbose;

struct config_t {
	const char *key_source;
};

static struct config_t _cfg;

static void help(const char *prog)
{
	info("Usage: %s [-v] [-s <source>] <image>", prog);
	info("");
	info("Check that a %s image is signed with the key fused into this %s.",
	     image_format_name, OTPV_SOC);
	info("");
	info("  -s <source>  key source for the '%s' key driver", key_driver_name);
	info("               (default: %s)", key_default_source);
	info("  -v           verbose output");
	info("  -h           show this help");
	info("");
	info("Exit status is 0 only when the image matches the fused key(s).");
}

int main(int argc, char **argv)
{
	struct key_t key = { 0 };
	uint8_t *img;
	size_t len;
	int ret;
	int c;

	/* keep stdout and stderr in order when piped into a log */
	setvbuf(stdout, NULL, _IOLBF, 0);

	_cfg.key_source = key_default_source;

	while ((c = getopt(argc, argv, "vhs:")) != -1) {
		switch (c) {
		case 'v':
			log_verbose = true;
			break;
		case 's':
			_cfg.key_source = optarg;
			break;
		case 'h':
			help(argv[0]);
			exit(0);
		default:
			help(argv[0]);
			exit(1);
		}
	}

	if (optind != argc - 1) {
		help(argv[0]);
		exit(1);
	}

	debug("otp validator: soc %s, key driver %s (%s), format %s",
	      OTPV_SOC, key_driver_name, _cfg.key_source, image_format_name);

	if (key_read(&key, _cfg.key_source)) {
		error("FAIL: could not retrieve the key(s) using the '%s' key driver",
		      key_driver_name);
		exit(1);
	}

	img = read_file(argv[optind], &len);
	if (!img)
		exit(1);

	ret = image_validate(img, len, &key);
	free(img);

	if (ret) {
		error("FAIL: %s is NOT accepted by this device", argv[optind]);
		exit(1);
	}

	info("OK: %s matches the fused key(s)", argv[optind]);
	return 0;
}
