#ifndef _LOG_H_
#define _LOG_H_

#include <stdbool.h>
#include <stdio.h>

extern bool log_verbose;

#define info(format, ...) fprintf(stdout, format"\n" __VA_OPT__(,) __VA_ARGS__)
#define error(format, ...) fprintf(stderr, format"\n" __VA_OPT__(,) __VA_ARGS__)
#define debug(format, ...) do { \
	if (log_verbose) \
		fprintf(stdout, format"\n" __VA_OPT__(,) __VA_ARGS__); \
} while (0)

#endif /* _LOG_H_ */
