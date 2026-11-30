/*
 * Run every file in the given corpus directories through the fuzz target.
 * Built with sanitizers, this keeps past fuzzer findings fixed without
 * needing clang or libFuzzer.
 */

#include <dirent.h>
#include <stdio.h>
#include <stdlib.h>

#include "util.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int main(int argc, char **argv)
{
	unsigned int count = 0;
	char path[4096];

	for (int i = 1; i < argc; i++) {
		struct dirent *e;
		DIR *dir;

		dir = opendir(argv[i]);
		if (!dir) {
			perror(argv[i]);
			return 1;
		}

		while ((e = readdir(dir))) {
			uint8_t *img;
			size_t len;

			if (e->d_name[0] == '.')
				continue;
			if ((size_t)snprintf(path, sizeof(path), "%s/%s", argv[i], e->d_name) >= sizeof(path)) {
				fprintf(stderr, "path too long: %s/%s\n", argv[i], e->d_name);
				closedir(dir);
				return 1;
			}

			img = read_file(path, &len);
			if (!img) {
				closedir(dir);
				return 1;
			}
			printf("=== %s\n", path);
			LLVMFuzzerTestOneInput(img, len);
			free(img);
			count++;
		}
		closedir(dir);
	}

	printf("replayed %u input(s)\n", count);
	return count ? 0 : 1;
}
