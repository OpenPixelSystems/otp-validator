#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

#include <openssl/evp.h>

#include "log.h"
#include "util.h"

uint8_t *read_file(const char *path, size_t *len)
{
	struct stat st;
	uint8_t *buf;
	size_t size, off = 0;
	ssize_t n;
	int fd;

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		error("Failed to open %s: %s", path, strerror(errno));
		return NULL;
	}

	if (fstat(fd, &st) < 0 || !S_ISREG(st.st_mode) || st.st_size <= 0) {
		error("%s is not a regular, non-empty file", path);
		close(fd);
		return NULL;
	}

	if ((uintmax_t)st.st_size > READ_FILE_MAX) {
		error("%s is too large (%jd bytes, limit %u)", path,
		      (intmax_t)st.st_size, READ_FILE_MAX);
		close(fd);
		return NULL;
	}
	size = (size_t)st.st_size;

	buf = malloc(size);
	if (!buf) {
		error("Out of memory");
		close(fd);
		return NULL;
	}

	while (off < size) {
		n = read(fd, buf + off, size - off);
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			error("Failed to read %s: %s", path,
			      n < 0 ? strerror(errno) : "short read");
			free(buf);
			close(fd);
			return NULL;
		}
		off += (size_t)n;
	}

	close(fd);
	*len = off;
	return buf;
}

int read_file_at(const char *path, size_t off, size_t len, uint8_t *out)
{
	size_t done = 0;
	ssize_t n;
	int fd;

	fd = open(path, O_RDONLY);
	if (fd < 0) {
		error("Failed to open %s: %s", path, strerror(errno));
		return -1;
	}

	while (done < len) {
		n = pread(fd, out + done, len - done, (off_t)(off + done));
		if (n < 0 && errno == EINTR)
			continue;
		if (n <= 0) {
			error("Failed to read %zu bytes at 0x%zx from %s: %s",
			      len, off, path, n < 0 ? strerror(errno) : "short read");
			close(fd);
			return -1;
		}
		done += (size_t)n;
	}

	close(fd);
	return 0;
}

bool buf_get(const uint8_t *buf, size_t len, size_t off, void *out, size_t n)
{
	if (off > len || n > len - off)
		return false;
	memcpy(out, buf + off, n);
	return true;
}

static int digest(const EVP_MD *md, const uint8_t *data, size_t len, uint8_t *out)
{
	unsigned int outlen;

	if (!EVP_Digest(data, len, out, &outlen, md, NULL)) {
		error("Hash computation failed");
		return -1;
	}
	return 0;
}

int sha256(const uint8_t *data, size_t len, uint8_t out[SHA256_LEN])
{
	return digest(EVP_sha256(), data, len, out);
}

int sha512(const uint8_t *data, size_t len, uint8_t out[SHA512_LEN])
{
	return digest(EVP_sha512(), data, len, out);
}

bool is_zero(const uint8_t *buf, size_t len)
{
	for (size_t i = 0; i < len; i++)
		if (buf[i])
			return false;
	return true;
}

void print_hex(const char *label, const uint8_t *buf, size_t len)
{
	printf("%s", label);
	for (size_t i = 0; i < len; i++)
		printf("%02x", buf[i]);
	printf("\n");
}
