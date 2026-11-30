#ifndef _UTIL_H_
#define _UTIL_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define SHA256_LEN 32
#define SHA512_LEN 64

#define ARRAY_SIZE(a) (sizeof(a) / sizeof((a)[0]))

/* Largest file read_file() accepts: boot images are a few MiB at most */
#define READ_FILE_MAX	(64u * 1024 * 1024)

/*
 * Copy 'n' bytes at 'off' out of buf[0..len). Returns false, without
 * copying, when that range is not fully inside the buffer.
 */
bool buf_get(const uint8_t *buf, size_t len, size_t off, void *out, size_t n);

/*
 * Read a whole regular file of at most READ_FILE_MAX bytes into a malloc'ed
 * buffer. Returns NULL on error.
 */
uint8_t *read_file(const char *path, size_t *len);

/* Read exactly 'len' bytes at offset 'off' of a file. Returns 0 on success. */
int read_file_at(const char *path, size_t off, size_t len, uint8_t *out);

/* Returns 0 on success */
int sha256(const uint8_t *data, size_t len, uint8_t out[SHA256_LEN]);
int sha512(const uint8_t *data, size_t len, uint8_t out[SHA512_LEN]);

bool is_zero(const uint8_t *buf, size_t len);
void print_hex(const char *label, const uint8_t *buf, size_t len);

#endif /* _UTIL_H_ */
