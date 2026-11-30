/*
 * Fuzz target for an image format: libFuzzer entry point, also linked into
 * the corpus replay test (replay.c).
 *
 * Every key slot is filled with a non-zero pattern, so parsing goes all the
 * way to the key comparison, and revocation is "known" so that check runs
 * as well.
 */

#include <string.h>

#include "image.h"
#include "key.h"

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size);

int LLVMFuzzerTestOneInput(const uint8_t *data, size_t size)
{
	struct key_t key = { 0 };

	for (unsigned int i = 0; i < KEY_MAX_SLOTS; i++) {
		memset(key.slot[i].data, 0xa5, KEY_MAX_LEN);
		key.slot[i].len = KEY_MAX_LEN;
	}
	key.revoked_valid = true;
	key.revoked = 0x2;

	image_validate(data, size, &key);
	return 0;
}
