#include <string.h>

#include "key.h"
#include "log.h"
#include "util.h"

int key_match(const struct key_t *key, unsigned int slot, const char *name,
	      const uint8_t *digest, size_t len)
{
	const struct key_slot_t *s;

	if (slot >= KEY_MAX_SLOTS || key->slot[slot].len < len) {
		error("    %s is not provided by the '%s' key driver", name, key_driver_name);
		return -1;
	}
	s = &key->slot[slot];

	print_hex("    image : ", digest, len);
	print_hex("    fused : ", s->data, len);

	if (is_zero(s->data, len)) {
		error("    %s reads as all zeros: the device is not fused or", name);
		error("    the '%s' key driver cannot read it", key_driver_name);
		return -1;
	}

	if (memcmp(s->data, digest, len)) {
		error("    %s MISMATCH", name);
		return -1;
	}

	info("    %s match", name);
	return 0;
}
