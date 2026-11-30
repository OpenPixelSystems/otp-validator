#ifndef _KEY_H_
#define _KEY_H_

#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

#define KEY_MAX_SLOTS	4
#define KEY_MAX_LEN	64

/*
 * One public key or key hash as retrieved from OTP/fuses. What each slot
 * holds is a contract between the key drivers and the image format of a
 * vendor (see e.g. arch/imx/imx-ahab.h).
 */
struct key_slot_t {
	uint8_t data[KEY_MAX_LEN];
	size_t len;		/* 0: not provided by the key driver */
};

struct key_t {
	struct key_slot_t slot[KEY_MAX_SLOTS];
	uint32_t revoked;	/* bitmask of revoked key indexes */
	bool revoked_valid;	/* false: driver can't tell what's revoked */
};

/*
 * Key driver: implemented by arch/<vendor>/<cpu>-key-<driver>.c.
 * Exactly one is linked in, selected at compile time.
 */
extern const char *key_driver_name;
extern const char *key_default_source;

/* Fill 'key' from 'source' (device or dump file). Returns 0 on success. */
int key_read(struct key_t *key, const char *source);

/*
 * Compare 'digest' against the first 'len' bytes of key slot 'slot'.
 * Fails when the slot is missing, all zeros (unfused/unreadable) or differs.
 * Returns 0 on match.
 */
int key_match(const struct key_t *key, unsigned int slot, const char *name,
	      const uint8_t *digest, size_t len);

#endif /* _KEY_H_ */
