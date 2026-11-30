/*
 * i.MX8M key driver: Linux OCOTP nvmem (imx-ocotp) or a raw fuse dump.
 *
 * The imx-ocotp driver reads the fuses directly from the OCOTP shadow
 * registers. SRK revocation is not read (location not verified), so it
 * isn't checked.
 */

#include "key.h"
#include "util.h"

#include "imx-hab.h"
#include "imx8m-fuse.h"

const char *key_driver_name = "ocotp";
const char *key_default_source = "/sys/bus/nvmem/devices/imx-ocotp0/nvmem";

/* The nvmem device exposes the fuses as an array of 32-bit words */
#define FUSE_OFFSET(word)	((size_t)(word) * sizeof(fuse_word_t))

int key_read(struct key_t *key, const char *source)
{
	struct key_slot_t *slot = &key->slot[HAB_KEY_SRK_HASH];

	if (read_file_at(source, FUSE_OFFSET(FUSE_WORD(FUSE_SRK_HASH_BANK, 0)),
			 FUSE_SRK_HASH_LEN, slot->data))
		return -1;
	slot->len = FUSE_SRK_HASH_LEN;

	key->revoked_valid = false;
	return 0;
}
