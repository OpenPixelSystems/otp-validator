/*
 * i.MX8M key driver: OP-TEE OCOTP pseudo TA (core/pta/imx/ocotp.c),
 * through libteec. OP-TEE reads the fuses from the OCOTP shadow registers,
 * so this works without the Linux imx-ocotp driver.
 *
 * SRK revocation is not read (location not verified), so it isn't checked.
 */

#include <endian.h>
#include <string.h>

/* Supplied by the BSP: optee_client and the OP-TEE TA dev kit */
#include <tee_client_api.h>
#include <pta_imx_ocotp.h>

#include "key.h"
#include "log.h"
#include "util.h"

#include "imx-hab.h"
#include "imx8m-fuse.h"

const char *key_driver_name = "optee";
/* TEEC_InitializeContext() name: selects a TEE by capability */
const char *key_default_source = "optee-tz";

static int read_fuse(TEEC_Session *sess, unsigned int bank, unsigned int word,
		     fuse_word_t *val)
{
	TEEC_Operation op = { 0 };
	uint32_t origin = 0;
	TEEC_Result res;

	op.paramTypes = TEEC_PARAM_TYPES(TEEC_VALUE_INPUT, TEEC_VALUE_OUTPUT,
					 TEEC_NONE, TEEC_NONE);
	op.params[0].value.a = bank;
	op.params[0].value.b = word;

	res = TEEC_InvokeCommand(sess, PTA_OCOTP_CMD_READ_FUSE, &op, &origin);
	if (res != TEEC_SUCCESS) {
		error("OP-TEE: reading fuse bank %u word %u failed: 0x%08x (origin %u)",
		      bank, word, res, origin);
		return -1;
	}

	*val = op.params[1].value.a;
	return 0;
}

int key_read(struct key_t *key, const char *source)
{
	struct key_slot_t *slot = &key->slot[HAB_KEY_SRK_HASH];
	const TEEC_UUID uuid = PTA_OCOTP_UUID;
	TEEC_Context ctx;
	TEEC_Session sess;
	uint32_t origin = 0;
	TEEC_Result res;
	int ret = 0;

	res = TEEC_InitializeContext(source, &ctx);
	if (res != TEEC_SUCCESS) {
		error("OP-TEE: no TEE context for '%s': 0x%08x", source, res);
		return -1;
	}

	res = TEEC_OpenSession(&ctx, &sess, &uuid, TEEC_LOGIN_PUBLIC, NULL, NULL, &origin);
	if (res != TEEC_SUCCESS) {
		error("OP-TEE: opening the OCOTP PTA failed: 0x%08x (origin %u)", res, origin);
		TEEC_FinalizeContext(&ctx);
		return -1;
	}

	for (unsigned int i = 0; i < FUSE_SRK_HASH_WORDS; i++) {
		unsigned int bank = FUSE_SRK_HASH_BANK + i / FUSE_WORDS_PER_BANK;
		unsigned int word = i % FUSE_WORDS_PER_BANK;
		fuse_word_t val;

		if (read_fuse(&sess, bank, word, &val)) {
			ret = -1;
			break;
		}

		/* Store as fused: little endian words */
		val = htole32(val);
		memcpy(&slot->data[i * sizeof(val)], &val, sizeof(val));
	}

	TEEC_CloseSession(&sess);
	TEEC_FinalizeContext(&ctx);

	if (ret)
		return -1;

	slot->len = FUSE_SRK_HASH_LEN;
	key->revoked_valid = false;
	return 0;
}
