/*
 * HABv4 format tests (arch/imx/imx-hab.c) with generated images.
 *
 * Image layout:
 *   IVT_OFF                 IVT, loaded at LOAD_ADDR
 *   IVT_OFF + CSF_REL       CSF: header + one Install SRK command
 *   CSF + SRK_REL           SRK table
 */

#include "image.h"
#include "key.h"
#include "util.h"

#include "imx-hab.h"
#include "test.h"

#define IMG_MAX		0x1000
#define IVT_OFF		0x400
#define CSF_REL		0x200
#define SRK_REL		0x40
#define LOAD_ADDR	0x007e0fc0u

#define SRK_ENTRIES_MAX	5

enum entry_t { E_KEY, E_HASH };
enum fuse_t { FUSE_MATCH, FUSE_WRONG, FUSE_ZERO };

struct hab_case_t {
	const char *name;
	bool want_ok;

	/* SRK table: n entries, all public keys unless set in 'hash' */
	unsigned int n;
	uint8_t hash_mask;		/* bit i: entry i is hash-only */
	uint8_t src_index;
	uint8_t algorithm;		/* 0: SHA-256 */
	uint32_t location;		/* 0: SRK_REL */
	uint32_t csf_addr;		/* 0: LOAD_ADDR + CSF_REL */
	bool unsigned_ivt;		/* csf = 0 */
	bool no_ivt;
	bool extra_unsigned_ivt;	/* second, unsigned IVT at 0 */
	uint16_t csf_len;		/* 0: 4 + 12 */
	size_t truncate;		/* cut the image to this length */

	enum fuse_t fuse;
	bool revoked_valid;
	uint32_t revoked;
};

static void put_hdr(uint8_t *p, uint8_t tag, uint16_t len, uint8_t param)
{
	p[0] = tag;
	put_be16(p + 1, len);
	p[3] = param;
}

static void put_ivt(uint8_t *p, uint32_t self, uint32_t csf)
{
	put_hdr(p, 0xD1, 0x20, 0x41);
	put_le32(p + 4, self + 0x40);	/* entry */
	put_le32(p + 20, self);
	put_le32(p + 24, csf);
}

/* Build the image into img, return its length and the SRK hash it needs */
static size_t build(const struct hab_case_t *c, uint8_t *img, uint8_t srk_hash[SHA256_LEN])
{
	uint8_t hashes[SRK_ENTRIES_MAX * SHA256_LEN];
	size_t csf = IVT_OFF + CSF_REL;
	size_t srk = csf + SRK_REL;
	size_t off = srk + 4;
	unsigned int n = c->n ? c->n : 4;

	memset(img, 0, IMG_MAX);

	if (!c->no_ivt)
		put_ivt(img + IVT_OFF, LOAD_ADDR, c->unsigned_ivt ? 0 :
			c->csf_addr ? c->csf_addr : LOAD_ADDR + CSF_REL);
	if (c->extra_unsigned_ivt)
		put_ivt(img, LOAD_ADDR - IVT_OFF, 0);

	/* CSF with one Install SRK command */
	put_hdr(img + csf, 0xD4, c->csf_len ? c->csf_len : 4 + 12, 0x43);
	put_hdr(img + csf + 4, 0xBE, 12, 0);
	img[csf + 8] = 0x03;			/* SRK */
	img[csf + 9] = c->algorithm ? c->algorithm : 0x17;
	img[csf + 10] = c->src_index;
	img[csf + 11] = 0;
	put_be32(img + csf + 12, c->location ? c->location : SRK_REL);

	for (unsigned int i = 0; i < n; i++) {
		if (c->hash_mask & (1u << i)) {
			put_hdr(img + off, 0xEE, 4 + SHA256_LEN, 0x17);
			memset(img + off + 4, 0xa0 + (int)i, SHA256_LEN);
			memcpy(&hashes[i * SHA256_LEN], img + off + 4, SHA256_LEN);
			off += 4 + SHA256_LEN;
		} else {
			put_hdr(img + off, 0xE1, 4 + 28, 0x21);
			memset(img + off + 4, 0x10 + (int)i, 28);
			sha256(img + off, 4 + 28, &hashes[i * SHA256_LEN]);
			off += 4 + 28;
		}
	}
	put_hdr(img + srk, 0xD7, (uint16_t)(off - srk), 0x43);
	sha256(hashes, n * SHA256_LEN, srk_hash);

	return c->truncate ? c->truncate : off + 0x40;
}

static void run(const struct hab_case_t *c)
{
	static uint8_t img[IMG_MAX];
	struct key_t key = { 0 };
	struct key_slot_t *slot = &key.slot[HAB_KEY_SRK_HASH];
	uint8_t srk_hash[SHA256_LEN];
	size_t len;

	printf("--- %s\n", c->name);
	len = build(c, img, srk_hash);

	if (c->fuse == FUSE_MATCH)
		memcpy(slot->data, srk_hash, SHA256_LEN);
	else if (c->fuse == FUSE_WRONG)
		memset(slot->data, 0x5a, SHA256_LEN);
	slot->len = SHA256_LEN;
	key.revoked_valid = c->revoked_valid;
	key.revoked = c->revoked;

	test_expect(c->name, image_validate(img, len, &key), c->want_ok);
}

static const struct hab_case_t cases[] = {
	{ .name = "signed with the fused SRK table, SRK 0", .want_ok = true },
	{ .name = "signed with SRK 3", .want_ok = true, .src_index = 3 },
	{ .name = "single key SRK table", .want_ok = true, .n = 1 },
	{ .name = "hash-only entries that aren't used", .want_ok = true,
	  .hash_mask = 0xe, .src_index = 0 },
	{ .name = "revocation known, other SRK revoked", .want_ok = true,
	  .src_index = 1, .revoked_valid = true, .revoked = 0x1 },
	{ .name = "SRK table hash differs from fuses", .fuse = FUSE_WRONG },
	{ .name = "device not fused", .fuse = FUSE_ZERO },
	{ .name = "IVT without CSF (unsigned)", .unsigned_ivt = true },
	{ .name = "no IVT", .no_ivt = true },
	{ .name = "second, unsigned IVT", .extra_unsigned_ivt = true },
	{ .name = "selected SRK is hash-only", .hash_mask = 0x2, .src_index = 1 },
	{ .name = "selected SRK past the end of the table", .n = 2, .src_index = 3 },
	{ .name = "SRK index 147 with revocation known",
	  .src_index = 147, .revoked_valid = true },
	{ .name = "selected SRK is revoked", .src_index = 1,
	  .revoked_valid = true, .revoked = 0x2 },
	{ .name = "Install SRK algorithm is not SHA-256", .algorithm = 0x1b },
	{ .name = "SRK table offset wraps around", .location = 0xfffffff0u },
	{ .name = "SRK table offset past the image", .location = 0x1000 },
	{ .name = "CSF address below the IVT", .csf_addr = LOAD_ADDR - 0x100 },
	{ .name = "CSF address past the image", .csf_addr = LOAD_ADDR + 0x10000 },
	{ .name = "SRK table with 5 entries", .n = 5 },
	{ .name = "image cut inside the SRK table",
	  .truncate = IVT_OFF + CSF_REL + SRK_REL + 0x30 },
	{ .name = "image cut inside the CSF", .truncate = IVT_OFF + CSF_REL + 8 },
	{ .name = "CSF command extends past CSF length", .csf_len = 4 + 8 },
	{ .name = "CSF truncated mid command header", .csf_len = 4 + 2 },
};

int main(void)
{
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++)
		run(&cases[i]);
	return test_report();
}
