/*
 * AHAB format tests (arch/imx/imx-ahab.c) with generated images.
 *
 * Image layout, per container at 'off':
 *   off                     container header
 *   off + SB_REL            signature block
 *   off + SB_REL + SRK_REL  v1: SRK table
 *                           v2: SRK table array, then per table:
 *                               SRK table + SRK data
 *
 * The key slots are filled like the ELE key driver does: both slots are
 * 64 bytes, a SHA-256 SRKH fills the first 32.
 */

#include "image.h"
#include "key.h"
#include "util.h"

#include "imx-ahab.h"
#include "test.h"

#define IMG_MAX		0x2000
#define CNT_NXP_OFF	0x000
#define CNT_OFF		0x400
#define SB_REL		0x90
#define SRK_REL		0x10
#define SRK_TABLE_BODY	0x60

#define SRK_SET_NONE	0
#define SRK_SET_NXP	1
#define SRK_SET_OEM	2

enum fuse_t { FUSE_MATCH, FUSE_WRONG, FUSE_ZERO };

struct ahab_case_t {
	const char *name;
	bool want_ok;

	bool v2;
	bool pqc;			/* v2: second (PQC) SRK table */
	bool set_count;			/* v2: write 'count' instead of the table count */
	uint8_t count;
	unsigned int srk_set;		/* 0: OEM */
	bool not_signed;		/* SRK set: none */
	bool nxp_container;		/* NXP signed container first, at 0 */
	bool extra_unsigned_no_sb;	/* second, unsigned container with sig_blk_offset = 0 */
	bool extra_bad_sb;		/* second, OEM container with corrupt signature block */
	bool v1_in_v2;
	uint8_t srk_id;
	uint16_t srk_offset;		/* 0: SRK_REL */
	bool no_container;
	size_t truncate;

	enum fuse_t fuse;		/* SRKH */
	enum fuse_t fuse_pqc;		/* PQC_SRKH, when the image has it */
	bool revoked_valid;
	uint32_t revoked;
};

static void put_hdr(uint8_t *p, uint8_t version, uint16_t len, uint8_t tag)
{
	p[0] = version;
	put_le16(p + 1, len);
	p[3] = tag;
}

static size_t put_srk_table(uint8_t *p, uint8_t version, uint8_t fill)
{
	uint16_t len = 4 + SRK_TABLE_BODY;

	p[0] = 0xD7;			/* tag/length/version */
	put_le16(p + 1, len);
	p[3] = version;
	memset(p + 4, fill, SRK_TABLE_BODY);
	return len;
}

/* Container header + signature block at p, returns the SRK table (array) */
static uint8_t *put_container(uint8_t *p, bool v2, uint8_t tag, unsigned int srk_set,
			      unsigned int srk_id, uint16_t srk_offset)
{
	uint8_t *sb = p + SB_REL;

	put_hdr(p, v2 ? 0x02 : 0x00, 0x10, tag);
	put_le32(p + 4, srk_set | (srk_id << 4));
	put_le16(p + 12, SB_REL);

	put_hdr(sb, v2 ? 0x01 : 0x00, 0x20, 0x90);
	put_le16(sb + 6, srk_offset);
	return sb + SRK_REL;
}

static size_t build(const struct ahab_case_t *c, uint8_t *img,
		    uint8_t srkh[SHA512_LEN], uint8_t pqc_srkh[SHA512_LEN])
{
	unsigned int tables = c->pqc ? 2 : 1;
	uint8_t *srk, *p;

	memset(img, 0, IMG_MAX);
	memset(srkh, 0, SHA512_LEN);
	memset(pqc_srkh, 0, SHA512_LEN);

	if (c->nxp_container) {
		p = put_container(img + CNT_NXP_OFF, c->v2, 0x87, SRK_SET_NXP, 0, SRK_REL);
		put_srk_table(p, c->v2 ? 0x43 : 0x42, 0x77);
	}
	if (c->extra_unsigned_no_sb) {
		put_hdr(img + CNT_NXP_OFF, c->v2 ? 0x02 : 0x00, 0x10, 0x87);
		put_le32(img + CNT_NXP_OFF + 4, SRK_SET_NONE);
		put_le16(img + CNT_NXP_OFF + 12, 0);
	}
	if (c->extra_bad_sb) {
		put_hdr(img + CNT_NXP_OFF, c->v2 ? 0x02 : 0x00, 0x10, 0x87);
		put_le32(img + CNT_NXP_OFF + 4, SRK_SET_OEM);
		put_le16(img + CNT_NXP_OFF + 12, SB_REL);
		/* leave signature block zeroed (invalid tag) */
	}

	if (c->no_container)
		return CNT_OFF + 0x200;

	srk = put_container(img + CNT_OFF, c->v2, c->v1_in_v2 ? 0x82 : 0x87,
			    c->not_signed ? SRK_SET_NONE : c->srk_set ? c->srk_set : SRK_SET_OEM, c->srk_id,
			    c->srk_offset ? c->srk_offset : SRK_REL);

	if (!c->v2) {
		size_t tlen = put_srk_table(srk, 0x42, 0x11);

		sha256(srk, tlen, srkh);
		p = srk + tlen;
	} else {
		/* SRK table array: header + count + reserved */
		p = srk + 8;
		for (unsigned int i = 0; i < tables; i++) {
			size_t tlen = put_srk_table(p, 0x43, (uint8_t)(0x21 + i));

			sha512(p, tlen, i ? pqc_srkh : srkh);
			p += tlen;

			/* SRK data: header, reserved, srk id, public key */
			put_hdr(p, 0x00, 0x10 + 0x20, 0x5D);
			p[7] = c->srk_id;
			memset(p + 8, 0x33, 0x20 + 0x10 - 8);
			p += 0x10 + 0x20;
		}
		put_hdr(srk, 0x00, (uint16_t)(p - srk), 0x5A);
		srk[4] = c->set_count ? c->count : (uint8_t)tables;
	}

	return c->truncate ? c->truncate : (size_t)(p - img) + 0x40;
}

static void fuse(struct key_slot_t *slot, enum fuse_t f, const uint8_t hash[SHA512_LEN])
{
	if (f == FUSE_MATCH)
		memcpy(slot->data, hash, SHA512_LEN);
	else if (f == FUSE_WRONG)
		memset(slot->data, 0x5a, SHA512_LEN);
	slot->len = SHA512_LEN;
}

static void run(const struct ahab_case_t *c)
{
	static uint8_t img[IMG_MAX];
	uint8_t srkh[SHA512_LEN], pqc_srkh[SHA512_LEN];
	struct key_t key = { 0 };
	size_t len;

	printf("--- %s\n", c->name);
	len = build(c, img, srkh, pqc_srkh);

	fuse(&key.slot[AHAB_KEY_SRKH], c->fuse, srkh);
	fuse(&key.slot[AHAB_KEY_PQC_SRKH], c->pqc ? c->fuse_pqc : FUSE_ZERO, pqc_srkh);
	key.revoked_valid = c->revoked_valid;
	key.revoked = c->revoked;

	test_expect(c->name, image_validate(img, len, &key), c->want_ok);
}

static const struct ahab_case_t cases[] = {
	{ .name = "v1: signed with the fused SRK table", .want_ok = true },
	{ .name = "v2: one SRK table", .want_ok = true, .v2 = true },
	{ .name = "v2: SRK table + PQC SRK table", .want_ok = true, .v2 = true, .pqc = true },
	{ .name = "v1: NXP container skipped, OEM container checked", .want_ok = true,
	  .nxp_container = true },
	{ .name = "v2: NXP container skipped, OEM container checked", .want_ok = true,
	  .v2 = true, .nxp_container = true },
	{ .name = "revocation known, other SRK revoked", .want_ok = true,
	  .srk_id = 2, .revoked_valid = true, .revoked = 0x1 },
	{ .name = "v1: SRK table hash differs from fuses", .fuse = FUSE_WRONG },
	{ .name = "v1: device not fused", .fuse = FUSE_ZERO },
	{ .name = "v2: SRK table hash differs from fuses", .v2 = true, .fuse = FUSE_WRONG },
	{ .name = "v2: PQC SRK table hash differs from fuses", .v2 = true, .pqc = true,
	  .fuse_pqc = FUSE_WRONG },
	{ .name = "v2: PQC SRK hash not fused", .v2 = true, .pqc = true,
	  .fuse_pqc = FUSE_ZERO },
	{ .name = "v2: SRK table count 0", .v2 = true, .set_count = true, .count = 0 },
	{ .name = "v2: SRK table count 3", .v2 = true, .pqc = true,
	  .set_count = true, .count = 3 },
	{ .name = "v2: SRK table count 2, one table present", .v2 = true,
	  .set_count = true, .count = 2 },
	{ .name = "only an NXP signed container", .nxp_container = true,
	  .no_container = true },
	{ .name = "no container", .no_container = true },
	{ .name = "container not signed", .not_signed = true },
	{ .name = "second, unsigned container with sig_blk_offset 0",
	  .extra_unsigned_no_sb = true },
	{ .name = "second, OEM container with invalid signature block",
	  .extra_bad_sb = true },
	{ .name = "unsupported SRK set", .srk_set = 3 },
	{ .name = "v1-in-v2 container", .v2 = true, .v1_in_v2 = true },
	{ .name = "selected SRK is revoked", .srk_id = 1,
	  .revoked_valid = true, .revoked = 0x2 },
	{ .name = "SRK table offset past the image", .srk_offset = 0xfff0 },
	{ .name = "image cut inside the SRK table",
	  .truncate = CNT_OFF + SB_REL + SRK_REL + 0x20 },
	{ .name = "v2: image cut inside the SRK data", .v2 = true,
	  .truncate = CNT_OFF + SB_REL + SRK_REL + 8 + 4 + SRK_TABLE_BODY + 0x10 },
};

int main(void)
{
	for (size_t i = 0; i < ARRAY_SIZE(cases); i++)
		run(&cases[i]);
	return test_report();
}
