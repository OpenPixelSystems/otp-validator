/*
 * NXP AHAB boot container (i.MX8ULP/i.MX9 with EdgeLock Enclave).
 *
 * The ROM/ELE accepts an OEM signed container when the hash of the SRK
 * (Super Root Key) table embedded in the container matches the fused SRK
 * hash:
 *
 *  - container v1: SHA-256 over the SRK table (version 0x42) -> SRKH
 *  - container v2: SHA-512 over each SRK table (version 0x43) in the SRK
 *    table array. Table 0 -> SRKH, table 1 (PQC) -> PQC_SRKH.
 *
 * References: NXP spsdk (spsdk/image/ahab) and U-Boot doc/imx/ahab.
 */

#include <endian.h>
#include <string.h>

#include "image.h"
#include "key.h"
#include "log.h"
#include "util.h"

#include "imx-ahab.h"

const char *image_format_name = "AHAB";

/* Containers are always placed on a 1 KiB boundary */
#define CNT_ALIGN		0x400

#define TAG_CNT_HDR		0x87
#define TAG_CNT_HDR_V1_IN_V2	0x82
#define TAG_SIG_BLK		0x90
#define TAG_SRK_TABLE		0xD7
#define TAG_SRK_TABLE_ARRAY	0x5A
#define TAG_SRK_DATA		0x5D

#define CNT_VERSION_V1		0x00
#define CNT_VERSION_V2		0x02
#define SIG_BLK_VERSION_V1	0x00
#define SIG_BLK_VERSION_V2	0x01
#define SRK_TABLE_VERSION_V1	0x42
#define SRK_TABLE_VERSION_V2	0x43

/* Container flags */
#define CNT_FLAGS_SRK_SET_MASK_V1	0x3
#define CNT_FLAGS_SRK_SET_MASK_V2	0xf
#define CNT_FLAGS_SRK_ID_SHIFT		4
#define CNT_FLAGS_SRK_ID_MASK		0x3

#define SRK_SET_NONE		0
#define SRK_SET_NXP		1
#define SRK_SET_OEM		2

/*
 * On-image structures, all little endian. Most headers are laid out as
 * version/length/tag, the SRK table header is inverted: tag/length/version.
 */
struct ahab_hdr_t {
	uint8_t version;
	uint16_t length;
	uint8_t tag;
} __attribute__((packed));

struct ahab_hdr_inv_t {
	uint8_t tag;
	uint16_t length;
	uint8_t version;
} __attribute__((packed));

struct ahab_container_hdr_t {
	struct ahab_hdr_t hdr;
	uint32_t flags;
	uint16_t sw_version;
	uint8_t fuse_version;
	uint8_t num_images;
	uint16_t sig_blk_offset;	/* from the container start */
	uint16_t reserved;
} __attribute__((packed));

struct ahab_sig_blk_t {
	struct ahab_hdr_t hdr;
	uint16_t cert_offset;		/* offsets from the signature block start */
	uint16_t srk_offset;		/* v1: SRK table, v2: SRK table array */
	uint16_t sig_offset;
	uint16_t blob_offset;
	uint32_t key_id;
} __attribute__((packed));

/* v2 only: followed by 'count' x (SRK table + SRK data) */
struct ahab_srk_table_array_t {
	struct ahab_hdr_t hdr;
	uint8_t count;
	uint16_t reserved0;
	uint8_t reserved1;
} __attribute__((packed));

/* v2 only: the public key of the used SRK, follows each SRK table */
struct ahab_srk_data_t {
	struct ahab_hdr_t hdr;
	uint16_t reserved0;
	uint8_t reserved1;
	uint8_t srk_id;
} __attribute__((packed));

/* Key slot and name per SRK table in a v2 SRK table array */
static const struct {
	unsigned int slot;
	const char *name;
} srk_tables_v2[] = {
	{ AHAB_KEY_SRKH, "SRKH" },
	{ AHAB_KEY_PQC_SRKH, "PQC_SRKH" },
};

struct container_t {
	size_t off;		/* offset in the image */
	uint8_t tag;
	uint8_t version;
	uint32_t flags;
	unsigned int srk_set;
	unsigned int srk_id;
	uint16_t sig_blk_offset;
	size_t srk_off;		/* SRK table (array) offset in the image */
};

/*
 * Check the SRK table header at 'off' and return its length in 'tlen'.
 * Returns 0 when valid.
 */
static int get_srk_table(const uint8_t *img, size_t len, size_t off,
			 uint8_t version, size_t *tlen)
{
	struct ahab_hdr_inv_t t;

	if (!buf_get(img, len, off, &t, sizeof(t)) || t.tag != TAG_SRK_TABLE ||
	    t.version != version) {
		error("    no valid SRK table at 0x%zx", off);
		return -1;
	}

	*tlen = le16toh(t.length);
	if (*tlen < sizeof(t) || *tlen > len - off) {
		error("    SRK table at 0x%zx has invalid length %zu", off, *tlen);
		return -1;
	}

	debug("    SRK table at 0x%zx, %zu bytes", off, *tlen);
	return 0;
}

/* v1: one SRK table, SHA-256 */
static int check_srk_v1(const uint8_t *img, size_t len, const struct container_t *c,
			const struct key_t *key)
{
	uint8_t digest[SHA256_LEN];
	size_t tlen;

	if (get_srk_table(img, len, c->srk_off, SRK_TABLE_VERSION_V1, &tlen))
		return -1;

	if (sha256(img + c->srk_off, tlen, digest))
		return -1;

	return key_match(key, AHAB_KEY_SRKH, "SRKH", digest, sizeof(digest));
}

/* v2: SRK table array with one or two SRK tables, SHA-512 each */
static int check_srk_v2(const uint8_t *img, size_t len, const struct container_t *c,
			const struct key_t *key)
{
	struct ahab_srk_table_array_t a;
	uint8_t digest[SHA512_LEN];
	size_t off = c->srk_off;
	int ret = 0;

	if (!buf_get(img, len, off, &a, sizeof(a)) || a.hdr.tag != TAG_SRK_TABLE_ARRAY) {
		error("    no valid SRK table array at 0x%zx", off);
		return -1;
	}

	if (a.count < 1 || a.count > ARRAY_SIZE(srk_tables_v2)) {
		error("    unsupported SRK table count %u", a.count);
		return -1;
	}

	off += sizeof(a);
	for (unsigned int i = 0; i < a.count; i++) {
		struct ahab_srk_data_t d;
		size_t tlen, dlen;

		if (get_srk_table(img, len, off, SRK_TABLE_VERSION_V2, &tlen))
			return -1;

		if (sha512(img + off, tlen, digest))
			return -1;

		if (key_match(key, srk_tables_v2[i].slot, srk_tables_v2[i].name,
			      digest, sizeof(digest)))
			ret = -1;

		/* Each SRK table is followed by the SRK data of the used key */
		off += tlen;
		if (!buf_get(img, len, off, &d, sizeof(d)) || d.hdr.tag != TAG_SRK_DATA) {
			error("    no valid SRK data after SRK table %u", i);
			return -1;
		}
		dlen = le16toh(d.hdr.length);
		if (dlen < sizeof(d) || dlen > len - off) {
			error("    SRK data %u has invalid length %zu", i, dlen);
			return -1;
		}
		off += dlen;
	}

	return ret;
}

static int check_revoked(const struct container_t *c, const struct key_t *key)
{
	if (!key->revoked_valid) {
		info("    WARNING: '%s' key driver can't read SRK revocation, not checked",
		     key_driver_name);
		return 0;
	}

	if (key->revoked & (1u << c->srk_id)) {
		error("    SRK %u is revoked in fuses", c->srk_id);
		return -1;
	}
	return 0;
}

/* Returns true when a plausible container header is at off */
static bool parse_container(const uint8_t *img, size_t len, size_t off,
			    struct container_t *c)
{
	struct ahab_container_hdr_t h;
	size_t clen;

	if (!buf_get(img, len, off, &h, sizeof(h)))
		return false;
	if (h.hdr.tag != TAG_CNT_HDR && h.hdr.tag != TAG_CNT_HDR_V1_IN_V2)
		return false;
	if (h.hdr.version != CNT_VERSION_V1 && h.hdr.version != CNT_VERSION_V2)
		return false;
	clen = le16toh(h.hdr.length);
	if (clen < sizeof(h) || clen > len - off)
		return false;
	if (h.reserved != 0)
		return false;

	c->off = off;
	c->tag = h.hdr.tag;
	c->version = h.hdr.version;
	c->flags = le32toh(h.flags);
	c->srk_set = c->flags & (c->version == CNT_VERSION_V2 ?
				 CNT_FLAGS_SRK_SET_MASK_V2 : CNT_FLAGS_SRK_SET_MASK_V1);
	c->srk_id = (c->flags >> CNT_FLAGS_SRK_ID_SHIFT) & CNT_FLAGS_SRK_ID_MASK;
	c->sig_blk_offset = le16toh(h.sig_blk_offset);
	c->srk_off = 0;
	return true;
}

static int parse_sig_blk(const uint8_t *img, size_t len, struct container_t *c)
{
	struct ahab_sig_blk_t sb;
	uint8_t sb_version;
	size_t sb_off, srk_rel;

	if (!c->sig_blk_offset || c->sig_blk_offset > len - c->off) {
		error("    signature block offset 0x%x is outside the image",
		      c->sig_blk_offset);
		return -1;
	}

	sb_off = c->off + c->sig_blk_offset;
	sb_version = c->version == CNT_VERSION_V2 ? SIG_BLK_VERSION_V2 : SIG_BLK_VERSION_V1;
	if (!buf_get(img, len, sb_off, &sb, sizeof(sb)) ||
	    sb.hdr.tag != TAG_SIG_BLK || sb.hdr.version != sb_version) {
		error("    no valid signature block at 0x%zx", sb_off);
		return -1;
	}

	srk_rel = le16toh(sb.srk_offset);
	if (srk_rel > len - sb_off) {
		error("    SRK offset 0x%zx is outside the image", srk_rel);
		return -1;
	}

	c->srk_off = sb_off + srk_rel;
	return 0;
}

int image_validate(const uint8_t *img, size_t len, const struct key_t *key)
{
	unsigned int found = 0, checked = 0, failed = 0;
	struct container_t c;

	for (size_t off = 0; off < len; off += CNT_ALIGN) {
		if (!parse_container(img, len, off, &c))
			continue;

		found++;
		info("Container at 0x%zx: v%u, tag 0x%02x, flags 0x%08x, srk set %u, srk id %u",
		     c.off, c.version, c.tag, c.flags, c.srk_set, c.srk_id);

		switch (c.srk_set) {
		case SRK_SET_NXP:
			info("    NXP signed, skipped");
			continue;
		case SRK_SET_NONE:
			error("    container is NOT signed");
			failed++;
			continue;
		case SRK_SET_OEM:
			break;
		default:
			error("    unsupported SRK set %u", c.srk_set);
			failed++;
			continue;
		}

		checked++;

		if (c.tag == TAG_CNT_HDR_V1_IN_V2) {
			error("    v1-in-v2 containers are not supported");
			failed++;
			continue;
		}

		if (parse_sig_blk(img, len, &c))
			failed++;
		else if (check_revoked(&c, key))
			failed++;
		else if (c.version == CNT_VERSION_V2 ?
			 check_srk_v2(img, len, &c, key) :
			 check_srk_v1(img, len, &c, key))
			failed++;
	}

	if (!found) {
		error("No AHAB container found");
		return -1;
	}
	if (!checked) {
		error("No OEM signed container found");
		return -1;
	}

	info("%u container(s) found, %u OEM signed, %u failed", found, checked, failed);
	return failed ? -1 : 0;
}
