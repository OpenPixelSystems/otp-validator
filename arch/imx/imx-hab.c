/*
 * NXP HABv4 signed image (i.MX6/7/8M).
 *
 * A HAB image starts with an IVT that points to a CSF (Command Sequence
 * File). The CSF's Install SRK command points to the SRK table embedded in
 * the CSF. The ROM accepts the image when
 *
 *   SHA-256(SHA-256(SRK entry 0) || ... || SHA-256(SRK entry n))
 *
 * matches the fused SRK hash. Entries that only hold a key hash (tag 0xEE)
 * contribute their digest directly.
 *
 * HAB headers are big endian (tag, length, param); IVT fields are little
 * endian.
 *
 * References: NXP spsdk (spsdk/image/hab) and U-Boot doc/imx/habv4.
 */

#include <endian.h>
#include <string.h>

#include "image.h"
#include "key.h"
#include "log.h"
#include "util.h"

#include "imx-hab.h"

const char *image_format_name = "HABv4";

/* The IVT is made of 32-bit words */
#define IVT_ALIGN		sizeof(uint32_t)

#define TAG_IVT			0xD1
#define TAG_CSF			0xD4
#define TAG_SRK_TABLE		0xD7
#define TAG_SRK_KEY_PUBLIC	0xE1
#define TAG_SRK_KEY_HASH	0xEE
#define TAG_CMD_INSTALL_KEY	0xBE

#define HAB_VERSION_MASK	0xF0
#define HAB_VERSION_4		0x40

#define CERT_FMT_SRK		0x03
#define HAB_ALG_SHA256		0x17

/* HABv4 SRK tables hold at most 4 keys (SRK0..SRK3) */
#define SRK_MAX_ENTRIES		4

struct hab_hdr_t {
	uint8_t tag;
	uint16_t length;	/* big endian, includes this header */
	uint8_t param;		/* version for segments, flags for commands */
} __attribute__((packed));

struct hab_ivt_t {
	struct hab_hdr_t hdr;
	uint32_t entry;
	uint32_t reserved1;
	uint32_t dcd;
	uint32_t boot_data;
	uint32_t self;		/* load address of this IVT */
	uint32_t csf;		/* load address of the CSF, 0: not signed */
	uint32_t reserved2;
} __attribute__((packed));

struct hab_cmd_install_key_t {
	struct hab_hdr_t hdr;
	uint8_t protocol;	/* certificate format */
	uint8_t algorithm;
	uint8_t src_index;	/* SRK: index of the SRK used */
	uint8_t tgt_index;
	uint32_t location;	/* big endian, SRK: SRK table offset from the CSF start */
} __attribute__((packed));

/*
 * Read a HAB header at 'off' with the expected tag and return its length,
 * or 0 when missing or out of bounds.
 */
static size_t get_hdr(const uint8_t *img, size_t len, size_t off, uint8_t tag,
		      struct hab_hdr_t *h)
{
	size_t hlen;

	if (!buf_get(img, len, off, h, sizeof(*h)) || h->tag != tag)
		return 0;

	hlen = be16toh(h->length);
	if (hlen < sizeof(*h) || hlen > len - off)
		return 0;
	return hlen;
}

/*
 * Compute the fused SRK hash of the SRK table at 'off'. The ROM can only
 * authenticate with SRK 'srk_index' when that entry exists and holds a full
 * public key: a hash-only entry stands in for a key that isn't there.
 */
static int srk_table_hash(const uint8_t *img, size_t len, size_t off,
			  unsigned int srk_index, uint8_t digest[SHA256_LEN])
{
	uint8_t hashes[SRK_MAX_ENTRIES * SHA256_LEN];
	bool srk_is_key = false;
	unsigned int n = 0;
	struct hab_hdr_t h;
	size_t tlen, end;

	tlen = get_hdr(img, len, off, TAG_SRK_TABLE, &h);
	if (!tlen || (h.param & HAB_VERSION_MASK) != HAB_VERSION_4) {
		error("    no valid SRK table at 0x%zx", off);
		return -1;
	}

	debug("    SRK table at 0x%zx, %zu bytes", off, tlen);

	end = off + tlen;
	for (off += sizeof(h); off < end; n++) {
		size_t elen;

		if (n == SRK_MAX_ENTRIES) {
			error("    SRK table has more than %d entries", SRK_MAX_ENTRIES);
			return -1;
		}

		if (buf_get(img, len, off, &h, sizeof(h)) && h.tag == TAG_SRK_KEY_HASH) {
			elen = get_hdr(img, end, off, TAG_SRK_KEY_HASH, &h);
			if (!elen || h.param != HAB_ALG_SHA256 ||
			    elen - sizeof(h) != SHA256_LEN) {
				error("    invalid SRK hash entry %u", n);
				return -1;
			}
			memcpy(&hashes[n * SHA256_LEN], img + off + sizeof(h), SHA256_LEN);
		} else {
			elen = get_hdr(img, end, off, TAG_SRK_KEY_PUBLIC, &h);
			if (!elen) {
				error("    invalid SRK entry %u at 0x%zx", n, off);
				return -1;
			}
			if (sha256(img + off, elen, &hashes[n * SHA256_LEN]))
				return -1;
			if (n == srk_index)
				srk_is_key = true;
		}

		debug("    SRK %u: %s, %zu bytes", n,
		      h.tag == TAG_SRK_KEY_HASH ? "hash" : "public key", elen);
		off += elen;
	}

	if (!n) {
		error("    SRK table is empty");
		return -1;
	}

	if (srk_index >= n) {
		error("    SRK %u is not in the SRK table (%u entries)", srk_index, n);
		return -1;
	}
	if (!srk_is_key) {
		error("    SRK %u is a hash-only entry, the ROM has no key to verify with",
		      srk_index);
		return -1;
	}

	return sha256(hashes, (size_t)n * SHA256_LEN, digest);
}

/* Check one Install SRK command of the CSF at 'csf' against the fuses */
static int check_install_srk(const uint8_t *img, size_t len, size_t csf,
			     const struct hab_cmd_install_key_t *cmd,
			     const struct key_t *key)
{
	uint8_t digest[SHA256_LEN];
	uint32_t location = be32toh(cmd->location);
	unsigned int srk = cmd->src_index;

	info("    Install SRK: SRK %u", srk);

	if (srk >= SRK_MAX_ENTRIES) {
		error("    invalid SRK index %u", srk);
		return -1;
	}
	if (cmd->algorithm != HAB_ALG_SHA256) {
		error("    unsupported SRK table hash algorithm 0x%02x", cmd->algorithm);
		return -1;
	}
	if (location > len - csf) {
		error("    SRK table offset 0x%08x is outside the image", location);
		return -1;
	}

	if (!key->revoked_valid) {
		info("    WARNING: '%s' key driver can't read SRK revocation, not checked",
		     key_driver_name);
	} else if (key->revoked & (1u << srk)) {
		error("    SRK %u is revoked in fuses", srk);
		return -1;
	}

	if (srk_table_hash(img, len, csf + location, srk, digest))
		return -1;

	return key_match(key, HAB_KEY_SRK_HASH, "SRK_HASH", digest, sizeof(digest));
}

/* Walk the CSF commands and check every Install SRK against the fuses */
static int check_csf(const uint8_t *img, size_t len, size_t csf, const struct key_t *key)
{
	unsigned int found = 0;
	struct hab_hdr_t h;
	size_t clen, end, off;
	int ret = 0;

	clen = get_hdr(img, len, csf, TAG_CSF, &h);
	if (!clen || (h.param & HAB_VERSION_MASK) != HAB_VERSION_4) {
		error("    no valid CSF at 0x%zx", csf);
		return -1;
	}

	end = csf + clen;
	for (off = csf + sizeof(h); off < end; ) {
		struct hab_cmd_install_key_t cmd;
		size_t cmdlen;

		if (!buf_get(img, end, off, &h, sizeof(h))) {
			error("    CSF command at 0x%zx out of bounds", off);
			return -1;
		}
		cmdlen = be16toh(h.length);
		if (cmdlen < sizeof(h) || cmdlen > end - off) {
			error("    invalid CSF command at 0x%zx", off);
			return -1;
		}

		if (h.tag == TAG_CMD_INSTALL_KEY && cmdlen >= sizeof(cmd) &&
		    buf_get(img, end, off, &cmd, sizeof(cmd)) && cmd.protocol == CERT_FMT_SRK) {
			found++;
			if (check_install_srk(img, len, csf, &cmd, key))
				ret = -1;
		}

		off += cmdlen;
	}

	if (!found) {
		error("    CSF has no Install SRK command");
		return -1;
	}
	return ret;
}

/* Returns true when a plausible IVT is at off */
static bool parse_ivt(const uint8_t *img, size_t len, size_t off, struct hab_ivt_t *ivt)
{
	if (!buf_get(img, len, off, ivt, sizeof(*ivt)))
		return false;
	if (ivt->hdr.tag != TAG_IVT || be16toh(ivt->hdr.length) != sizeof(*ivt))
		return false;
	if ((ivt->hdr.param & HAB_VERSION_MASK) != HAB_VERSION_4)
		return false;
	return ivt->reserved1 == 0 && ivt->reserved2 == 0 && ivt->self != 0;
}

int image_validate(const uint8_t *img, size_t len, const struct key_t *key)
{
	unsigned int found = 0, failed = 0;
	struct hab_ivt_t ivt;

	for (size_t off = 0; off < len; off += IVT_ALIGN) {
		uint32_t self, csf;
		size_t csf_off;

		if (!parse_ivt(img, len, off, &ivt))
			continue;

		found++;
		self = le32toh(ivt.self);
		csf = le32toh(ivt.csf);
		info("IVT at 0x%zx: version 0x%02x, self 0x%08x, csf 0x%08x",
		     off, ivt.hdr.param, self, csf);

		if (!csf) {
			error("    image is NOT signed");
			failed++;
			continue;
		}

		/* CSF location in the file, relative to where the IVT is loaded */
		if (csf < self || (size_t)(csf - self) >= len - off) {
			error("    CSF 0x%08x is outside the image", csf);
			failed++;
			continue;
		}
		csf_off = off + (size_t)(csf - self);

		if (check_csf(img, len, csf_off, key))
			failed++;
	}

	if (!found) {
		error("No HAB IVT found");
		return -1;
	}

	info("%u IVT(s) found, %u failed", found, failed);
	return failed ? -1 : 0;
}
