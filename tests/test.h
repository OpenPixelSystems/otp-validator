#ifndef _TEST_H_
#define _TEST_H_

#include <endian.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>

/*
 * Minimal test helpers. A test program runs its cases, reports each one
 * and exits non-zero when any failed (see test_report()).
 */

extern unsigned int test_failed;
extern unsigned int test_run;

/* 'ret' is what image_validate() returned, 'want_ok' whether it should accept */
static inline void test_expect(const char *name, int ret, bool want_ok)
{
	bool ok = want_ok ? ret == 0 : ret != 0;

	test_run++;
	if (!ok)
		test_failed++;
	printf("%s %s (expected %s, got %s)\n\n", ok ? "PASS" : "FAIL", name,
	       want_ok ? "accept" : "reject", ret ? "reject" : "accept");
}

static inline int test_report(void)
{
	printf("%u/%u passed\n", test_run - test_failed, test_run);
	return test_failed ? 1 : 0;
}

static inline void put_be16(uint8_t *p, uint16_t v) { v = htobe16(v); memcpy(p, &v, sizeof(v)); }
static inline void put_be32(uint8_t *p, uint32_t v) { v = htobe32(v); memcpy(p, &v, sizeof(v)); }
static inline void put_le16(uint8_t *p, uint16_t v) { v = htole16(v); memcpy(p, &v, sizeof(v)); }
static inline void put_le32(uint8_t *p, uint32_t v) { v = htole32(v); memcpy(p, &v, sizeof(v)); }

#endif /* _TEST_H_ */
