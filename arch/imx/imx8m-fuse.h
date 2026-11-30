#ifndef _IMX8M_FUSE_H_
#define _IMX8M_FUSE_H_

#include "util.h"

/*
 * i.MX8M OCOTP layout, shared by the i.MX8M key drivers.
 *
 * SRK_HASH[255:0] is fused in bank 6 words 0..3 and bank 7 words 0..3,
 * 4 words per bank (OCOTP shadow registers 0x580..0x5F0).
 */
#define FUSE_WORDS_PER_BANK	4
#define FUSE_SRK_HASH_BANK	6
#define FUSE_SRK_HASH_LEN	SHA256_LEN

typedef uint32_t fuse_word_t;

#define FUSE_SRK_HASH_WORDS	(FUSE_SRK_HASH_LEN / sizeof(fuse_word_t))

/* Linear fuse word index, as exposed by the imx-ocotp nvmem driver */
#define FUSE_WORD(bank, word)	((bank) * FUSE_WORDS_PER_BANK + (word))

#endif /* _IMX8M_FUSE_H_ */
