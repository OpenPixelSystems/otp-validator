#ifndef _IMX_AHAB_H_
#define _IMX_AHAB_H_

/*
 * Key slots used between the i.MX key drivers and the AHAB format.
 * The slots hold the SRK hashes exactly as fused: the hash bytes in little
 * endian 32-bit word order, i.e. directly comparable with the digest.
 */
#define AHAB_KEY_SRKH		0	/* SRK table 0 hash */
#define AHAB_KEY_PQC_SRKH	1	/* SRK table 1 (PQC) hash */

#endif /* _IMX_AHAB_H_ */
