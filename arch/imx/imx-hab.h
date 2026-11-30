#ifndef _IMX_HAB_H_
#define _IMX_HAB_H_

/*
 * Key slots used between the i.MX key drivers and the HABv4 format.
 * The slot holds the SRK hash exactly as fused: the hash bytes in little
 * endian 32-bit word order, i.e. directly comparable with the digest.
 */
#define HAB_KEY_SRK_HASH	0

#endif /* _IMX_HAB_H_ */
