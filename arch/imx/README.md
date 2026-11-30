# NXP i.MX

| SoC | Image format | Key drivers (default first) |
|-----|--------------|-----------------------------|
| i.MX8M (8MQ/8MM/8MN/8MP) | HABv4 (`imx-hab.c`) | `optee` (`imx8m-key-optee.c`), `ocotp` (`imx8m-key-ocotp.c`) |
| i.MX95 | AHAB (`imx-ahab.c`) | `ele` (`imx95-key-ele.c`) |

```sh
meson setup build -Dsoc=imx8m          # key driver: optee (or -Dkey=ocotp)
meson setup build -Dsoc=imx95          # key driver: ele
```

The key slot layout shared by the key drivers and the formats is defined in `imx-hab.h` and `imx-ahab.h`. The i.MX8M fuse layout shared by its key drivers is in `imx8m-fuse.h`. The slots hold the hashes exactly as fused: hash bytes in little-endian 32-bit word order.

## HABv4 format (`imx-hab.c`)

The format scans the image for IVTs (4-byte aligned) and follows each one to its CSF. For every Install SRK command in the CSF, it rebuilds the SRK hash from the embedded SRK table and compares it with the fuses:

```
SRK_HASH = SHA-256(SHA-256(SRK entry 0) || ... || SHA-256(SRK entry n))
```

Hash-only SRK entries (tag 0xEE) contribute their stored digest. They stand in for keys that aren't in the image, so the ROM can't authenticate with them. An Install SRK that selects a hash-only entry, or an index past the end of the table, fails. An IVT without a CSF counts as unsigned and fails.

## AHAB format (`imx-ahab.c`)

The format scans the image at 1 KiB alignment for AHAB containers. NXP-signed containers (ELE firmware) are skipped. Every OEM-signed container is checked:

| Container | SRK hash | Key slot |
|-----------|----------|----------|
| v1 (i.MX95 A0/A1) | SHA-256 of the SRK table | SRKH (first 32 bytes) |
| v2 (i.MX95 B0) | SHA-512 of SRK table 0 | SRKH |
| v2 (i.MX95 B0), PQC | SHA-512 of SRK table 1 | PQC_SRKH |

i.MX8QM/8QXP also use AHAB v1, but with SHA-512. That is not supported yet.

## Key drivers

| Driver | Source | Key | Revocation |
|--------|--------|-----|------------|
| `imx8m-key-optee` | OP-TEE OCOTP PTA via libteec; `-s` is the `TEEC_InitializeContext()` name (default `optee-tz`) | SRK_HASH: `PTA_OCOTP_CMD_READ_FUSE` on bank 6 words 0..3 + bank 7 words 0..3 | not checked |
| `imx8m-key-ocotp` | `/sys/bus/nvmem/devices/imx-ocotp0/nvmem` (mainline `imx-ocotp`) or a fuse dump | SRK_HASH: bank 6 words 0..3 + bank 7 words 0..3 (nvmem words 24..31) | not checked |
| `imx95-key-ele` | `/dev/hsm0_ch0` (NXP `se_ctrl`) | ELE Get Info: SRKH + PQC_SRKH | not available |

When a driver can't read the revocation fuses, the format prints a warning and skips that check.

There is no OCOTP driver for the i.MX9 family. The `imx-ocotp-ele` nvmem driver returns zeros for the ELE fuses that hold the SRK hash on i.MX93/95.

### `optee` and the BSP

The `optee` key driver doesn't need the Linux `imx-ocotp` driver. OP-TEE reads the OCOTP shadow registers itself through its OCOTP pseudo TA (`core/pta/imx/ocotp.c`, upstream and NXP). OP-TEE must be built with `CFG_IMX_OCOTP=y`, which is the default for i.MX8M.

The driver needs the following from the BSP. Configure stops with an error if either is missing:

- libteec (`optee-client`), found through its `teec` pkg-config file.
- `<pta_imx_ocotp.h>` from the OP-TEE TA dev kit. With Yocto, add `optee-os-tadevkit` to `DEPENDS` and build with `-Dc_args=-I${STAGING_INCDIR}/optee/export-user_ta/include`.

### `ele` and the kernel headers

The `ele` key driver needs `<linux/se_ioctl.h>` from the NXP `linux-imx` kernel uapi headers, and the BSP must supply it. Configure stops with an error if it is missing. Neither mainline `linux-libc-headers` nor meta-freescale's `linux-imx-headers` installs it by default. With Yocto, for example:

```
# linux-imx-headers_%.bbappend
IMX_UAPI_HEADERS:append = " se_ioctl.h"
```

Then add `linux-imx-headers` to `DEPENDS` and build with `-Dc_args=-I${STAGING_INCDIR}/imx`. Outside Yocto, point `-I` at the `usr/include` from `make headers_install` of the `linux-imx` tree. Don't use the raw source tree: its `__user` annotations are only stripped by `headers_install`.

## Limitations

- The tool only checks that the image is signed with the fused key. It does not verify the signature itself or the image hashes.
- AHAB v2: with one SRK table in the image and PQC_SRKH fused, the image is accepted. Whether the ELE then requires the PQC table is not confirmed.
- i.MX8MQ: `flash.bin` starts with the NXP-signed HDMI firmware. If it carries its own IVT/CSF, it will be checked against the OEM fuses and fail.
