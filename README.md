# OTP Validator

## Description

Most secure boot systems have a public key or a set of hashes stored in their OTP memory / fuses which allows the ROM bootloader to validate the first stage bootloader image.
In a lot of systems, the first stage image is U-Boot SPL wrapped in some kind of format which can be validated by the ROM. With modern systems, it's typically possible to update these parts in the field.
Updating the first stage bootloader of course comes with a big risk of bricking the device. One common way to brick these first stages is by shipping a update which is signed with the wrong key.

This tool can be used to validate that an firmware packaged in an update is signed with a key that matches with the public half or hashes that are stored in OTP or the eFuses.

The annoying part is that each vendor has is own way of storing the key / hashes and usually a propriatary format for the first boot stage.

## Supported hardware

| Vendor | SoC | Image format | Key drivers | Details |
|--------|-----|--------------|-------------|---------|
| NXP | i.MX8M | HABv4 | `optee`, `ocotp` | [arch/imx](arch/imx/README.md) |
| NXP | i.MX95 | AHAB | `ele` | [arch/imx](arch/imx/README.md) |

## Design

The tool combines two concepts:

- **Key driver**: retrieves the public key(s) or key hash(es) from OTP/fuses into a `struct key_t` (`common/key.h`). A SoC can have several ways to do this, and each one lives in its own file: `arch/<soc-vendor>/<cpu>-key-<driver>.c`.
- **Image format**: parses the firmware image and validates it with `image_validate(img, len, const struct key_t *key)` (`common/image.h`). It lives in `arch/<soc-vendor>/<soc-vendor>-<image-name>.c`.

The SoC and the key driver are selected at compile time. `meson.build` maps each SoC to its vendor and image format.

```
common/                          main, key/image interfaces, helpers
arch/<soc-vendor>/README.md      vendor specific documentation
arch/<soc-vendor>/<cpu>-key-<driver>.c
arch/<soc-vendor>/<soc-vendor>-<image-name>.c
```

## Building

```sh
meson setup build -Dsoc=<soc> [-Dkey=<driver>]    # key driver defaults per SoC
ninja -C build
```

Depends on `libcrypto` (OpenSSL) for SHA-2. For a target build use a meson cross file as usual.

## Usage

```sh
otpv [-v] [-s <source>] <image>
```

- `<image>`: the boot image as it will be written (e.g. `flash.bin`).
- `-s <source>`: where the key driver reads from, e.g. a device or a raw fuse dump. The default depends on the key driver.
- `-v`: verbose output.

The exit status is 0 only when the image matches the fused key(s). Anything else is a failure, including "keys not readable" or "nothing to check". That way the update can be aborted before it bricks the device.

### What it does and doesn't guarantee

`otpv` catches an image that is signed with the wrong key, or that the ROM can't authenticate with any fused key. It does not verify the signature or the image hashes, so a correctly keyed image with a corrupt signature still passes. It is a "right key?" check, not a "will it boot?" check.

### Using it in an updater

- **Check the bytes you flash.** Copy the image to a location that only the updater can write (e.g. a private tmpfs), run `otpv` on that copy and flash that same copy. If you validate a file and then flash a path that someone else can still change, the check means nothing.
- **Never take `-s` from the update.** The key source decides what counts as "fused". If the update package can point `-s` at a fuse dump of its choosing, any image passes. Use the default or a fixed value from the device configuration.
- Treat any non-zero exit status as "do not flash".

## Tests

```sh
meson setup build-tests -Dkey=none
meson test -C build-tests
```

The tests don't depend on `-Dsoc` or BSP headers (`-Dkey=none` skips building `otpv`): every image format is built against a stub key driver and checked with generated images (`tests/test-<vendor>-<format>.c`). A replay test also runs every image in `tests/corpus/<vendor>-<format>/` through the parser. When the compiler supports it, the tests are built with AddressSanitizer and UndefinedBehaviorSanitizer.

The image parsers handle untrusted input, so fuzz them after changing one (needs clang):

```sh
CC=clang meson setup build-fuzz -Dfuzz=true
ninja -C build-fuzz
mkdir -p corpus-hab
build-fuzz/fuzz-imx-hab -close_fd_mask=1 -max_len=16384 corpus-hab tests/corpus/imx-hab
```

Add any crashing input to `tests/corpus/<vendor>-<format>/` once it is fixed, so the replay test keeps it fixed.

## Adding support

- **New key driver for an existing SoC:** add `arch/<vendor>/<cpu>-key-<driver>.c` implementing `key_read()`, `key_driver_name` and `key_default_source`. Then add `<driver>` to the `key` choices in `meson_options.txt`.
- **New SoC:** add it to the `socs` table in `meson.build` (vendor, image format, default key driver) and to the `soc` choices, then add its key driver(s). A new image format is one more `arch/<vendor>/<vendor>-<image-name>.c`, plus an entry in `test_formats` in `meson.build`, a `tests/test-<vendor>-<image-name>.c` and a seed corpus. Document vendor specifics in `arch/<vendor>/README.md`.
