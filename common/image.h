#ifndef _IMAGE_H_
#define _IMAGE_H_

#include <stddef.h>
#include <stdint.h>

#include "key.h"

/*
 * Image format: implemented by arch/<vendor>/<vendor>-<image-name>.c.
 * Exactly one is linked in, selected at compile time.
 */
extern const char *image_format_name;

/*
 * Check that the image in img[0..len) would be accepted by a device with
 * 'key' fused. Returns 0 when accepted, non-zero otherwise.
 */
int image_validate(const uint8_t *img, size_t len, const struct key_t *key);

#endif /* _IMAGE_H_ */
