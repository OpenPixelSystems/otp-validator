/*
 * What main.c and the key driver normally provide. Tests and fuzz targets
 * link an image format against this instead, so they don't depend on the
 * SoC or key driver that is configured.
 */

#include <stdbool.h>

bool log_verbose = true;

const char *key_driver_name = "test";
const char *key_default_source = "test";

unsigned int test_failed;
unsigned int test_run;
