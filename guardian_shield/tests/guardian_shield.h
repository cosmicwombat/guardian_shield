/*
 * Host-test shim for guardian_shield.h.
 *
 * When compiling tests with -I. (tests/) before -I.. (guardian_shield/),
 * this file is found instead of the real guardian_shield.h, avoiding all
 * Flipper SDK includes.
 */
#include "test_stubs.h"
