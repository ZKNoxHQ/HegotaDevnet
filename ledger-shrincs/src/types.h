#pragma once
#include <stddef.h>
#include <stdint.h>

typedef enum {
    GET_VERSION = 0x03,
    GET_APP_NAME = 0x04,
    SET_SETTING = 0x0D,      /* test-only (HAVE_TEST_INS): P1 = setting id, P2 = value */
    SHRINCS_GET_INFO = 0x60, /* P1 = slot */
    SHRINCS_KEYGEN = 0x61,   /* P1 = slot, data = shape(1) depth(1) start_ctr(4, BE; 0xFFFFFFFF = stateless only) */
    SHRINCS_SIGN = 0x62,     /* P1 = slot, P2 = 0 auto / 1 stateless, data = 32-byte message */
    SHRINCS_SIGN_RUN = 0x63, /* P1 = slot: computes the approved signature, returns its length (2, BE) */
    SHRINCS_GET_SIG = 0x64   /* P1 = chunk index (250 bytes each) */
} command_e;
