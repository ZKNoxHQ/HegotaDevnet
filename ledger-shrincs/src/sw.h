#pragma once
#include "status_words.h"

#define SW_BLIND_SIGNING_DISABLED 0xB00A /* same value as ecml-signer and ZKNOX-HW-FALCON */
#define SW_SLOT_EMPTY 0x6A88             /* no key in this slot: KEYGEN first */
#define SW_SLOT_IN_USE 0x6986            /* KEYGEN with another tree on an initialized slot */
#define SW_BAD_STATE 0x6A80              /* out-of-sequence command (review open, nothing approved, ...) */
#define SW_DENIED 0x6985                 /* rejected on the device */
