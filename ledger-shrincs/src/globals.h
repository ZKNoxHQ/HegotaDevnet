#pragma once
#include <stdint.h>
#include "ux.h"
#include "io.h"
#include "types.h"
#include "constants.h"
#include "shrincs/shrincs.h"

/* One SHRINCS key per slot. The state counter lives here and nowhere else:
 * it is written (incremented) BEFORE a stateful signature is computed. */
typedef struct {
    uint8_t magic;      /* SLOT_MAGIC once the key exists */
    uint8_t shape;      /* 0 unbalanced (UXMSS), 1 balanced (BXMSS) */
    uint8_t depth;
    uint8_t exhausted;  /* 1: stateful path closed for good (all leaves used, or restored without state) */
    uint32_t next_ctr;  /* next unused stateful counter */
    uint8_t pk[SHRINCS_PK_SIZE];
} shrincs_slot_t;

typedef struct internal_storage_t {
    uint8_t blind_signing_allowed; /* opt-in, OFF on install */
    uint8_t initialized;           /* N_STORAGE_MAGIC */
    uint8_t reserved[2];
    shrincs_slot_t slots[SHRINCS_SLOTS];
} internal_storage_t;

extern const internal_storage_t N_storage_real;
#define N_storage (*(volatile internal_storage_t *) PIC(&N_storage_real))
#define N_STORAGE_MAGIC 0x5C
#define SLOT_MAGIC 0xA5
#define BLIND_SIGNING_ALLOWED() (N_storage.blind_signing_allowed == 0x01)

typedef enum {
    ST_IDLE = 0,
    ST_REVIEW_KEYGEN, /* keygen review open: the computed key waits for approval */
    ST_REVIEW_SIGN,   /* signature review open */
    ST_APPROVED,      /* signature approved, SIGN_RUN expected */
    ST_SIG_READY      /* signature in sig[], GET_SIG */
} shrincs_state_e;

typedef struct {
    shrincs_key_t key; /* seeds of the current operation, wiped after use */
    uint8_t sig[SHRINCS_SL_SIG_SIZE];
    uint16_t sig_len;
    uint8_t msg[32];
    uint8_t state;
    uint8_t slot;
    uint8_t stateless; /* signature under review / approved is stateless */
    uint32_t ctr;      /* stateful counter shown in the review */
    /* keygen under review */
    uint8_t kg_shape, kg_depth;
    uint32_t kg_start;
    uint8_t kg_pk[SHRINCS_PK_SIZE];
    /* review strings */
    char hash_hex[65];
    char line1[48];
    char line2[48];
    char line3[48];
} shrincs_ram_t;

extern shrincs_ram_t G_shrincs;
