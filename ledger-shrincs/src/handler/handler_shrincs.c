/* SHRINCS APDU handlers.
 *
 * State safety (the one rule of a stateful hash-based signer): a stateful
 * leaf is used at most once. The next counter of each slot lives in NVM and
 * is incremented (nvm_write) BEFORE the signature that uses it is computed;
 * a signature that is lost after that (unplugged device, host error) wastes
 * the leaf, never reuses it. The host cannot choose the counter: it can only
 * ask for the stateless path (P2 = 1), which needs no state.
 *
 * Flows:
 *   KEYGEN  (APDU)  derive seed, compute the key (~287k hashes), show review
 *           (UI)    approve -> NVM slot written, response = GET_INFO; reject -> 6985
 *   SIGN    (APDU)  needs Blind signing ON (else B00A); show review (mode, counter, hash)
 *           (UI)    approve -> 9000 (nothing computed yet); reject -> 6985
 *   SIGN_RUN(APDU)  stateful: NVM counter + 1 first, then compute; stateless: compute.
 *                   Response = signature length (2 bytes BE). Computed in APDU context:
 *                   the UI callbacks run on the small Stax / Flex stack.
 *   GET_SIG (APDU)  P1 = chunk index, 250 bytes per chunk.
 */
#include <string.h>
#include "os.h"
#include "io.h"
#include "nbgl_use_case.h"
#include "globals.h"
#include "sw.h"
#include "menu.h"
#include "display.h"
#include "handler_shrincs.h"
#include "zknox/derive.h"
#include "shrincs/shrincs.h"
#include "shrincs/sh_sha256.h"

#define INFO_LEN (1 + 1 + 1 + 1 + 4 + 4 + SHRINCS_PK_SIZE)

static void put32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t) (v >> 24);
    p[1] = (uint8_t) (v >> 16);
    p[2] = (uint8_t) (v >> 8);
    p[3] = (uint8_t) v;
}

static void wipe_key(void) {
    explicit_bzero(&G_shrincs.key, sizeof G_shrincs.key);
}

static void reset_all(void) {
    wipe_key();
    explicit_bzero(G_shrincs.sig, sizeof G_shrincs.sig);
    G_shrincs.sig_len = 0;
    G_shrincs.state = ST_IDLE;
}

/* status(1: 0 empty, 1 ready) shape depth exhausted next_ctr(4) capacity(4) pk(48) */
static void info_of(uint8_t slot, uint8_t out[INFO_LEN]) {
    memset(out, 0, INFO_LEN);
    volatile shrincs_slot_t *s = &N_storage.slots[slot];
    if (s->magic != SLOT_MAGIC) return;
    out[0] = 1;
    out[1] = s->shape;
    out[2] = s->depth;
    out[3] = s->exhausted;
    put32(out + 4, s->next_ctr);
    put32(out + 8, shrincs_sf_capacity(s->shape, s->depth));
    for (int i = 0; i < SHRINCS_PK_SIZE; i++) out[12 + i] = s->pk[i];
}

int handler_shrincs_get_info(uint8_t p1, uint8_t p2, size_t lc) {
    uint8_t out[INFO_LEN];
    if (p1 >= SHRINCS_SLOTS || p2 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);
    if (lc != 0) return io_send_sw(SWO_WRONG_DATA_LENGTH);
    info_of(p1, out);
    return io_send_response_pointer(out, INFO_LEN, SWO_SUCCESS);
}

/* Derives the slot's seed and initializes G_shrincs.key with its stored or requested structure. */
static int load_key(uint8_t slot, uint8_t shape, uint8_t depth) {
    uint8_t seed[48];
    int ok = shrincs_derive_seed(slot, seed) && shrincs_key_init(&G_shrincs.key, seed, shape, depth);
    explicit_bzero(seed, sizeof seed);
    return ok;
}

static bool busy(void) {
    return G_shrincs.state == ST_REVIEW_KEYGEN || G_shrincs.state == ST_REVIEW_SIGN;
}

int handler_shrincs_keygen(uint8_t p1, uint8_t p2, const uint8_t *data, size_t lc) {
    if (p1 >= SHRINCS_SLOTS || p2 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);
    if (lc != 6 || data == NULL) return io_send_sw(SWO_WRONG_DATA_LENGTH);
    if (busy()) return io_send_sw(SW_BAD_STATE);
    uint8_t shape = data[0], depth = data[1];
    uint32_t start = ((uint32_t) data[2] << 24) | ((uint32_t) data[3] << 16) | ((uint32_t) data[4] << 8) | data[5];
    volatile shrincs_slot_t *s = &N_storage.slots[p1];
    if (s->magic == SLOT_MAGIC) {
        /* idempotent for the same tree; never re-created, so the counter never goes back */
        if (s->shape != shape || s->depth != depth) return io_send_sw(SW_SLOT_IN_USE);
        return handler_shrincs_get_info(p1, 0, 0);
    }
    reset_all();
    if (!load_key(p1, shape, depth)) {
        wipe_key();
        return io_send_sw(SWO_INCORRECT_DATA);
    }
    if (start != 0xFFFFFFFFu && start > shrincs_sf_capacity(shape, depth)) {
        wipe_key();
        return io_send_sw(SWO_INCORRECT_DATA);
    }
    ui_display_spinner("Computing\nSHRINCS key");
    shrincs_compute_sl_root(&G_shrincs.key);
    shrincs_compute_sf_root(&G_shrincs.key);
    shrincs_public_key(&G_shrincs.key, G_shrincs.kg_pk);
    wipe_key();
    G_shrincs.slot = p1;
    G_shrincs.kg_shape = shape;
    G_shrincs.kg_depth = depth;
    G_shrincs.kg_start = start;
    G_shrincs.state = ST_REVIEW_KEYGEN;
    if (ui_display_shrincs_keygen() != 0) {
        G_shrincs.state = ST_IDLE;
        return io_send_sw(SW_BAD_STATE);
    }
    return 0; /* the response is sent by shrincs_keygen_choice */
}

void shrincs_keygen_choice(bool approve) {
    if (G_shrincs.state != ST_REVIEW_KEYGEN) return;
    G_shrincs.state = ST_IDLE;
    if (!approve) {
        explicit_bzero(G_shrincs.kg_pk, sizeof G_shrincs.kg_pk);
        io_send_sw(SW_DENIED);
        return;
    }
    shrincs_slot_t slot;
    memset(&slot, 0, sizeof slot);
    slot.magic = SLOT_MAGIC;
    slot.shape = G_shrincs.kg_shape;
    slot.depth = G_shrincs.kg_depth;
    if (G_shrincs.kg_start == 0xFFFFFFFFu) {
        slot.exhausted = 1;
        slot.next_ctr = shrincs_sf_capacity(slot.shape, slot.depth);
    } else {
        slot.next_ctr = G_shrincs.kg_start;
        slot.exhausted = slot.next_ctr >= shrincs_sf_capacity(slot.shape, slot.depth);
    }
    memcpy(slot.pk, G_shrincs.kg_pk, SHRINCS_PK_SIZE);
    nvm_write((void *) &N_storage.slots[G_shrincs.slot], &slot, sizeof slot);
    uint8_t out[INFO_LEN];
    info_of(G_shrincs.slot, out);
    io_send_response_pointer(out, INFO_LEN, SWO_SUCCESS);
}

int handler_shrincs_sign(uint8_t p1, uint8_t p2, const uint8_t *data, size_t lc) {
    if (p1 >= SHRINCS_SLOTS || p2 > 1) return io_send_sw(SWO_INCORRECT_P1_P2);
    if (lc != 32 || data == NULL) return io_send_sw(SWO_WRONG_DATA_LENGTH);
    if (busy()) return io_send_sw(SW_BAD_STATE);
    volatile shrincs_slot_t *s = &N_storage.slots[p1];
    if (s->magic != SLOT_MAGIC) return io_send_sw(SW_SLOT_EMPTY);
    reset_all();
    if (!BLIND_SIGNING_ALLOWED()) return io_send_sw(SW_BLIND_SIGNING_DISABLED);
    memcpy(G_shrincs.msg, data, 32);
    G_shrincs.slot = p1;
    uint32_t cap = shrincs_sf_capacity(s->shape, s->depth);
    G_shrincs.stateless = (p2 == 1 || s->exhausted || s->next_ctr >= cap) ? 1 : 0;
    G_shrincs.ctr = s->next_ctr;
    G_shrincs.state = ST_REVIEW_SIGN;
    if (ui_display_shrincs_sign() != 0) {
        G_shrincs.state = ST_IDLE;
        return io_send_sw(SW_BAD_STATE);
    }
    return 0; /* the response is sent by shrincs_sign_choice */
}

void shrincs_sign_choice(bool approve) {
    if (G_shrincs.state != ST_REVIEW_SIGN) return;
    if (!approve) {
        G_shrincs.state = ST_IDLE;
        explicit_bzero(G_shrincs.msg, sizeof G_shrincs.msg);
        io_send_sw(SW_DENIED);
        return;
    }
    G_shrincs.state = ST_APPROVED;
    io_send_sw(SWO_SUCCESS);
}

int handler_shrincs_sign_run(uint8_t p1, uint8_t p2, size_t lc) {
    if (p1 >= SHRINCS_SLOTS || p2 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);
    if (lc != 0) return io_send_sw(SWO_WRONG_DATA_LENGTH);
    if (G_shrincs.state != ST_APPROVED || G_shrincs.slot != p1) return io_send_sw(SW_BAD_STATE);
    volatile shrincs_slot_t *s = &N_storage.slots[p1];
    G_shrincs.state = ST_IDLE; /* one computation per approval, whatever happens next */
    if (s->magic != SLOT_MAGIC) return io_send_sw(SW_SLOT_EMPTY);
    uint8_t shape = s->shape, depth = s->depth;
    uint32_t cap = shrincs_sf_capacity(shape, depth);
    uint32_t ctr = 0;
    bool stateless = G_shrincs.stateless;
    if (!stateless) {
        ctr = s->next_ctr;
        /* the approved counter must still be the next one */
        if (ctr != G_shrincs.ctr || s->exhausted || ctr >= cap) return io_send_sw(SW_BAD_STATE);
        /* burn the leaf in NVM first */
        uint32_t next = ctr + 1;
        uint8_t ex = next >= cap ? 1 : 0;
        nvm_write((void *) &N_storage.slots[p1].next_ctr, &next, sizeof next);
        nvm_write((void *) &N_storage.slots[p1].exhausted, &ex, 1);
        if (N_storage.slots[p1].next_ctr != next) return io_send_sw(SW_BAD_STATE);
    }
    uint8_t pk[SHRINCS_PK_SIZE];
    if (!load_key(p1, shape, depth)) {
        wipe_key();
        return io_send_sw(SWO_INCORRECT_DATA);
    }
    /* roots from the stored public key (saves ~287k hashes per signature) */
    for (int i = 0; i < SHRINCS_PK_SIZE; i++) pk[i] = s->pk[i];
    if (memcmp(pk, G_shrincs.key.pk_seed, 16) != 0) {
        wipe_key();
        return io_send_sw(SWO_INCORRECT_DATA);
    }
    memcpy(G_shrincs.key.sl_root, pk + 16, 16);
    memcpy(G_shrincs.key.sf_root, pk + 32, 16);
    ui_display_spinner(stateless ? "Signing\n(stateless)" : "Signing");
    size_t n = stateless ? shrincs_sign_sl(&G_shrincs.key, G_shrincs.msg, 32, NULL, 0, NULL, G_shrincs.sig)
                         : shrincs_sign_sf(&G_shrincs.key, ctr, G_shrincs.msg, 32, NULL, 0, G_shrincs.sig);
    wipe_key();
    explicit_bzero(G_shrincs.msg, sizeof G_shrincs.msg);
    if (n == 0 || n > sizeof G_shrincs.sig) {
        ui_display_status(false);
        return io_send_sw(SW_BAD_STATE);
    }
    G_shrincs.sig_len = (uint16_t) n;
    G_shrincs.state = ST_SIG_READY;
    ui_display_status(true);
    uint8_t out[2] = {(uint8_t) (n >> 8), (uint8_t) n};
    return io_send_response_pointer(out, 2, SWO_SUCCESS);
}

int handler_shrincs_get_sig(uint8_t p1, uint8_t p2, size_t lc) {
    if (p2 != 0) return io_send_sw(SWO_INCORRECT_P1_P2);
    if (lc != 0) return io_send_sw(SWO_WRONG_DATA_LENGTH);
    if (G_shrincs.state != ST_SIG_READY) return io_send_sw(SW_BAD_STATE);
    size_t off = (size_t) p1 * SIG_CHUNK;
    if (off >= G_shrincs.sig_len) return io_send_sw(SWO_INCORRECT_P1_P2);
    size_t n = G_shrincs.sig_len - off;
    if (n > SIG_CHUNK) n = SIG_CHUNK;
    return io_send_response_pointer(G_shrincs.sig + off, n, SWO_SUCCESS);
}
