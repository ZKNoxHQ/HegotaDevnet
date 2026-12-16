#include <stdbool.h>
#include <stdint.h>
#include <string.h>
#include <stdio.h>
#include "os.h"
#include "glyphs.h"
#include "nbgl_use_case.h"
#include "format.h"
#include "globals.h"
#include "display.h"
#include "menu.h"
#include "handler_shrincs.h"
#include "shrincs/shrincs.h"
#include "shrincs/sh_sha256.h"

static nbgl_contentTagValue_t pairs[4];
static nbgl_contentTagValueList_t pairList;

static void u32_to_str(uint32_t v, char *out, size_t n) {
    char tmp[11];
    int i = 0;
    do {
        tmp[i++] = (char) ('0' + v % 10);
        v /= 10;
    } while (v && i < 10);
    size_t j = 0;
    while (i > 0 && j + 1 < n) out[j++] = tmp[--i];
    out[j] = 0;
}

static void cat(char *dst, size_t n, const char *src) {
    size_t l = strlen(dst);
    while (*src && l + 1 < n) dst[l++] = *src++;
    dst[l] = 0;
}

static void tree_text(uint8_t shape, uint8_t depth, char *out, size_t n) {
    char num[12];
    out[0] = 0;
    cat(out, n, shape == SHRINCS_SHAPE_UNBALANCED ? "Unbalanced, " : "Balanced, ");
    u32_to_str(shrincs_sf_capacity(shape, depth), num, sizeof num);
    cat(out, n, num);
    cat(out, n, " stateful signatures");
}

static void review_status_done(void) {
    ui_menu_main();
}

/* ---- key generation ---------------------------------------------------------------------------- */
static void keygen_choice(bool confirm) {
    shrincs_keygen_choice(confirm);
    nbgl_useCaseReviewStatus(confirm ? STATUS_TYPE_ADDRESS_VERIFIED : STATUS_TYPE_ADDRESS_REJECTED,
                             review_status_done);
}

int ui_display_shrincs_keygen(void) {
    char num[12];
    uint8_t fp[32];
    /* key fingerprint: SHA-256(pk)[0:8], the host shows the same */
    sh_sha256(G_shrincs.kg_pk, SHRINCS_PK_SIZE, fp);
    if (format_hex(fp, 8, G_shrincs.hash_hex, sizeof G_shrincs.hash_hex) == -1) return -1;

    G_shrincs.line1[0] = 0;
    cat(G_shrincs.line1, sizeof G_shrincs.line1, "Slot ");
    u32_to_str(G_shrincs.slot, num, sizeof num);
    cat(G_shrincs.line1, sizeof G_shrincs.line1, num);
    tree_text(G_shrincs.kg_shape, G_shrincs.kg_depth, G_shrincs.line2, sizeof G_shrincs.line2);
    G_shrincs.line3[0] = 0;
    if (G_shrincs.kg_start == 0xFFFFFFFFu) {
        cat(G_shrincs.line3, sizeof G_shrincs.line3, "Disabled (restored key)");
    } else {
        cat(G_shrincs.line3, sizeof G_shrincs.line3, "Next leaf ");
        u32_to_str(G_shrincs.kg_start, num, sizeof num);
        cat(G_shrincs.line3, sizeof G_shrincs.line3, num);
    }
    memset(pairs, 0, sizeof pairs);
    pairs[0].item = "Key";
    pairs[0].value = G_shrincs.line1;
    pairs[1].item = "Tree";
    pairs[1].value = G_shrincs.line2;
    pairs[2].item = "Stateful path";
    pairs[2].value = G_shrincs.line3;
    pairs[3].item = "Fingerprint";
    pairs[3].value = G_shrincs.hash_hex;
    memset(&pairList, 0, sizeof pairList);
    pairList.nbPairs = 4;
    pairList.pairs = pairs;
    pairList.wrapping = true;
    nbgl_useCaseReview(TYPE_OPERATION,
                       &pairList,
                       &ICON_APP_ZKNOX,
                       "Create SHRINCS key",
                       NULL,
                       "Create this\nSHRINCS key?",
                       keygen_choice);
    return 0;
}

/* ---- signature ---------------------------------------------------------------------------------- */
static void sign_choice(bool confirm) {
    shrincs_sign_choice(confirm);
    if (!confirm) {
        nbgl_useCaseReviewStatus(STATUS_TYPE_TRANSACTION_REJECTED, review_status_done);
    } else {
        ui_display_spinner("Waiting for host");
    }
}

int ui_display_shrincs_sign(void) {
    char num[12];
    if (format_hex(G_shrincs.msg, 32, G_shrincs.hash_hex, sizeof G_shrincs.hash_hex) == -1) return -1;
    volatile shrincs_slot_t *s = &N_storage.slots[G_shrincs.slot];
    G_shrincs.line1[0] = 0;
    cat(G_shrincs.line1, sizeof G_shrincs.line1, "Slot ");
    u32_to_str(G_shrincs.slot, num, sizeof num);
    cat(G_shrincs.line1, sizeof G_shrincs.line1, num);
    G_shrincs.line2[0] = 0;
    if (G_shrincs.stateless) {
        cat(G_shrincs.line2, sizeof G_shrincs.line2, "Stateless (slow)");
    } else {
        cat(G_shrincs.line2, sizeof G_shrincs.line2, "Stateful, ");
        u32_to_str(G_shrincs.ctr + 1, num, sizeof num);
        cat(G_shrincs.line2, sizeof G_shrincs.line2, num);
        cat(G_shrincs.line2, sizeof G_shrincs.line2, " of ");
        u32_to_str(shrincs_sf_capacity(s->shape, s->depth), num, sizeof num);
        cat(G_shrincs.line2, sizeof G_shrincs.line2, num);
    }
    memset(pairs, 0, sizeof pairs);
    pairs[0].item = "Key";
    pairs[0].value = G_shrincs.line1;
    pairs[1].item = "Signature";
    pairs[1].value = G_shrincs.line2;
    pairs[2].item = "Hash";
    pairs[2].value = G_shrincs.hash_hex;
    memset(&pairList, 0, sizeof pairList);
    pairList.nbPairs = 3;
    pairList.pairs = pairs;
    pairList.wrapping = true;
    nbgl_useCaseReviewBlindSigning(TYPE_TRANSACTION,
                                   &pairList,
                                   &ICON_APP_ZKNOX,
                                   "Review\nSHRINCS signature",
                                   NULL,
                                   "Sign hash with\nSHRINCS?",
                                   NULL,
                                   sign_choice);
    return 0;
}

void ui_display_spinner(const char *text) {
    nbgl_useCaseSpinner(text);
}

void ui_display_status(bool ok) {
    nbgl_useCaseReviewStatus(ok ? STATUS_TYPE_TRANSACTION_SIGNED : STATUS_TYPE_TRANSACTION_REJECTED,
                             review_status_done);
}
