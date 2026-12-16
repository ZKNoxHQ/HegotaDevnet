/* stdin/stdout APDU server around the unmodified ZKNOX-HW-FALCON handlers (tools/sim shim).
 * One APDU per line in hex (CLA INS P1 P2 Lc data); answers one line: hex(data || SW).
 *
 * App >= 2.4.0: SIGN_ALL opens an on-device review and is answered from its callback. The review
 * screen is simulated here; FALCON_SIM_UI selects the user:
 *   approve (default) / reject   answered at once;
 *   ask                          the server prints "REVIEW <logn> <hash hex> <rng|host>" instead of
 *                                the response, then reads one line, "approve" or "reject", and only
 *                                then prints the SIGN_ALL response.
 * Blind signing starts OFF like on a fresh device (SIGN_ALL -> b00a); FALCON_SIM_BLIND=1 turns it on
 * at startup, or send SET_SETTING e00d000100 (test-only INS, compiled in). */
#include <stdint.h>
#include <stdbool.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>
#include "os.h"
#include "buffer.h"
#include "globals.h"
#include "sw.h"
#include "dispatcher.h"
#include "display.h"
#include "handler_falcon_lowram.h"
#include "falcon_lowram_nvm.h"

falcon_lr_storage_t g_falcon_lr;
global_ctx_t G_context;
const internal_storage_t N_storage_real = {0};
uint8_t g_resp[1024]; size_t g_resp_len; uint16_t g_resp_sw;
unsigned long g_nvm_write_calls, g_nvm_write_bytes;
int handler_get_version(void) { return io_send_sw(SWO_SUCCESS); }
int handler_get_app_name(void) { return io_send_sw(SWO_SUCCESS); }
int handler_get_public_key(buffer_t *b, bool d) { (void)b; (void)d; return io_send_sw(SWO_SUCCESS); }
int handler_sign_tx(buffer_t *b, uint8_t c, bool m, bool t) { (void)b;(void)c;(void)m;(void)t; return io_send_sw(SWO_SUCCESS); }
int handler_provide_token_info(buffer_t *b) { (void)b; return io_send_sw(SWO_SUCCESS); }
void *pic_shim(const void *p) { return (void *)p; }

/* simulated review screen (same contract as src/ui/nbgl_display_falcon_sign.c) */
static struct { int open; unsigned logn; uint8_t hash[32]; bool host_seed; } review;
int ui_display_falcon_sign(unsigned logn, const uint8_t hash[32], bool host_seed) {
    review.open = 1; review.logn = logn; memcpy(review.hash, hash, 32); review.host_seed = host_seed;
    return 0;
}

cx_err_t os_perso_derive_node_with_seed_key(unsigned mode, cx_curve_t curve, const uint32_t *path, unsigned pathlen,
        uint8_t *priv, uint8_t *chain, unsigned char *seed_key, unsigned seed_key_len) {
    (void)mode; (void)curve; (void)path; (void)pathlen;
    const char *fn = (seed_key_len == 16 && !memcmp(seed_key, "Falcon-1024 seed", 16)) ? "seed_1024.bin"
                   : (seed_key_len == 15 && !memcmp(seed_key, "Falcon-512 seed", 15))  ? "seed_512.bin" : NULL;
    if (!fn) { fprintf(stderr, "unknown seed_key\n"); exit(2); }
    FILE *f = fopen(fn, "rb"); if (!f || fread(priv, 1, 32, f) != 32) { perror(fn); exit(2); }
    fclose(f); memset(chain, 0, 32); return CX_OK;
}

static void trim(char *line) {
    size_t L = strlen(line); while (L && (line[L-1] == '\n' || line[L-1] == '\r')) line[--L] = 0;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    const char *ui = getenv("FALCON_SIM_UI"); if (!ui) ui = "approve";
    const char *blind = getenv("FALCON_SIM_BLIND");
    if (blind && !strcmp(blind, "1")) { uint8_t one = 1; nvm_write((void *)&N_storage.blind_signing_allowed, &one, 1); }
    char line[1200];
    while (fgets(line, sizeof line, stdin)) {
        trim(line); size_t L = strlen(line);
        if (L < 10 || L % 2) { printf("6700\n"); continue; }
        uint8_t a[600]; size_t n = L / 2;
        for (size_t i = 0; i < n; i++) { unsigned v; sscanf(line + 2 * i, "%2x", &v); a[i] = (uint8_t)v; }
        uint8_t lc = a[4]; if ((size_t)lc + 5 != n) { printf("6700\n"); continue; }
        uint8_t d[256]; if (lc) memcpy(d, a + 5, lc);
        command_t cmd = { a[0], a[1], a[2], a[3], lc, lc ? d : NULL };
        g_resp_len = 0; g_resp_sw = 0; apdu_dispatcher(&cmd);
        if (g_resp_sw == 0 && review.open) {   /* SIGN_ALL waits for the user */
            bool approve = !strcmp(ui, "approve");
            if (!strcmp(ui, "ask")) {
                printf("REVIEW %u ", review.logn);
                for (int i = 0; i < 32; i++) printf("%02x", review.hash[i]);
                printf(" %s\n", review.host_seed ? "host" : "rng");
                char ans[64] = {0};
                if (!fgets(ans, sizeof ans, stdin)) return 0;
                trim(ans); approve = !strcmp(ans, "approve");
            }
            review.open = 0;
            handler_falcon_lr_sign_choice(approve);
        }
        for (size_t i = 0; i < g_resp_len; i++) printf("%02x", g_resp[i]);
        printf("%04x\n", g_resp_sw);
    }
    return 0;
}
