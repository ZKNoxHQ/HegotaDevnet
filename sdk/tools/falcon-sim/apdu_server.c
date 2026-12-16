/* stdin/stdout APDU server around the unmodified ZKNOX-HW-FALCON handlers (tools/sim shim).
 * One APDU per line in hex (CLA INS P1 P2 Lc data); answers one line: hex(data || SW). */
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

cx_err_t os_perso_derive_node_with_seed_key(unsigned mode, cx_curve_t curve, const uint32_t *path, unsigned pathlen,
        uint8_t *priv, uint8_t *chain, unsigned char *seed_key, unsigned seed_key_len) {
    (void)mode; (void)curve; (void)path; (void)pathlen;
    const char *fn = (seed_key_len == 16 && !memcmp(seed_key, "Falcon-1024 seed", 16)) ? "seed_1024.bin"
                   : (seed_key_len == 15 && !memcmp(seed_key, "Falcon-512 seed", 15))  ? "seed_512.bin" : NULL;
    if (!fn) { fprintf(stderr, "unknown seed_key\n"); exit(2); }
    FILE *f = fopen(fn, "rb"); if (!f || fread(priv, 1, 32, f) != 32) { perror(fn); exit(2); }
    fclose(f); memset(chain, 0, 32); return CX_OK;
}

int main(void) {
    setvbuf(stdout, NULL, _IOLBF, 0);
    char line[1200];
    while (fgets(line, sizeof line, stdin)) {
        size_t L = strlen(line); while (L && (line[L-1] == '\n' || line[L-1] == '\r')) line[--L] = 0;
        if (L < 10 || L % 2) { printf("6700\n"); continue; }
        uint8_t a[600]; size_t n = L / 2;
        for (size_t i = 0; i < n; i++) { unsigned v; sscanf(line + 2 * i, "%2x", &v); a[i] = (uint8_t)v; }
        uint8_t lc = a[4]; if ((size_t)lc + 5 != n) { printf("6700\n"); continue; }
        uint8_t d[256]; if (lc) memcpy(d, a + 5, lc);
        command_t cmd = { a[0], a[1], a[2], a[3], lc, lc ? d : NULL };
        g_resp_len = 0; g_resp_sw = 0; apdu_dispatcher(&cmd);
        for (size_t i = 0; i < g_resp_len; i++) printf("%02x", g_resp[i]);
        printf("%04x\n", g_resp_sw);
    }
    return 0;
}
