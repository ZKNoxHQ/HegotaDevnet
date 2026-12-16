// ZKNOX-HSS: HSS signer for Ledger devices, compatible with the ZKNOX Keycard applet keycard-hss 0.1.0.
//
// Same commands as the Keycard (INS 0x10 to 0x32, same data and answers), under CLA 0xE0, so that one host driver
// (pq-hegota sdk: keycardHssSigner / ledgerHssSigner) serves both. Differences with the card:
//   - SIGN asks the user: on-device review (blind signing, the message in hex, the signature number and the
//     signatures left); "Blind signing" must be enabled in the app settings (off by default, else SW 0xB00A);
//     0x6985 = rejected by the user;
//   - a state error is 0x6986 (the card answers 0x6985);
//   - replacing a key (KEYGEN P2 = A5) is confirmed on the device;
//   - test keys (KEYGEN P1 = 1) only in a TEST_INS build (the card: an instance installed with parameter 54).
//
// The key: I and SEED of each tree and C of each signature come from the TRNG (cx_rng), as on the card; with a test
// key they are SHA-256(seed || u8(label) || u16(index)), so that the app, the Keycard in test mode and the soft
// signer give the same bytes. Everything lives in the app NVM: the key is NOT derived from the seed phrase, it is
// lost if the app is deleted or updated (rotate the account key before).
//
// One-time-signature safety (keycard-hss ADR-006): SIGN writes the counter q + 1 to NVM BEFORE it writes the
// record of the signature (C, hash and checksum) and before any chain value exists; SIGNATURE only answers when the
// record's number is q - 1. A power loss can burn an index, never reuse one. The C of the tree signature is written
// to NVM before its chains are computed, and the bottom-tree secrets before its first leaf.
#include <string.h>

#include "cx.h"
#include "io.h"
#include "os.h"
#include "parser.h"
#include "hss_core.h"
#include "ui.h"

#define CLA_HSS            0xE0
#define INS_STATUS         0x10
#define INS_KEYGEN         0x20
#define INS_STEP           0x21
#define INS_PUBKEY         0x22
#define INS_SIGN           0x30
#define INS_SIGNATURE      0x31
#define INS_TREE_SIGNATURE 0x32
#define INS_SET_SETTING    0x0D  // HAVE_TEST_INS only

#define SW_OK              0x9000
#define SW_STATE           0x6986
#define SW_USER_REJECTED   0x6985
#define SW_NOT_TEST_MODE   0x6982
#define SW_WRONG_LENGTH    0x6700
#define SW_WRONG_P1P2      0x6A86
#define SW_INS             0x6D00
#define SW_CLA             0x6E00
#define SW_BLIND_DISABLED  0xB00A

#define ST_EMPTY     0
#define ST_KEYGEN    1
#define ST_READY     2
#define ST_RENEW     3
#define ST_EXHAUSTED 4

#define PH_TOP_LEAVES       0
#define PH_BOTTOM_SECRETS   1
#define PH_BOTTOM_LEAVES    2
#define PH_TREE_SIG_HEADER  3
#define PH_TREE_SIG_CHAINS  4

#define RND_TOP_I       0
#define RND_TOP_SEED    1
#define RND_BOTTOM_I    2
#define RND_BOTTOM_SEED 3
#define RND_TREE_SIG_C  4
#define RND_SIG_C       5

#define VERSION 1
#define LEAVES_PER_STEP 4

// ------------------------------------------------------------------------------------------------ NVM

typedef struct {
    uint16_t q;  // next signature index, 0 to 1024
    uint8_t  state;
    uint8_t  phase;
} hss_counter_t;

typedef struct {
    uint16_t q;
    uint8_t  valid;
    uint8_t  pad;
    uint8_t  c[HSS_N];
    uint8_t  qc[HSS_N + 2];
    uint8_t  pad2[2];
} hss_ctx_t;

typedef struct {
    hss_counter_t  ctr;
    uint8_t        blind_signing;
    uint8_t        test_key;
    uint8_t        pad[2];
    uint8_t        test_seed[32];
    hss_tree_sec_t top;
    hss_tree_sec_t bot;
    hss_ctx_t      ctx;
    uint8_t        top_nodes[HSS_NODES_LEN];
    uint8_t        bot_nodes[HSS_NODES_LEN];
    uint8_t        tsig[HSS_TS_LEN];
} hss_nvm_t;

const hss_nvm_t N_hss_real;
#define N_hss (*(volatile hss_nvm_t *) PIC(&N_hss_real))

#define NV_WRITE(field, src) nvm_write((void *) &N_hss.field, (void *) (src), sizeof(N_hss.field))

static void nv_counter(uint16_t q, uint8_t state, uint8_t phase) {
    hss_counter_t c = {.q = q, .state = state, .phase = phase};
    NV_WRITE(ctr, &c);
}

static void nv_read(void *dst, const volatile void *src, size_t len) {
    memcpy(dst, (const void *) src, len);
}

// ------------------------------------------------------------------------------------------------ RAM

static struct {
    bool    active;  // the leaves below belong to the current phase of this session
    uint8_t leaf;    // leaves done
} g_job;

// scratch: the nodes of the tree under construction, or the tree signature being assembled
static uint8_t g_buf[HSS_TS_LEN];

static struct {
    uint8_t msg[HSS_MAX_MSG];
    uint8_t len;
} g_sign;

static uint8_t g_out[250];

// ------------------------------------------------------------------------------------------------ helpers

#ifdef HAVE_TEST_INS
#define TEST_BUILD 1
#else
#define TEST_BUILD 0
#endif

static void rnd(uint8_t label, uint16_t index, uint8_t *out, size_t len) {
    if (N_hss.test_key) {
        uint8_t b[35];
        uint8_t h[32];
        nv_read(b, N_hss.test_seed, 32);
        b[32] = label;
        hss_u16(b + 33, index);
        cx_hash_sha256(b, sizeof(b), h, 32);
        memcpy(out, h, len);
    } else {
        cx_rng_no_throw(out, len);
    }
}

static uint16_t job_total(uint8_t state) {
    return state == ST_KEYGEN ? 4 * HSS_LEAVES : state == ST_RENEW ? 2 * HSS_LEAVES : 0;
}

/** Half leaves done, as the card counts them. */
static uint16_t job_done(void) {
    uint8_t st = N_hss.ctr.state, ph = N_hss.ctr.phase;
    if (st != ST_KEYGEN && st != ST_RENEW) return 0;
    uint16_t total = job_total(st), done;
    uint16_t leaves = g_job.active ? g_job.leaf : 0;
    if (ph == PH_TOP_LEAVES) {
        done = 2 * leaves;
    } else if (ph == PH_BOTTOM_LEAVES) {
        done = 2 * leaves + (st == ST_KEYGEN ? 2 * HSS_LEAVES : 0);
    } else if (ph == PH_BOTTOM_SECRETS) {
        done = st == ST_KEYGEN ? 2 * HSS_LEAVES : 0;
    } else {
        done = total;
    }
    return done >= total ? total - 1 : done;
}

static bool tree_readable(void) {
    uint8_t st = N_hss.ctr.state;
    return st == ST_READY || st == ST_EXHAUSTED || (st == ST_RENEW && N_hss.ctr.phase == PH_BOTTOM_SECRETS);
}

static int send_status(void) {
    uint8_t *b = g_out;
    memset(b, 0, 16);
    b[0] = VERSION;
    b[1] = N_hss.ctr.state;
    hss_u16(b + 2, N_hss.ctr.q);
    b[4] = N_hss.ctr.phase;
    hss_u16(b + 5, job_done());
    hss_u16(b + 7, job_total(N_hss.ctr.state));
    b[9] = (uint8_t) ((TEST_BUILD ? 1 : 0) | (N_hss.ctx.valid == 1 ? 2 : 0) | (N_hss.test_key ? 4 : 0) |
                      (N_hss.blind_signing ? 8 : 0));
    return io_send_response_pointer(b, 16, SW_OK);
}

// ------------------------------------------------------------------------------------------------ the job

/** Builds leaves of the tree of the current phase into g_buf; when the 32 are there, stores the tree. */
static void job_leaves(uint16_t max_leaves) {
    bool top = N_hss.ctr.phase == PH_TOP_LEAVES;
    hss_tree_sec_t t;
    nv_read(&t, top ? (const volatile void *) &N_hss.top : (const volatile void *) &N_hss.bot, sizeof(t));
    if (!g_job.active) {
        g_job.active = true;
        g_job.leaf = 0;
    }
    while (max_leaves-- > 0 && g_job.leaf < HSS_LEAVES) {
        hss_leaf(&t, g_job.leaf, g_buf + (HSS_LEAVES - 1 + g_job.leaf) * HSS_N);
        g_job.leaf++;
    }
    if (g_job.leaf < HSS_LEAVES) return;
    hss_interior(t.I, g_buf);
    if (top) {
        nvm_write((void *) N_hss.top_nodes, g_buf, HSS_NODES_LEN);
    } else {
        nvm_write((void *) N_hss.bot_nodes, g_buf, HSS_NODES_LEN);
    }
    g_job.active = false;
    nv_counter(N_hss.ctr.q, N_hss.ctr.state, top ? PH_BOTTOM_SECRETS : PH_TREE_SIG_HEADER);
}

/** I and SEED of the bottom tree serving q .. q + 31; the previous tree and its last signature end here. */
static void job_bottom_secrets(void) {
    uint16_t       t = N_hss.ctr.q >> 5;
    hss_tree_sec_t s;
    hss_ctx_t      none;
    rnd(RND_BOTTOM_I, t, s.I, 16);
    rnd(RND_BOTTOM_SEED, t, s.seed, HSS_N);
    memset(&none, 0, sizeof(none));
    NV_WRITE(ctx, &none);
    NV_WRITE(bot, &s);
    g_job.active = false;
    nv_counter(N_hss.ctr.q, N_hss.ctr.state, PH_BOTTOM_LEAVES);
}

/** Header of the tree signature, with its C: written before any chain (a cut job signs the same hash again). */
static void job_tree_sig_header(void) {
    uint16_t t = N_hss.ctr.q >> 5;
    uint8_t  h[TS_Y];
    memset(h, 0, sizeof(h));
    hss_u32(h, 1);
    hss_u32(h + TS_Q, t);
    hss_u32(h + TS_OTS, HSS_OTS_TYPE);
    rnd(RND_TREE_SIG_C, t, h + TS_C, HSS_N);
    nvm_write((void *) N_hss.tsig, h, sizeof(h));
    nv_counter(N_hss.ctr.q, N_hss.ctr.state, PH_TREE_SIG_CHAINS);
}

/** Leaf t of the top tree signs the public key of bottom tree t. */
static void job_tree_sig_chains(void) {
    uint16_t       t = N_hss.ctr.q >> 5;
    hss_tree_sec_t top;
    uint8_t        qc[HSS_N + 2];
    nv_read(&top, &N_hss.top, sizeof(top));
    nv_read(g_buf, N_hss.tsig, TS_Y);
    nv_read(g_buf + TS_PUB + 24, N_hss.bot_nodes, HSS_N);  // root of the bottom tree
    {
        uint8_t I1[16];
        nv_read(I1, N_hss.bot.I, 16);
        hss_u32(g_buf + TS_PUB, HSS_LMS_TYPE);
        hss_u32(g_buf + TS_PUB + 4, HSS_OTS_TYPE);
        memcpy(g_buf + TS_PUB + 8, I1, 16);
    }
    hss_msg_digits(top.I, t, g_buf + TS_C, g_buf + TS_PUB, 48, qc);
    for (uint16_t i = 0; i < HSS_P; i++) {
        uint8_t *y = g_buf + TS_Y + i * HSS_N;
        hss_ots_secret(&top, t, i, y);
        hss_chain(top.I, t, i, y, 0, hss_digit(qc, i));
    }
    {
        uint8_t nodes_path[4 + 5 * HSS_N];
        // path of leaf t in the top tree, read from NVM node by node
        uint32_t r = HSS_LEAVES + t;
        hss_u32(nodes_path, HSS_LMS_TYPE);
        for (int k = 0; k < 5; k++) {
            nv_read(nodes_path + 4 + k * HSS_N, N_hss.top_nodes + ((r ^ 1) - 1) * HSS_N, HSS_N);
            r >>= 1;
        }
        memcpy(g_buf + TS_LMS, nodes_path, sizeof(nodes_path));
    }
    nvm_write((void *) N_hss.tsig, g_buf, HSS_TS_LEN);
    nv_counter(N_hss.ctr.q, ST_READY, PH_TOP_LEAVES);
}

static void run_job(uint8_t budget) {
    // budget 0: up to LEAVES_PER_STEP leaves (the card: half a leaf); n: about n chains (n / 101 leaves, at least 1)
    uint16_t leaves = budget == 0 ? LEAVES_PER_STEP : (budget / HSS_P ? budget / HSS_P : 1);
    switch (N_hss.ctr.phase) {
        case PH_TOP_LEAVES:
        case PH_BOTTOM_LEAVES:
            job_leaves(leaves);
            break;
        case PH_BOTTOM_SECRETS:
            job_bottom_secrets();
            break;
        case PH_TREE_SIG_HEADER:
            job_tree_sig_header();
            break;
        default:
            job_tree_sig_chains();
            break;
    }
}

// ------------------------------------------------------------------------------------------------ commands

static int do_keygen(uint8_t mode, const uint8_t *seed) {
    hss_tree_sec_t s;
    uint8_t        tk = mode == 1;
    nv_counter(0, ST_EMPTY, PH_TOP_LEAVES);  // no signature mixes two keys
    {
        hss_ctx_t none;
        memset(&none, 0, sizeof(none));
        NV_WRITE(ctx, &none);
    }
    NV_WRITE(test_key, &tk);
    if (tk) nvm_write((void *) N_hss.test_seed, (void *) seed, 32);
    rnd(RND_TOP_I, 0, s.I, 16);
    rnd(RND_TOP_SEED, 0, s.seed, HSS_N);
    NV_WRITE(top, &s);
    g_job.active = false;
    nv_counter(0, ST_KEYGEN, PH_TOP_LEAVES);
    return send_status();
}

static struct {
    uint8_t mode;
    uint8_t seed[32];
} g_keygen;

void hss_keygen_confirmed(bool confirm) {
    if (confirm) {
        do_keygen(g_keygen.mode, g_keygen.seed);
    } else {
        io_send_sw(SW_USER_REJECTED);
    }
    explicit_bzero(&g_keygen, sizeof(g_keygen));
}

static int handle_keygen(const command_t *cmd) {
    if (cmd->p1 > 1) return io_send_sw(SW_WRONG_P1P2);
    if (cmd->p1 == 1 && !TEST_BUILD) return io_send_sw(SW_NOT_TEST_MODE);
    if (cmd->p1 == 1 && cmd->lc != 32) return io_send_sw(SW_WRONG_LENGTH);
    if (N_hss.ctr.state != ST_EMPTY && cmd->p2 != 0xA5) return io_send_sw(SW_STATE);
    if (N_hss.ctr.state == ST_EMPTY) return do_keygen(cmd->p1, cmd->data);
    g_keygen.mode = cmd->p1;
    if (cmd->p1 == 1) memcpy(g_keygen.seed, cmd->data, 32);
    ui_confirm_replace();  // answers from hss_keygen_confirmed
    return 0;
}

static int handle_step(const command_t *cmd) {
    uint8_t st = N_hss.ctr.state;
    if (st != ST_KEYGEN && st != ST_RENEW) return io_send_sw(SW_STATE);
    uint16_t total = job_total(st);
    run_job(cmd->p1);
    g_out[0] = st == ST_KEYGEN ? 1 : 2;
    hss_u16(g_out + 1, N_hss.ctr.state == ST_READY ? total : job_done());
    hss_u16(g_out + 3, total);
    g_out[5] = N_hss.ctr.state;
    return io_send_response_pointer(g_out, 6, SW_OK);
}

static int handle_pubkey(void) {
    uint8_t st = N_hss.ctr.state;
    if (st != ST_READY && st != ST_RENEW && st != ST_EXHAUSTED) return io_send_sw(SW_STATE);
    uint8_t I0[16];
    nv_read(I0, N_hss.top.I, 16);
    hss_u32(g_out, 2);
    hss_u32(g_out + 4, HSS_LMS_TYPE);
    hss_u32(g_out + 8, HSS_OTS_TYPE);
    memcpy(g_out + 12, I0, 16);
    nv_read(g_out + 28, N_hss.top_nodes, HSS_N);
    return io_send_response_pointer(g_out, HSS_PK_LEN, SW_OK);
}

/** u32(leaf) || u32(OTS type) || C of the open signature, then its number. */
static int send_signature_start(void) {
    uint16_t sq = N_hss.ctx.q;
    memset(g_out, 0, 8);
    g_out[3] = (uint8_t) (sq & 31);
    g_out[7] = HSS_OTS_TYPE;
    nv_read(g_out + 8, N_hss.ctx.c, HSS_N);
    hss_u16(g_out + 32, sq);
    return io_send_response_pointer(g_out, 34, SW_OK);
}

static int handle_sign(const command_t *cmd) {
    if (N_hss.ctr.state != ST_READY) return io_send_sw(SW_STATE);
    if (cmd->lc == 0 || cmd->lc > HSS_MAX_MSG) return io_send_sw(SW_WRONG_LENGTH);
    if (!N_hss.blind_signing) return io_send_sw(SW_BLIND_DISABLED);
    memcpy(g_sign.msg, cmd->data, cmd->lc);
    g_sign.len = cmd->lc;
    ui_review_sign(g_sign.msg, g_sign.len, N_hss.ctr.q);  // answers from hss_sign_confirmed
    return 0;
}

void hss_sign_confirmed(bool confirm) {
    if (!confirm || N_hss.ctr.state != ST_READY) {
        explicit_bzero(&g_sign, sizeof(g_sign));
        io_send_sw(confirm ? SW_STATE : SW_USER_REJECTED);
        return;
    }
    uint16_t  q = N_hss.ctr.q;
    hss_ctx_t ctx;
    uint8_t   I1[16];
    memset(&ctx, 0, sizeof(ctx));
    rnd(RND_SIG_C, q, ctx.c, HSS_N);
    nv_read(I1, N_hss.bot.I, 16);
    hss_msg_digits(I1, q & 31, ctx.c, g_sign.msg, g_sign.len, ctx.qc);
    ctx.q = q;
    ctx.valid = 1;
    // 1. the index is spent; 2. the record of the signature; nothing else is computed before
    uint16_t next = q + 1;
    if ((next & 31) == 0) {
        nv_counter(next, next == HSS_MAX_Q ? ST_EXHAUSTED : ST_RENEW, PH_BOTTOM_SECRETS);
    } else {
        nv_counter(next, ST_READY, PH_TOP_LEAVES);
    }
    NV_WRITE(ctx, &ctx);
    explicit_bzero(&g_sign, sizeof(g_sign));
    send_signature_start();
}

static int handle_signature(const command_t *cmd) {
    if (N_hss.ctx.valid != 1 || !tree_readable()) return io_send_sw(SW_STATE);
    uint16_t sq = N_hss.ctx.q;
    if ((uint16_t) (sq + 1) != N_hss.ctr.q) return io_send_sw(SW_STATE);
    if (cmd->p1 == 0xFF) return send_signature_start();
    if (cmd->p1 > 10) return io_send_sw(SW_WRONG_P1P2);
    hss_tree_sec_t bot;
    uint8_t        qc[HSS_N + 2];
    uint32_t       leaf = sq & 31;
    nv_read(&bot, &N_hss.bot, sizeof(bot));
    nv_read(qc, N_hss.ctx.qc, sizeof(qc));
    uint16_t i = cmd->p1 * 10, last = i + 10 > HSS_P ? HSS_P : i + 10;
    size_t   out = 0;
    for (; i < last; i++) {
        hss_ots_secret(&bot, leaf, i, g_out + out);
        hss_chain(bot.I, leaf, i, g_out + out, 0, hss_digit(qc, i));
        out += HSS_N;
    }
    explicit_bzero(&bot, sizeof(bot));
    if (cmd->p1 == 10) {
        uint32_t r = HSS_LEAVES + leaf;
        hss_u32(g_out + out, HSS_LMS_TYPE);
        out += 4;
        for (int k = 0; k < 5; k++) {
            nv_read(g_out + out, N_hss.bot_nodes + ((r ^ 1) - 1) * HSS_N, HSS_N);
            out += HSS_N;
            r >>= 1;
        }
    }
    return io_send_response_pointer(g_out, out, SW_OK);
}

static int handle_tree_signature(const command_t *cmd) {
    if (!tree_readable()) return io_send_sw(SW_STATE);
    if (cmd->p1 > 10) return io_send_sw(SW_WRONG_P1P2);
    size_t off = cmd->p1 * 240, len = HSS_TS_LEN - off > 240 ? 240 : HSS_TS_LEN - off;
    nv_read(g_out, N_hss.tsig + off, len);
    return io_send_response_pointer(g_out, len, SW_OK);
}

bool hss_blind_signing(void) {
    return N_hss.blind_signing != 0;
}

void hss_set_blind_signing(bool on) {
    uint8_t v = on ? 1 : 0;
    NV_WRITE(blind_signing, &v);
}

uint16_t hss_next_index(void) {
    return N_hss.ctr.q;
}

uint8_t hss_state(void) {
    return N_hss.ctr.state;
}

static int dispatch(const command_t *cmd) {
    if (cmd->cla != CLA_HSS) return io_send_sw(SW_CLA);
    if (ui_busy()) return io_send_sw(SW_STATE);  // a review is open: what it shows is what will be signed
    switch (cmd->ins) {
        case INS_STATUS:
            return send_status();
        case INS_KEYGEN:
            return handle_keygen(cmd);
        case INS_STEP:
            return handle_step(cmd);
        case INS_PUBKEY:
            return handle_pubkey();
        case INS_SIGN:
            return handle_sign(cmd);
        case INS_SIGNATURE:
            return handle_signature(cmd);
        case INS_TREE_SIGNATURE:
            return handle_tree_signature(cmd);
#ifdef HAVE_TEST_INS
        case INS_SET_SETTING:
            if (cmd->p1 != 0 || cmd->p2 > 1) return io_send_sw(SW_WRONG_P1P2);
            hss_set_blind_signing(cmd->p2 == 1);
            return io_send_sw(SW_OK);
#endif
        default:
            return io_send_sw(SW_INS);
    }
}

void app_main(void) {
    io_init();
    ui_menu_main();
    for (;;) {
        int rx = io_recv_command();
        if (rx < 0) return;
        command_t cmd;
        if (!apdu_parser(&cmd, G_io_apdu_buffer, rx)) {
            io_send_sw(SW_WRONG_LENGTH);
            continue;
        }
        dispatch(&cmd);
    }
}
