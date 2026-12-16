#include "ui.h"

#include <stdio.h>
#include <string.h>

#include "glyphs.h"
#include "main_std_app.h"
#include "nbgl_use_case.h"
#include "os.h"

#if defined(TARGET_NANOX) || defined(TARGET_NANOS2)
#define ICON_HSS C_app_hss_14px
#else
#define ICON_HSS C_app_hss_64px
#endif

static bool g_busy;

bool ui_busy(void) {
    return g_busy;
}

// ------------------------------------------------------------------------------------------------ home, settings

static const char *const INFO_TYPES[] = {"Version", "Developer", "Scheme"};
static const char *const INFO_CONTENTS[] = {APPVERSION, "ZKNOX", "HSS, LMS-SHA256-M24-H5 x 2, 1024 signatures"};

static nbgl_contentSwitch_t g_switches[1];
static nbgl_content_t       g_settings_content;
static nbgl_genericContents_t g_settings;
static nbgl_contentInfoList_t g_infos;

static void settings_cb(int token, uint8_t index, int page) {
    (void) index;
    (void) page;
    if (token == FIRST_USER_TOKEN) {
        hss_set_blind_signing(!hss_blind_signing());
        g_switches[0].initState = hss_blind_signing() ? ON_STATE : OFF_STATE;
    }
}

void ui_menu_main(void) {
    g_busy = false;
    g_switches[0].text = "Blind signing";
    g_switches[0].subText = "Sign hashes (required by this app)";
    g_switches[0].initState = hss_blind_signing() ? ON_STATE : OFF_STATE;
    g_switches[0].token = FIRST_USER_TOKEN;
    g_switches[0].tuneId = NBGL_NO_TUNE;
    g_settings_content.type = SWITCHES_LIST;
    g_settings_content.content.switchesList.switches = g_switches;
    g_settings_content.content.switchesList.nbSwitches = 1;
    g_settings_content.contentActionCallback = settings_cb;
    g_settings.callbackCallNeeded = false;
    g_settings.contentsList = &g_settings_content;
    g_settings.nbContents = 1;
    g_infos.infoTypes = INFO_TYPES;
    g_infos.infoContents = INFO_CONTENTS;
    g_infos.nbInfos = 3;
    nbgl_useCaseHomeAndSettings(APPNAME, &ICON_HSS, "HSS signer, Keycard compatible", INIT_HOME_PAGE, &g_settings,
                                &g_infos, NULL, app_exit);
}

// ------------------------------------------------------------------------------------------------ SIGN review

static char                       g_hex[2 * 240 + 3];
static char                       g_index[24];
static char                       g_left[8];
static nbgl_contentTagValue_t     g_pairs[3];
static nbgl_contentTagValueList_t g_list;

static void review_done(bool confirm) {
    hss_sign_confirmed(confirm);
    g_busy = false;
    nbgl_useCaseReviewStatus(confirm ? STATUS_TYPE_MESSAGE_SIGNED : STATUS_TYPE_MESSAGE_REJECTED, ui_menu_main);
}

void ui_review_sign(const uint8_t *msg, uint8_t len, uint16_t q) {
    static const char HEX[] = "0123456789abcdef";
    g_hex[0] = '0';
    g_hex[1] = 'x';
    for (uint8_t i = 0; i < len; i++) {
        g_hex[2 + 2 * i] = HEX[msg[i] >> 4];
        g_hex[3 + 2 * i] = HEX[msg[i] & 15];
    }
    g_hex[2 + 2 * len] = 0;
    snprintf(g_index, sizeof(g_index), "%u of 1024", (unsigned) q + 1);
    snprintf(g_left, sizeof(g_left), "%u", (unsigned) (1023 - q));
    memset(g_pairs, 0, sizeof(g_pairs));
    g_pairs[0].item = "Hash";
    g_pairs[0].value = g_hex;
    g_pairs[1].item = "Signature";
    g_pairs[1].value = g_index;
    g_pairs[2].item = "Left after this one";
    g_pairs[2].value = g_left;
    memset(&g_list, 0, sizeof(g_list));
    g_list.pairs = g_pairs;
    g_list.nbPairs = 3;
    g_busy = true;
    nbgl_useCaseReviewBlindSigning(TYPE_MESSAGE, &g_list, &ICON_HSS, "Review HSS signature", NULL,
                                   "Sign with HSS?", NULL, review_done);
}

// ------------------------------------------------------------------------------------------------ replace key

static void replace_done(bool confirm) {
    hss_keygen_confirmed(confirm);
    g_busy = false;
    ui_menu_main();
}

void ui_confirm_replace(void) {
    g_busy = true;
    nbgl_useCaseChoice(&ICON_HSS, "Replace the HSS key?", "The current key is erased for good", "Replace key",
                       "Cancel", replace_done);
}
