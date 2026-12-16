#pragma once
#include <stdbool.h>
#include <stdint.h>

#if defined(TARGET_NANOX) || defined(TARGET_NANOS2)
#define ICON_APP_ZKNOX   C_app_zknox_14px
#define ICON_APP_HOME    C_home_zknox_14px
#define ICON_APP_WARNING C_icon_warning
#elif defined(TARGET_STAX) || defined(TARGET_FLEX)
#define ICON_APP_ZKNOX   C_app_zknox_64px
#define ICON_APP_HOME    ICON_APP_ZKNOX
#define ICON_APP_WARNING C_Warning_64px
#elif defined(TARGET_APEX_P)
#define ICON_APP_ZKNOX   C_app_zknox_48px
#define ICON_APP_HOME    ICON_APP_ZKNOX
#define ICON_APP_WARNING LARGE_WARNING_ICON
#endif

int ui_display_shrincs_keygen(void);
int ui_display_shrincs_sign(void);
void ui_display_spinner(const char *text);
void ui_display_status(bool ok);
