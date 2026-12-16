# ZKNOX-HSS: HSS signer (RFC 8554 / RFC 9858 / SP 800-208) compatible with the ZKNOX Keycard applet keycard-hss
# (two levels of LMS_SHA256_M24_H5 / LMOTS_SHA256_N24_W2, 1024 signatures, 52-byte key, 5212-byte signature).
ifeq ($(BOLOS_SDK),)
$(error Environment variable BOLOS_SDK is not set)
endif

include $(BOLOS_SDK)/Makefile.target

APPNAME = "ZKNOX HSS"
APPVERSION_M = 0
APPVERSION_N = 1
APPVERSION_P = 0
APPVERSION = "$(APPVERSION_M).$(APPVERSION_N).$(APPVERSION_P)"

APP_SOURCE_PATH += src

ICON_NANOX = icons/hss_14px.gif
ICON_NANOSP = icons/hss_14px.gif
ICON_STAX = icons/hss_32px.gif
ICON_FLEX = icons/hss_40px.gif
ICON_APEX_P = icons/hss_48px.gif

# No key derivation: the HSS key comes from the device TRNG and lives in the app NVM (like the Keycard).
# A path is still required by the loader.
CURVE_APP_LOAD_PARAMS = secp256k1
PATH_APP_LOAD_PARAMS = "44'/60'"

VARIANT_PARAM = COIN
VARIANT_VALUES = HSS

ENABLE_NBGL_FOR_NANO_DEVICES = 1

# Test-only instructions, never in a production build:
#   KEYGEN P1 = 1  test key from a 32-byte host seed (same key as the Keycard in test mode and the soft signer)
#   SET_SETTING (0x0D) blind-signing switch without the Settings UI (functional tests)
# `rm -rf build/<target>` when switching TEST_INS on or off.
ifeq ($(DEBUG), 1)
    TEST_INS = 1
endif
ifeq ($(TEST_INS), 1)
    DEFINES += HAVE_TEST_INS
endif

DISABLE_STANDARD_APP_FILES = 0

include $(BOLOS_SDK)/Makefile.standard_app
