# ZKNOX SHRINCS: hash-based post-quantum signer (draft BIP-363 SHRINCS) for Ledger devices.
ifeq ($(BOLOS_SDK),)
$(error Environment variable BOLOS_SDK is not set)
endif
include $(BOLOS_SDK)/Makefile.target

APPNAME := SHRINCS
APPVERSION_M = 0
APPVERSION_N = 1
APPVERSION_P = 0
APPVERSION = "$(APPVERSION_M).$(APPVERSION_N).$(APPVERSION_P)"

APP_SOURCE_PATH += src

ICON_NANOX = icons/app_zknox_14px.gif
ICON_NANOSP = icons/app_zknox_14px.gif
ICON_STAX = icons/app_zknox_32px.gif
ICON_FLEX = icons/app_zknox_40px.gif
ICON_APEX_P = icons/app_zknox_32px_apex.png
ifeq ($(TARGET_NAME),$(filter $(TARGET_NAME),TARGET_NANOX TARGET_NANOS2))
    ICON_HOME_NANO = glyphs/home_zknox_14px.gif
endif

# The SHRINCS seed is derived with SLIP-10 ed25519 on m/44'/9005'/0'/0'/slot'
CURVE_APP_LOAD_PARAMS = ed25519
PATH_APP_LOAD_PARAMS = "44'/9005'"

VARIANT_PARAM = COIN
VARIANT_VALUES = SHRINCS

ifeq ($(DEBUG), 1)
    TEST_INS = 1
endif
# TEST_INS=1: SET_SETTING (0x0D) to toggle Blind signing without the UI (Speculos tests only)
ifeq ($(TEST_INS), 1)
    DEFINES += HAVE_TEST_INS
endif

ENABLE_BLUETOOTH = 1
ENABLE_NBGL_FOR_NANO_DEVICES = 1

include $(BOLOS_SDK)/Makefile.standard_app
