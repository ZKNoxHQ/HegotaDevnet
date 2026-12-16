#pragma once

#define CLA 0xE0
#define APPNAME_LEN (sizeof(APPNAME) - 1)
#define APPVERSION_LEN 3
#define MAX_APPNAME_LEN 64

/* Key slots: independent SHRINCS keys, m/44'/9005'/0'/0'/slot' */
#define SHRINCS_SLOTS 4
/* GET_SIG chunk size */
#define SIG_CHUNK 250
