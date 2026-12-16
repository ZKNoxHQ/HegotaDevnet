#pragma once
#include <stdbool.h>
#include <stdint.h>

void ui_menu_main(void);
/** On-device review of SIGN; calls hss_sign_confirmed(confirm). */
void ui_review_sign(const uint8_t *msg, uint8_t len, uint16_t q);
/** Confirmation of KEYGEN P2 = A5 over an existing key; calls hss_keygen_confirmed(confirm). */
void ui_confirm_replace(void);
/** A review or a confirmation is on screen. */
bool ui_busy(void);

// main.c
void     hss_sign_confirmed(bool confirm);
void     hss_keygen_confirmed(bool confirm);
bool     hss_blind_signing(void);
void     hss_set_blind_signing(bool on);
uint16_t hss_next_index(void);
uint8_t  hss_state(void);
