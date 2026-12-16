#pragma once
#include <stdbool.h>
#include <stddef.h>
#include <stdint.h>

int handler_shrincs_get_info(uint8_t p1, uint8_t p2, size_t lc);
int handler_shrincs_keygen(uint8_t p1, uint8_t p2, const uint8_t *data, size_t lc);
int handler_shrincs_sign(uint8_t p1, uint8_t p2, const uint8_t *data, size_t lc);
int handler_shrincs_sign_run(uint8_t p1, uint8_t p2, size_t lc);
int handler_shrincs_get_sig(uint8_t p1, uint8_t p2, size_t lc);

/* UI callbacks (review screens) */
void shrincs_keygen_choice(bool approve);
void shrincs_sign_choice(bool approve);
