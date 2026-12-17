#include <stddef.h>
#include <stdint.h>
int fndsa_sysrng(void *dst, size_t len) { (void)dst; (void)len; return 0; }
#ifdef __wasm__
void *memcpy(void *d, const void *s, size_t n) { uint8_t *a = d; const uint8_t *b = s; while (n--) *a++ = *b++; return d; }
void *memmove(void *d, const void *s, size_t n) { uint8_t *a = d; const uint8_t *b = s; if (a < b) while (n--) *a++ = *b++; else { a += n; b += n; while (n--) *--a = *--b; } return d; }
void *memset(void *d, int c, size_t n) { uint8_t *a = d; while (n--) *a++ = (uint8_t)c; return d; }
int memcmp(const void *x, const void *y, size_t n) { const uint8_t *a = x, *b = y; for (; n; n--, a++, b++) if (*a != *b) return *a - *b; return 0; }
#endif
#ifdef __wasm__
/* 128-bit multiply (compiler-rt __multi3), low 128 bits of a*b */
typedef unsigned __int128 u128;
static uint64_t mulhi64(uint64_t a, uint64_t b) {
  uint64_t a0 = (uint32_t)a, a1 = a >> 32, b0 = (uint32_t)b, b1 = b >> 32;
  uint64_t p00 = a0 * b0, p01 = a0 * b1, p10 = a1 * b0, p11 = a1 * b1;
  uint64_t mid = (p00 >> 32) + (uint32_t)p01 + (uint32_t)p10;
  return p11 + (p01 >> 32) + (p10 >> 32) + (mid >> 32);
}
__int128 __multi3(__int128 a, __int128 b) {
  uint64_t al = (uint64_t)a, ah = (uint64_t)((u128)a >> 64), bl = (uint64_t)b, bh = (uint64_t)((u128)b >> 64);
  uint64_t lo = al * bl, hi = mulhi64(al, bl) + al * bh + ah * bl;
  return (__int128)(((u128)hi << 64) | lo);
}
#endif
