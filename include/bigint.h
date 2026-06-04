#ifndef BIGINT_H
#define BIGINT_H

#include <stdint.h>
#include <stddef.h>

#define RSA_WORDS 32
#define RSA_BYTES 128

// Reprezinta un numar intreg pe 1024 de biti, impartit in 32 cuvinte de 32 biti.
// words[0] este partea cea mai putin semnificativa (little-endian intern).
typedef struct {
    uint32_t words[RSA_WORDS];
} BigInt1024;

// Initializeaza numarul cu valoarea 0.
void bigint_zero(BigInt1024 *value);

// Creeaza un BigInt1024 pornind de la o valoare mica, de 32 de biti.
void bigint_from_u32(BigInt1024 *value, uint32_t small_value);

// Copiaza continutul unui BigInt1024 in altul.
void bigint_copy(BigInt1024 *dest, const BigInt1024 *src);

// Verifica daca numarul este 0.
int bigint_is_zero(const BigInt1024 *value);

// Verifica daca numarul este impar, uitandu-se la bitul cel mai mic.
int bigint_is_odd(const BigInt1024 *value);

// Compara doua numere: 1 daca a > b, -1 daca a < b, 0 daca sunt egale.
int bigint_compare(const BigInt1024 *a, const BigInt1024 *b);

// Imparte numarul la 2 prin deplasare la dreapta cu un bit.
void bigint_shift_right_one(BigInt1024 *value);

// Citeste un numar de pana la 1024 biti dintr-un sir hexadecimal.
int bigint_from_hex(BigInt1024 *value, const char *hex);

// Converteste 128 de bytes big-endian intr-un BigInt1024 intern little-endian.
void bigint_from_bytes_be(BigInt1024 *value, const uint8_t bytes[RSA_BYTES]);

// Scrie un BigInt1024 in format big-endian, potrivit pentru blocurile RSA.
void bigint_to_bytes_be(const BigInt1024 *value, uint8_t bytes[RSA_BYTES]);

// Calculeaza result = base^exp mod mod, folosind exponentiere modulara.
void bigint_mod_pow(BigInt1024 *result, const BigInt1024 *base, const BigInt1024 *exp, const BigInt1024 *mod);

#endif
