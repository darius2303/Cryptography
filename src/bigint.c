#include "bigint.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

void bigint_zero(BigInt1024 *value)
{
    // Fiecare cuvant este resetat pentru a obtine numarul 0.
    for (int i = 0; i < RSA_WORDS; i++) {
        value->words[i] = 0;
    }
}

void bigint_from_u32(BigInt1024 *value, uint32_t small_value)
{
    bigint_zero(value);

    // words[0] contine partea cea mai putin semnificativa.
    value->words[0] = small_value;
}

void bigint_copy(BigInt1024 *dest, const BigInt1024 *src)
{
    for (int i = 0; i < RSA_WORDS; i++) {
        dest->words[i] = src->words[i];
    }
}

int bigint_is_zero(const BigInt1024 *value)
{
    // Daca macar un cuvant este diferit de 0, numarul nu este zero.
    for (int i = 0; i < RSA_WORDS; i++) {
        if (value->words[i] != 0U) {
            return 0;
        }
    }

    return 1;
}

int bigint_is_odd(const BigInt1024 *value)
{
    return (value->words[0] & 1U) != 0U;
}

int bigint_compare(const BigInt1024 *a, const BigInt1024 *b)
{
    // Comparatia incepe de la cuvantul cel mai semnificativ.
    for (int i = RSA_WORDS - 1; i >= 0; i--) {
        if (a->words[i] > b->words[i]) {
            return 1;
        }

        if (a->words[i] < b->words[i]) {
            return -1;
        }
    }

    return 0;
}

static void bigint_add_plain(BigInt1024 *result,
                             const BigInt1024 *a,
                             const BigInt1024 *b)
{
    uint64_t carry = 0;

    // Folosim uint64_t ca sa pastram transportul peste 32 de biti.
    for (int i = 0; i < RSA_WORDS; i++) {
        uint64_t sum = (uint64_t)a->words[i] + b->words[i] + carry;

        result->words[i] = (uint32_t)sum;
        carry = sum >> 32U;
    }
}

static void bigint_sub_plain(BigInt1024 *result,
                             const BigInt1024 *a,
                             const BigInt1024 *b)
{
    uint64_t borrow = 0;

    // Scadere cu imprumut pe fiecare cuvant de 32 biti.
    for (int i = 0; i < RSA_WORDS; i++) {
        uint64_t ai = a->words[i];
        uint64_t bi = (uint64_t)b->words[i] + borrow;

        if (ai >= bi) {
            result->words[i] = (uint32_t)(ai - bi);
            borrow = 0;
        } else {
            result->words[i] = (uint32_t)((1ULL << 32U) + ai - bi);
            borrow = 1;
        }
    }
}

static void bigint_sub_inplace(BigInt1024 *a, const BigInt1024 *b)
{
    BigInt1024 temp;

    bigint_sub_plain(&temp, a, b);
    bigint_copy(a, &temp);
}

static void bigint_reduce_once(BigInt1024 *value, const BigInt1024 *mod)
{
    // Presupune ca value este cel mult putin peste modul; scade modulul o singura data.
    if (bigint_compare(value, mod) >= 0) {
        bigint_sub_inplace(value, mod);
    }
}

static void bigint_add_mod(BigInt1024 *result,
                           const BigInt1024 *a,
                           const BigInt1024 *b,
                           const BigInt1024 *mod)
{
    BigInt1024 mod_minus_b;

    // Evita overflow-ul: in loc de a + b >= mod verificam a >= mod - b.
    bigint_sub_plain(&mod_minus_b, mod, b);

    if (bigint_compare(a, &mod_minus_b) >= 0) {
        bigint_sub_plain(result, a, &mod_minus_b);
    } else {
        bigint_add_plain(result, a, b);
    }
}

void bigint_shift_right_one(BigInt1024 *value)
{
    uint32_t carry = 0;

    // Mutam bitii de la cuvintele mari spre cele mici, pastrand bitul pierdut in carry.
    for (int i = RSA_WORDS - 1; i >= 0; i--) {
        uint32_t new_carry = value->words[i] & 1U;

        value->words[i] = (value->words[i] >> 1U) | (carry << 31U);
        carry = new_carry;
    }
}

static int hex_value(char c)
{
    if (c >= '0' && c <= '9') {
        return c - '0';
    }

    if (c >= 'a' && c <= 'f') {
        return c - 'a' + 10;
    }

    if (c >= 'A' && c <= 'F') {
        return c - 'A' + 10;
    }

    return -1;
}

int bigint_from_hex(BigInt1024 *value, const char *hex)
{
    size_t len = strlen(hex);
    int nibble_index = 0;

    bigint_zero(value);

    // Ignoram spatiile de la final, de exemplu newline-ul citit din fisier.
    while (len > 0 && isspace((unsigned char)hex[len - 1U])) {
        len--;
    }

    // Parcurgem hex-ul de la dreapta la stanga pentru a umple words[] little-endian.
    for (size_t i = len; i > 0; i--) {
        char c = hex[i - 1U];
        int digit;
        int word_index;
        int shift;

        if (isspace((unsigned char)c)) {
            continue;
        }

        digit = hex_value(c);
        if (digit < 0) {
            return -1;
        }

        if (nibble_index >= RSA_BYTES * 2) {
            return -1;
        }

        word_index = nibble_index / 8;
        shift = (nibble_index % 8) * 4;

        value->words[word_index] |= ((uint32_t)digit)
                                    << (unsigned int)shift;
        nibble_index++;
    }

    return 0;
}

void bigint_from_bytes_be(BigInt1024 *value,
                          const uint8_t bytes[RSA_BYTES])
{
    bigint_zero(value);

    // Input-ul RSA este big-endian, dar reprezentarea interna este little-endian.
    for (int i = 0; i < RSA_BYTES; i++) {
        int word_index = (RSA_BYTES - 1 - i) / 4;
        int shift = ((RSA_BYTES - 1 - i) % 4) * 8;

        value->words[word_index] |= ((uint32_t)bytes[i])
                                    << (unsigned int)shift;
    }
}

void bigint_to_bytes_be(const BigInt1024 *value,
                        uint8_t bytes[RSA_BYTES])
{
    // Scriem invers fata de reprezentarea interna, pentru formatul standard big-endian.
    for (int i = 0; i < RSA_BYTES; i++) {
        int word_index = (RSA_BYTES - 1 - i) / 4;
        int shift = ((RSA_BYTES - 1 - i) % 4) * 8;

        bytes[i] = (uint8_t)(value->words[word_index]
                             >> (unsigned int)shift);
    }
}

static void bigint_mul_mod(BigInt1024 *result,
                           const BigInt1024 *a,
                           const BigInt1024 *b,
                           const BigInt1024 *mod)
{
    BigInt1024 temp_a;
    BigInt1024 temp_b;

    bigint_zero(result);
    bigint_copy(&temp_a, a);
    bigint_copy(&temp_b, b);

    bigint_reduce_once(&temp_a, mod);

    // Inmultire modulara prin metoda "double and add", evitand numere de 2048 biti.
    while (!bigint_is_zero(&temp_b)) {
        if (bigint_is_odd(&temp_b)) {
            BigInt1024 new_result;

            bigint_add_mod(&new_result, result, &temp_a, mod);
            bigint_copy(result, &new_result);
        }

        {
            BigInt1024 doubled;

            bigint_add_mod(&doubled, &temp_a, &temp_a, mod);
            bigint_copy(&temp_a, &doubled);
        }

        bigint_shift_right_one(&temp_b);
    }
}

void bigint_mod_pow(BigInt1024 *result,
                    const BigInt1024 *base,
                    const BigInt1024 *exp,
                    const BigInt1024 *mod)
{
    BigInt1024 current_base;
    BigInt1024 current_exp;

    // Elementul neutru pentru inmultire: rezultatul porneste de la 1.
    bigint_from_u32(result, 1U);
    bigint_copy(&current_base, base);
    bigint_copy(&current_exp, exp);

    bigint_reduce_once(&current_base, mod);

    // Exponentiere rapida: daca bitul curent din exponent este 1, inmultim rezultatul.
    while (!bigint_is_zero(&current_exp)) {
        if (bigint_is_odd(&current_exp)) {
            BigInt1024 temp;

            bigint_mul_mod(&temp, result, &current_base, mod);
            bigint_copy(result, &temp);
        }

        {
            BigInt1024 temp;

            bigint_mul_mod(&temp, &current_base, &current_base, mod);
            bigint_copy(&current_base, &temp);
        }

        bigint_shift_right_one(&current_exp);
    }
}
