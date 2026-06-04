#include "speck.h"

static uint32_t rotate_left(uint32_t value, unsigned int bits)
{
    // Rotire circulara la stanga pe 32 de biti.
    return (value << bits) | (value >> (32U - bits));
}

static uint32_t rotate_right(uint32_t value, unsigned int bits)
{
    // Rotire circulara la dreapta pe 32 de biti.
    return (value >> bits) | (value << (32U - bits));
}

static uint32_t read_u32_le(const uint8_t *data)
{
    uint32_t value = 0;

    // Speck foloseste little-endian pentru cuvintele de 32 biti.
    value |= (uint32_t)data[0];
    value |= ((uint32_t)data[1]) << 8U;
    value |= ((uint32_t)data[2]) << 16U;
    value |= ((uint32_t)data[3]) << 24U;

    return value;
}

static void write_u32_le(uint8_t *data, uint32_t value)
{
    // Scrie inapoi cuvantul de 32 biti in ordinea little-endian.
    data[0] = (uint8_t)value;
    data[1] = (uint8_t)(value >> 8U);
    data[2] = (uint8_t)(value >> 16U);
    data[3] = (uint8_t)(value >> 24U);
}

static void speck_key_schedule(const uint8_t key[SPECK_KEY_SIZE],
                               uint32_t round_keys[SPECK_ROUNDS])
{
    // l pastreaza cuvintele auxiliare folosite la generarea cheilor de runda.
    uint32_t l[SPECK_ROUNDS + 3];

    // Primul cuvant din cheie devine prima cheie de runda.
    round_keys[0] = read_u32_le(key);

    l[0] = read_u32_le(key + 4);
    l[1] = read_u32_le(key + 8);
    l[2] = read_u32_le(key + 12);

    // Extinde cheia de 128 biti in cate o cheie de 32 biti pentru fiecare runda.
    for (uint32_t i = 0; i < SPECK_ROUNDS - 1U; i++) {
        l[i + 3U] = (rotate_right(l[i], 8U) + round_keys[i]) ^ i;
        round_keys[i + 1U] = rotate_left(round_keys[i], 3U) ^ l[i + 3U];
    }
}

void speck_encrypt_block(uint8_t block[SPECK_BLOCK_SIZE],
                         const uint8_t key[SPECK_KEY_SIZE])
{
    uint32_t round_keys[SPECK_ROUNDS];

    // Blocul de 64 biti este impartit in doua jumatati de 32 biti.
    uint32_t x = read_u32_le(block);
    uint32_t y = read_u32_le(block + 4);

    speck_key_schedule(key, round_keys);

    // Fiecare runda combina rotiri, adunare modulo 2^32 si XOR cu cheia de runda.
    for (int i = 0; i < SPECK_ROUNDS; i++) {
        x = rotate_right(x, 8U);
        x += y;
        x ^= round_keys[i];

        y = rotate_left(y, 3U);
        y ^= x;
    }

    write_u32_le(block, x);
    write_u32_le(block + 4, y);
}

void speck_decrypt_block(uint8_t block[SPECK_BLOCK_SIZE],
                         const uint8_t key[SPECK_KEY_SIZE])
{
    uint32_t round_keys[SPECK_ROUNDS];

    // Citim cele doua jumatati exact ca la criptare.
    uint32_t x = read_u32_le(block);
    uint32_t y = read_u32_le(block + 4);

    speck_key_schedule(key, round_keys);

    // Decriptarea aplica rundele invers, de la ultima cheie spre prima.
    for (int i = SPECK_ROUNDS - 1; i >= 0; i--) {
        y ^= x;
        y = rotate_right(y, 3U);

        x ^= round_keys[i];
        x -= y;
        x = rotate_left(x, 8U);
    }

    write_u32_le(block, x);
    write_u32_le(block + 4, y);
}
