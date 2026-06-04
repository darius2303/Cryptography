#include "tea.h"

// Constanta TEA derivata din raportul de aur; modifica suma la fiecare runda.
#define TEA_DELTA 0x9E3779B9U

static uint32_t read_u32_be(const uint8_t *data)
{
    uint32_t value = 0;

    // TEA interpreteaza cei 4 bytes ca uint32_t in big-endian.
    value |= ((uint32_t)data[0]) << 24U;
    value |= ((uint32_t)data[1]) << 16U;
    value |= ((uint32_t)data[2]) << 8U;
    value |= ((uint32_t)data[3]);

    return value;
}

static void write_u32_be(uint8_t *data, uint32_t value)
{
    // Scrie un uint32_t in format big-endian.
    data[0] = (uint8_t)(value >> 24U);
    data[1] = (uint8_t)(value >> 16U);
    data[2] = (uint8_t)(value >> 8U);
    data[3] = (uint8_t)value;
}

void tea_encrypt_block(uint8_t block[TEA_BLOCK_SIZE],
                       const uint8_t key[TEA_KEY_SIZE])
{
    // Blocul de 64 biti este impartit in doua jumatati de 32 biti.
    uint32_t v0 = read_u32_be(block);
    uint32_t v1 = read_u32_be(block + 4);

    // Cheia de 128 biti este impartita in patru cuvinte de 32 biti.
    uint32_t k0 = read_u32_be(key);
    uint32_t k1 = read_u32_be(key + 4);
    uint32_t k2 = read_u32_be(key + 8);
    uint32_t k3 = read_u32_be(key + 12);

    uint32_t sum = 0;

    // In fiecare runda actualizam pe rand cele doua jumatati ale blocului.
    for (int i = 0; i < TEA_ROUNDS; i++) {
        sum += TEA_DELTA;

        v0 += (((v1 << 4U) + k0) ^ (v1 + sum) ^ ((v1 >> 5U) + k1));
        v1 += (((v0 << 4U) + k2) ^ (v0 + sum) ^ ((v0 >> 5U) + k3));
    }

    write_u32_be(block, v0);
    write_u32_be(block + 4, v1);
}

void tea_decrypt_block(uint8_t block[TEA_BLOCK_SIZE],
                       const uint8_t key[TEA_KEY_SIZE])
{
    // Citim blocul criptat in aceleasi doua jumatati folosite la criptare.
    uint32_t v0 = read_u32_be(block);
    uint32_t v1 = read_u32_be(block + 4);

    uint32_t k0 = read_u32_be(key);
    uint32_t k1 = read_u32_be(key + 4);
    uint32_t k2 = read_u32_be(key + 8);
    uint32_t k3 = read_u32_be(key + 12);

    // Pornim de la suma ultimei runde si mergem inapoi.
    uint32_t sum = TEA_DELTA * TEA_ROUNDS;

    // Operatiile sunt inversele celor din criptare, in ordine inversa.
    for (int i = 0; i < TEA_ROUNDS; i++) {
        v1 -= (((v0 << 4U) + k2) ^ (v0 + sum) ^ ((v0 >> 5U) + k3));
        v0 -= (((v1 << 4U) + k0) ^ (v1 + sum) ^ ((v1 >> 5U) + k1));

        sum -= TEA_DELTA;
    }

    write_u32_be(block, v0);
    write_u32_be(block + 4, v1);
}
