#ifndef TEA_H
#define TEA_H

#include <stdint.h>

// TEA foloseste o cheie de 128 biti, blocuri de 64 biti si 32 de runde.
#define TEA_KEY_SIZE 16
#define TEA_BLOCK_SIZE 8
#define TEA_ROUNDS 32

// Cripteaza in-place un bloc de 8 bytes folosind cheia de 16 bytes.
void tea_encrypt_block(uint8_t block[TEA_BLOCK_SIZE],
                       const uint8_t key[TEA_KEY_SIZE]);

// Decripteaza in-place un bloc de 8 bytes folosind cheia de 16 bytes.
void tea_decrypt_block(uint8_t block[TEA_BLOCK_SIZE],
                       const uint8_t key[TEA_KEY_SIZE]);

#endif
