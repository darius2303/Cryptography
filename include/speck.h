#ifndef SPECK_H
#define SPECK_H

#include <stdint.h>

// Varianta Speck folosita aici lucreaza cu cheie de 128 biti si blocuri de 64 biti.
#define SPECK_KEY_SIZE 16
#define SPECK_BLOCK_SIZE 8
#define SPECK_ROUNDS 27

// Cripteaza in-place un bloc de 8 bytes folosind cheia de 16 bytes.
void speck_encrypt_block(uint8_t block[SPECK_BLOCK_SIZE],
                         const uint8_t key[SPECK_KEY_SIZE]);

// Decripteaza in-place un bloc de 8 bytes folosind cheia de 16 bytes.
void speck_decrypt_block(uint8_t block[SPECK_BLOCK_SIZE],
                         const uint8_t key[SPECK_KEY_SIZE]);

#endif
