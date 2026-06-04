#ifndef CTR_H
#define CTR_H

#include <stdint.h>

// IV-ul CTR are aceeasi dimensiune cu blocul TEA/Speck: 8 bytes.
#define CTR_IV_SIZE 8

// Cripteaza un fisier cu TEA in modul CTR.
int tea_ctr_encrypt_file(const char *input_path,
                         const char *output_path,
                         const uint8_t key[16]);

// Decripteaza un fisier produs de tea_ctr_encrypt_file.
int tea_ctr_decrypt_file(const char *input_path,
                         const char *output_path,
                         const uint8_t key[16]);

// Cripteaza un fisier cu Speck in modul CTR.
int speck_ctr_encrypt_file(const char *input_path,
                           const char *output_path,
                           const uint8_t key[16]);

// Decripteaza un fisier produs de speck_ctr_encrypt_file.
int speck_ctr_decrypt_file(const char *input_path,
                           const char *output_path,
                           const uint8_t key[16]);

#endif
