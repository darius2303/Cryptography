#include "ctr.h"
#include "tea.h"
#include "speck.h"

#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#include <unistd.h>

#define BUFFER_SIZE 4096

#define TEA_CTR_MAGIC "TEACTR1"
#define SPECK_CTR_MAGIC "SPKCTR1"
#define CTR_MAGIC_SIZE 7

// Tip comun pentru functiile care cripteaza un bloc de 8 bytes.
typedef void (*block_encrypt_function)(uint8_t block[8],
                                       const uint8_t key[16]);

static void make_iv(uint8_t iv[CTR_IV_SIZE])
{
    // IV simplu: combina timpul curent cu PID-ul procesului.
    uint64_t value = (uint64_t)time(NULL);

    value ^= ((uint64_t)getpid()) << 32U;

    // Scriem valoarea in big-endian pentru a avea o ordine stabila in fisier.
    for (int i = 0; i < CTR_IV_SIZE; i++) {
        iv[i] = (uint8_t)(value >> (56U - (unsigned int)i * 8U));
    }
}

static void make_counter_block(uint8_t block[8],
                               const uint8_t iv[CTR_IV_SIZE],
                               uint64_t counter)
{
    uint64_t value = 0;

    // Reconstruim IV-ul ca numar pe 64 biti.
    for (int i = 0; i < CTR_IV_SIZE; i++) {
        value <<= 8U;
        value |= iv[i];
    }

    // In modul CTR, fiecare bloc foloseste IV + counter.
    value += counter;

    for (int i = 0; i < 8; i++) {
        block[i] = (uint8_t)(value >> (56U - (unsigned int)i * 8U));
    }
}

static void xor_with_keystream(uint8_t *buffer,
                               size_t size,
                               const uint8_t key[16],
                               const uint8_t iv[CTR_IV_SIZE],
                               uint64_t *counter,
                               block_encrypt_function encrypt_block)
{
    size_t offset = 0;

    // Acelasi XOR cu keystream-ul se foloseste si la criptare, si la decriptare.
    while (offset < size) {
        uint8_t stream_block[8];
        size_t block_bytes = 8;

        if (size - offset < 8) {
            block_bytes = size - offset;
        }

        make_counter_block(stream_block, iv, *counter);

        // Criptarea contorului produce bytes pseudo-aleatori pentru blocul curent.
        encrypt_block(stream_block, key);

        for (size_t i = 0; i < block_bytes; i++) {
            buffer[offset + i] ^= stream_block[i];
        }

        offset += block_bytes;
        (*counter)++;
    }
}

static int ctr_encrypt_file(const char *input_path,
                            const char *output_path,
                            const uint8_t key[16],
                            const char *magic,
                            block_encrypt_function encrypt_block)
{
    FILE *input = fopen(input_path, "rb");
    FILE *output = NULL;
    uint8_t buffer[BUFFER_SIZE];
    uint8_t iv[CTR_IV_SIZE];
    uint64_t counter = 0;

    // Deschidem fisierele in mod binar ca sa nu fie alterate newline-urile.
    if (input == NULL) {
        perror("fopen input");
        return -1;
    }

    output = fopen(output_path, "wb");
    if (output == NULL) {
        perror("fopen output");
        fclose(input);
        return -1;
    }

    make_iv(iv);

    // Header-ul identifica algoritmul folosit la decriptare.
    if (fwrite(magic, 1, CTR_MAGIC_SIZE, output) != CTR_MAGIC_SIZE) {
        perror("fwrite magic");
        fclose(input);
        fclose(output);
        return -1;
    }

    // IV-ul nu este secret, dar trebuie pastrat pentru decriptare.
    if (fwrite(iv, 1, CTR_IV_SIZE, output) != CTR_IV_SIZE) {
        perror("fwrite iv");
        fclose(input);
        fclose(output);
        return -1;
    }

    while (1) {
        size_t bytes_read = fread(buffer, 1, sizeof(buffer), input);

        // Procesam bucati mari pentru eficienta, dar CTR lucreaza intern pe blocuri de 8 bytes.
        if (bytes_read > 0) {
            xor_with_keystream(buffer,
                               bytes_read,
                               key,
                               iv,
                               &counter,
                               encrypt_block);

            if (fwrite(buffer, 1, bytes_read, output) != bytes_read) {
                perror("fwrite encrypted");
                fclose(input);
                fclose(output);
                return -1;
            }
        }

        if (bytes_read < sizeof(buffer)) {
            if (ferror(input)) {
                perror("fread input");
                fclose(input);
                fclose(output);
                return -1;
            }

            break;
        }
    }

    if (fclose(input) != 0) {
        perror("fclose input");
        fclose(output);
        return -1;
    }

    if (fclose(output) != 0) {
        perror("fclose output");
        return -1;
    }

    return 0;
}

static int ctr_decrypt_file(const char *input_path,
                            const char *output_path,
                            const uint8_t key[16],
                            const char *expected_magic,
                            const char *algorithm_name,
                            block_encrypt_function encrypt_block)
{
    FILE *input = fopen(input_path, "rb");
    FILE *output = NULL;
    uint8_t buffer[BUFFER_SIZE];
    uint8_t iv[CTR_IV_SIZE];
    char magic[CTR_MAGIC_SIZE];
    uint64_t counter = 0;

    // Fisierul criptat contine: magic, IV, apoi datele criptate.
    if (input == NULL) {
        perror("fopen input");
        return -1;
    }

    output = fopen(output_path, "wb");
    if (output == NULL) {
        perror("fopen output");
        fclose(input);
        return -1;
    }

    if (fread(magic, 1, CTR_MAGIC_SIZE, input) != CTR_MAGIC_SIZE) {
        fprintf(stderr, "Fisier criptat invalid: lipseste header-ul.\n");
        fclose(input);
        fclose(output);
        return -1;
    }

    // Verificam header-ul ca sa nu decriptam accidental cu algoritmul gresit.
    if (memcmp(magic, expected_magic, CTR_MAGIC_SIZE) != 0) {
        fprintf(stderr,
                "Fisierul nu pare sa fie criptat cu %s CTR.\n",
                algorithm_name);
        fclose(input);
        fclose(output);
        return -1;
    }

    if (fread(iv, 1, CTR_IV_SIZE, input) != CTR_IV_SIZE) {
        fprintf(stderr, "Fisier criptat invalid: lipseste IV-ul.\n");
        fclose(input);
        fclose(output);
        return -1;
    }

    while (1) {
        size_t bytes_read = fread(buffer, 1, sizeof(buffer), input);

        // In CTR decriptarea este identica matematic cu criptarea: XOR cu acelasi keystream.
        if (bytes_read > 0) {
            xor_with_keystream(buffer,
                               bytes_read,
                               key,
                               iv,
                               &counter,
                               encrypt_block);

            if (fwrite(buffer, 1, bytes_read, output) != bytes_read) {
                perror("fwrite decrypted");
                fclose(input);
                fclose(output);
                return -1;
            }
        }

        if (bytes_read < sizeof(buffer)) {
            if (ferror(input)) {
                perror("fread input");
                fclose(input);
                fclose(output);
                return -1;
            }

            break;
        }
    }

    if (fclose(input) != 0) {
        perror("fclose input");
        fclose(output);
        return -1;
    }

    if (fclose(output) != 0) {
        perror("fclose output");
        return -1;
    }

    return 0;
}

int tea_ctr_encrypt_file(const char *input_path,
                         const char *output_path,
                         const uint8_t key[16])
{
    // Wrapper pentru varianta CTR care foloseste functia de bloc TEA.
    return ctr_encrypt_file(input_path,
                            output_path,
                            key,
                            TEA_CTR_MAGIC,
                            tea_encrypt_block);
}

int tea_ctr_decrypt_file(const char *input_path,
                         const char *output_path,
                         const uint8_t key[16])
{
    // La CTR folosim tot functia de criptare a blocului pentru generarea keystream-ului.
    return ctr_decrypt_file(input_path,
                            output_path,
                            key,
                            TEA_CTR_MAGIC,
                            "TEA",
                            tea_encrypt_block);
}

int speck_ctr_encrypt_file(const char *input_path,
                           const char *output_path,
                           const uint8_t key[16])
{
    // Wrapper pentru varianta CTR care foloseste functia de bloc Speck.
    return ctr_encrypt_file(input_path,
                            output_path,
                            key,
                            SPECK_CTR_MAGIC,
                            speck_encrypt_block);
}

int speck_ctr_decrypt_file(const char *input_path,
                           const char *output_path,
                           const uint8_t key[16])
{
    // Valideaza header-ul Speck si refoloseste rutina generica de CTR.
    return ctr_decrypt_file(input_path,
                            output_path,
                            key,
                            SPECK_CTR_MAGIC,
                            "Speck",
                            speck_encrypt_block);
}
