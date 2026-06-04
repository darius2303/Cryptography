#include "rsa.h"
#include "bigint.h"

#include <stdio.h>
#include <stdint.h>
#include <string.h>

#define RSA_MAGIC "RSA1024"
#define RSA_MAGIC_SIZE 7
#define RSA_LINE_SIZE 512

typedef struct {
    // n este modulul RSA, iar exp este e pentru cheia publica sau d pentru cheia privata.
    BigInt1024 n;
    BigInt1024 exp;
} RsaKey;

static char *value_after_equal(char *line)
{
    // Liniile din cheie au forma "n=...", "e=..." sau "d=...".
    char *equal = strchr(line, '=');

    if (equal == NULL) {
        return NULL;
    }

    return equal + 1;
}

static int read_rsa_key(const char *path, RsaKey *key, int private_key)
{
    FILE *file = fopen(path, "r");
    char line[RSA_LINE_SIZE];

    // Urmarim separat daca am gasit modulul si exponentul necesar.
    int found_n = 0;
    int found_exp = 0;

    if (file == NULL) {
        perror("fopen rsa key");
        return -1;
    }

    bigint_zero(&key->n);
    bigint_zero(&key->exp);

    // Pentru cheia publica cautam e=, iar pentru cheia privata cautam d=.
    while (fgets(line, sizeof(line), file) != NULL) {
        if (strncmp(line, "n=", 2) == 0) {
            if (bigint_from_hex(&key->n, value_after_equal(line)) != 0) {
                fprintf(stderr, "Modulul n din cheia RSA este invalid.\n");
                fclose(file);
                return -1;
            }

            found_n = 1;
        } else if (!private_key && strncmp(line, "e=", 2) == 0) {
            if (bigint_from_hex(&key->exp, value_after_equal(line)) != 0) {
                fprintf(stderr, "Exponentul e din cheia RSA este invalid.\n");
                fclose(file);
                return -1;
            }

            found_exp = 1;
        } else if (private_key && strncmp(line, "d=", 2) == 0) {
            if (bigint_from_hex(&key->exp, value_after_equal(line)) != 0) {
                fprintf(stderr, "Exponentul d din cheia RSA este invalid.\n");
                fclose(file);
                return -1;
            }

            found_exp = 1;
        }
    }

    if (fclose(file) != 0) {
        perror("fclose rsa key");
        return -1;
    }

    if (!found_n || !found_exp) {
        fprintf(stderr, "Cheia RSA nu contine toate campurile necesare.\n");
        return -1;
    }

    return 0;
}

int rsa_encrypt_file(const char *input_path,
                     const char *output_path,
                     const char *key_path)
{
    FILE *input = fopen(input_path, "rb");
    FILE *output = NULL;
    RsaKey key;
    int ch;

    // Criptarea foloseste cheia publica: n si e.
    if (read_rsa_key(key_path, &key, 0) != 0) {
        return -1;
    }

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

    // Header-ul marcheaza fisierul ca fiind produs de criptarea RSA din acest program.
    if (fwrite(RSA_MAGIC, 1, RSA_MAGIC_SIZE, output) != RSA_MAGIC_SIZE) {
        perror("fwrite rsa magic");
        fclose(input);
        fclose(output);
        return -1;
    }

    // Criptam fiecare byte separat: c = m^e mod n, apoi scriem blocul pe 128 bytes.
    while ((ch = fgetc(input)) != EOF) {
        BigInt1024 message;
        BigInt1024 encrypted;
        uint8_t block[RSA_BYTES];

        bigint_from_u32(&message, (uint32_t)(unsigned char)ch);
        bigint_mod_pow(&encrypted, &message, &key.exp, &key.n);
        bigint_to_bytes_be(&encrypted, block);

        if (fwrite(block, 1, RSA_BYTES, output) != RSA_BYTES) {
            perror("fwrite rsa block");
            fclose(input);
            fclose(output);
            return -1;
        }
    }

    if (ferror(input)) {
        perror("fgetc input");
        fclose(input);
        fclose(output);
        return -1;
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

int rsa_decrypt_file(const char *input_path,
                     const char *output_path,
                     const char *key_path)
{
    FILE *input = fopen(input_path, "rb");
    FILE *output = NULL;
    RsaKey key;
    char magic[RSA_MAGIC_SIZE];
    uint8_t block[RSA_BYTES];

    // Decriptarea foloseste cheia privata: n si d.
    if (read_rsa_key(key_path, &key, 1) != 0) {
        return -1;
    }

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

    if (fread(magic, 1, RSA_MAGIC_SIZE, input) != RSA_MAGIC_SIZE) {
        fprintf(stderr, "Fisier RSA invalid: lipseste header-ul.\n");
        fclose(input);
        fclose(output);
        return -1;
    }

    // Verificam semnatura fisierului inainte sa citim blocurile RSA.
    if (memcmp(magic, RSA_MAGIC, RSA_MAGIC_SIZE) != 0) {
        fprintf(stderr, "Fisierul nu pare sa fie criptat cu RSA 1024.\n");
        fclose(input);
        fclose(output);
        return -1;
    }

    while (1) {
        size_t bytes_read = fread(block, 1, RSA_BYTES, input);

        // Fiecare bloc criptat RSA are exact 128 bytes pentru o cheie de 1024 biti.
        if (bytes_read == RSA_BYTES) {
            BigInt1024 encrypted;
            BigInt1024 decrypted;
            unsigned char plain_byte;

            bigint_from_bytes_be(&encrypted, block);
            bigint_mod_pow(&decrypted, &encrypted, &key.exp, &key.n);

            // Mesajul original era un singur byte, pastrat in octetul cel mai mic.
            plain_byte = (unsigned char)(decrypted.words[0] & 0xFFU);

            if (fputc(plain_byte, output) == EOF) {
                perror("fputc decrypted");
                fclose(input);
                fclose(output);
                return -1;
            }
        } else {
            if (bytes_read != 0U) {
                fprintf(stderr, "Fisier RSA invalid: bloc incomplet.\n");
                fclose(input);
                fclose(output);
                return -1;
            }

            if (ferror(input)) {
                perror("fread rsa block");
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
