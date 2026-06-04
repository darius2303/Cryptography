#include "utils.h"

#include <ctype.h>
#include <stdio.h>
#include <string.h>

#define HEX_BUFFER_SIZE 256

static int hex_value(char c)
{
    // Converteste un caracter hexadecimal intr-o valoare intre 0 si 15.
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

int read_hex_key(const char *path, uint8_t *key, size_t key_size)
{
    FILE *file = fopen(path, "r");
    char buffer[HEX_BUFFER_SIZE];

    // hex_count numara caracterele hex valide dupa eliminarea spatiilor.
    size_t hex_count = 0;
    char clean_hex[HEX_BUFFER_SIZE];

    if (file == NULL) {
        perror("fopen key");
        return -1;
    }

    if (fgets(buffer, sizeof(buffer), file) == NULL) {
        perror("fgets key");
        fclose(file);
        return -1;
    }

    if (fclose(file) != 0) {
        perror("fclose key");
        return -1;
    }

    // Eliminam spatii, taburi si newline-uri din cheia citita.
    for (size_t i = 0; buffer[i] != '\0'; i++) {
        if (!isspace((unsigned char)buffer[i])) {
            if (hex_count >= sizeof(clean_hex)) {
                fprintf(stderr, "Cheia este prea lunga.\n");
                return -1;
            }

            clean_hex[hex_count] = buffer[i];
            hex_count++;
        }
    }

    if (hex_count != key_size * 2U) {
        fprintf(stderr,
                "Cheia trebuie sa aiba exact %zu caractere hex.\n",
                key_size * 2U);
        return -1;
    }

    // Doua caractere hex reprezinta un byte al cheii.
    for (size_t i = 0; i < key_size; i++) {
        int high = hex_value(clean_hex[i * 2U]);
        int low = hex_value(clean_hex[i * 2U + 1U]);

        if (high < 0 || low < 0) {
            fprintf(stderr, "Cheia contine caractere care nu sunt hex.\n");
            return -1;
        }

        key[i] = (uint8_t)((high << 4) | low);
    }

    return 0;
}

void print_usage(const char *program_name)
{
    // Mesajul de ajutor arata variantele scurte si lungi ale optiunilor.
    printf("Utilizare:\n");
    printf("  %s -a tea   -e input -k key -o output\n", program_name);
    printf("  %s -a tea   -d input -k key -o output\n", program_name);
    printf("  %s -a speck -e input -k key -o output\n", program_name);
    printf("  %s -a speck -d input -k key -o output\n", program_name);
    printf("  %s -a rsa   -e input -k public_key -o output\n", program_name);
    printf("  %s -a rsa   -d input -k private_key -o output\n", program_name);
    printf("\n");

    printf("Varianta cu optiuni lungi:\n");
    printf("  %s --algorithm tea --encrypt input --key key --output output\n",
           program_name);
    printf("  %s --algorithm tea --decrypt input --key key --output output\n",
           program_name);
    printf("  %s --algorithm speck --encrypt input --key key --output output\n",
           program_name);
    printf("  %s --algorithm speck --decrypt input --key key --output output\n",
           program_name);
    printf("  %s --algorithm rsa --encrypt input --key public_key --output output\n",
           program_name);
    printf("  %s --algorithm rsa --decrypt input --key private_key --output output\n",
           program_name);
    printf("\n");

    printf("Optiuni:\n");
    printf("  -a, --algorithm   Algoritmul folosit: tea, speck sau rsa\n");
    printf("  -e, --encrypt     Cripteaza fisierul primit ca argument\n");
    printf("  -d, --decrypt     Decripteaza fisierul primit ca argument\n");
    printf("  -k, --key         Fisierul care contine cheia\n");
    printf("  -o, --output      Fisierul rezultat\n");
    printf("  -h, --help        Afiseaza acest mesaj\n");
    printf("\n");

    printf("Exemple:\n");
    printf("  %s -a tea -e input.txt -k keys/tea.key -o tea_encrypted.bin\n",
           program_name);
    printf("  %s -a tea -d tea_encrypted.bin -k keys/tea.key -o tea_decrypted.txt\n",
           program_name);
    printf("  %s --algorithm speck --encrypt input.txt --key keys/speck.key --output speck_encrypted.bin\n",
           program_name);
    printf("  %s --algorithm speck --decrypt speck_encrypted.bin --key keys/speck.key --output speck_decrypted.txt\n",
           program_name);
    printf("  %s --algorithm rsa --encrypt rsa_input.txt --key keys/rsa_public.key --output rsa_encrypted.bin\n",
           program_name);
    printf("  %s --algorithm rsa --decrypt rsa_encrypted.bin --key keys/rsa_private.key --output rsa_decrypted.txt\n",
           program_name);
}
