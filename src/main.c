#include "ctr.h"
#include "tea.h"
#include "speck.h"
#include "rsa.h"
#include "utils.h"

#include <getopt.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define MODE_NONE 0
#define MODE_ENCRYPT 1
#define MODE_DECRYPT 2

#define KEY_SIZE 16

// Ruleaza varianta TEA + CTR, alegand criptare sau decriptare dupa mode.
static int run_tea(int mode,
                   const char *input_path,
                   const char *output_path,
                   const uint8_t key[KEY_SIZE])
{
    if (mode == MODE_ENCRYPT) {
        if (tea_ctr_encrypt_file(input_path, output_path, key) != 0) {
            return -1;
        }

        printf("Criptare TEA + CTR finalizata cu succes.\n");
        return 0;
    }

    if (tea_ctr_decrypt_file(input_path, output_path, key) != 0) {
        return -1;
    }

    printf("Decriptare TEA + CTR finalizata cu succes.\n");
    return 0;
}

// Ruleaza varianta Speck + CTR, cu aceeasi interfata ca TEA.
static int run_speck(int mode,
                     const char *input_path,
                     const char *output_path,
                     const uint8_t key[KEY_SIZE])
{
    if (mode == MODE_ENCRYPT) {
        if (speck_ctr_encrypt_file(input_path, output_path, key) != 0) {
            return -1;
        }

        printf("Criptare Speck + CTR finalizata cu succes.\n");
        return 0;
    }

    if (speck_ctr_decrypt_file(input_path, output_path, key) != 0) {
        return -1;
    }

    printf("Decriptare Speck + CTR finalizata cu succes.\n");
    return 0;
}

// Ruleaza RSA; key_path este fisierul cu cheia publica sau privata.
static int run_rsa(int mode,
                   const char *input_path,
                   const char *output_path,
                   const char *key_path)
{
    if (mode == MODE_ENCRYPT) {
        if (rsa_encrypt_file(input_path, output_path, key_path) != 0) {
            return -1;
        }

        printf("Criptare RSA finalizata cu succes.\n");
        return 0;
    }

    if (rsa_decrypt_file(input_path, output_path, key_path) != 0) {
        return -1;
    }

    printf("Decriptare RSA finalizata cu succes.\n");
    return 0;
}

// Verifica daca au fost primite argumentele obligatorii si algoritmul este cunoscut.
static int check_arguments(const char *algorithm,
                           const char *input_path,
                           const char *key_path,
                           const char *output_path,
                           int mode,
                           const char *program_name)
{
    if (algorithm == NULL || input_path == NULL ||
        key_path == NULL || output_path == NULL ||
        mode == MODE_NONE) {
        print_usage(program_name);
        return -1;
    }

    if (strcmp(algorithm, "tea") != 0 &&
        strcmp(algorithm, "speck") != 0 &&
        strcmp(algorithm, "rsa") != 0) {
        fprintf(stderr, "Algoritm necunoscut: %s\n", algorithm);
        fprintf(stderr, "Algoritmi disponibili: tea, speck, rsa\n");
        return -1;
    }

    return 0;
}

int main(int argc, char **argv)
{
    const char *algorithm = NULL;
    const char *input_path = NULL;
    const char *key_path = NULL;
    const char *output_path = NULL;

    int mode = MODE_NONE;

    // getopt_long scrie aici optiunea curenta si indexul pentru optiunile lungi.
    int option = 0;
    int option_index = 0;

    // Cheia pentru TEA/Speck are 16 bytes; RSA isi citeste cheia separat din fisier.
    uint8_t key[KEY_SIZE];

    // Defineste maparea dintre optiunile lungi si literele scurte.
    static struct option long_options[] = {
        {"algorithm", required_argument, NULL, 'a'},
        {"encrypt", required_argument, NULL, 'e'},
        {"decrypt", required_argument, NULL, 'd'},
        {"key", required_argument, NULL, 'k'},
        {"output", required_argument, NULL, 'o'},
        {"help", no_argument, NULL, 'h'},
        {NULL, 0, NULL, 0}
    };

    // Parseaza argumentele din linia de comanda.
    while ((option = getopt_long(argc,
                                 argv,
                                 "a:e:d:k:o:h",
                                 long_options,
                                 &option_index)) != -1) {
        switch (option) {
        case 'a':
            algorithm = optarg;
            break;

        case 'e':
            mode = MODE_ENCRYPT;
            input_path = optarg;
            break;

        case 'd':
            mode = MODE_DECRYPT;
            input_path = optarg;
            break;

        case 'k':
            key_path = optarg;
            break;

        case 'o':
            output_path = optarg;
            break;

        case 'h':
            print_usage(argv[0]);
            return EXIT_SUCCESS;

        default:
            print_usage(argv[0]);
            return EXIT_FAILURE;
        }
    }

    if (check_arguments(algorithm,
                        input_path,
                        key_path,
                        output_path,
                        mode,
                        argv[0]) != 0) {
        return EXIT_FAILURE;
    }

    // Pentru algoritmii simetrici cheia este hex simplu; RSA foloseste format n/e sau n/d.
    if (strcmp(algorithm, "rsa") != 0) {
        if (read_hex_key(key_path, key, KEY_SIZE) != 0) {
            return EXIT_FAILURE;
        }
    }

    // Alege implementarea in functie de numele algoritmului primit.
    if (strcmp(algorithm, "tea") == 0) {
        if (run_tea(mode, input_path, output_path, key) != 0) {
            return EXIT_FAILURE;
        }
    } else if (strcmp(algorithm, "speck") == 0) {
        if (run_speck(mode, input_path, output_path, key) != 0) {
            return EXIT_FAILURE;
        }
    } else if (strcmp(algorithm, "rsa") == 0) {
        if (run_rsa(mode, input_path, output_path, key_path) != 0) {
            return EXIT_FAILURE;
        }
    }

    return EXIT_SUCCESS;
}
