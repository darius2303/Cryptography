#ifndef UTILS_H
#define UTILS_H

#include <stdint.h>
#include <stddef.h>

// Citeste o cheie scrisa hexadecimal si o transforma in bytes.
int read_hex_key(const char *path, uint8_t *key, size_t key_size);

// Afiseaza modul de folosire al programului in linia de comanda.
void print_usage(const char *program_name);

#endif
