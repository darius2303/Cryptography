#ifndef RSA_H
#define RSA_H

// Cripteaza fisierul de intrare folosind cheia publica RSA indicata de key_path.
int rsa_encrypt_file(const char *input_path,
                     const char *output_path,
                     const char *key_path);

// Decripteaza fisierul de intrare folosind cheia privata RSA indicata de key_path.
int rsa_decrypt_file(const char *input_path,
                     const char *output_path,
                     const char *key_path);

#endif
