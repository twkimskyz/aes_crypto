#ifndef ENCDEC_LIB_H
#define ENCDEC_LIB_H

#include <stddef.h>

#define AES_BLOCK_SIZE 16

/* PKCS#7 padded ciphertext length for AES-CBC (always adds 1..16 bytes). */
#define AES_CBC_PADDED_SIZE(input_len) \
    ((((input_len) / AES_BLOCK_SIZE) + 1) * AES_BLOCK_SIZE)

/* Base64 encoded length without trailing NUL terminator. */
#define AES_BASE64_ENCODED_SIZE(binary_len) \
    (4 * (((binary_len) + 2) / 3))

/* Maximum encrypted output buffer size including trailing NUL terminator. */
#define AES_MAX_ENCRYPTED_SIZE(input_len) \
    (AES_BASE64_ENCODED_SIZE(AES_CBC_PADDED_SIZE(input_len)) + 1)

#define AES_MAX_DECRYPTED_SIZE(base64_len) \
    ((base64_len) + 1)

int init_key_iv(const char *key_dir);

/* Legacy API (using malloc) */
char * aes256cbc_base64_encrypt(const char* plaintext);
char * aes256cbc_base64_decrypt(const char* base64_input);

/* Optimized API (user-provided buffer, no malloc) */
int aes256cbc_base64_encrypt_buf(const char* plaintext, char* output, size_t output_size);
int aes256cbc_base64_decrypt_buf(const char* base64_input, char* output, size_t output_size);

#endif // ENCDEC_LIB_H
