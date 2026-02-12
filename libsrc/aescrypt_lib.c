#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <errno.h>
#include <openssl/evp.h>
#include <openssl/bio.h>
#include <openssl/buffer.h>

#include "aescrypt_lib.h"

#define AES_KEYLEN 32
#define AES_IVLEN 16

unsigned char key[AES_KEYLEN];
unsigned char iv[AES_IVLEN];

static int read_bytes_from_file(const char *path, unsigned char *buffer, size_t expected_len)
{
    FILE *fp = fopen(path, "rb");
    if (!fp) {
        fprintf(stderr, "Failed to open file (%s) : %s\n", path, strerror(errno));
        return -1;
    }

    size_t read_len = fread(buffer, 1, expected_len, fp);
    if (read_len != expected_len) {
        fprintf(stderr, "Failed to read %zu bytes from file %s (bytes read: %zu)\n", expected_len, path, read_len);
        fclose(fp);
        return -1;
    }

    fclose(fp);
    return 0;
}

int init_key_iv(const char *dir)
{
    static int initialized = 0;

	char key_path[512];
	char iv_path[512];
	size_t dir_len;

    if (initialized) {
        return 0;
    }

	if (!dir || dir[0] == '\0') {
		dir = "./key";
	}

	dir_len = strlen(dir);

	if (dir_len > 0 && (dir[dir_len - 1] == '/')) {
		snprintf(key_path, sizeof(key_path), "%saes_key.bin", dir);
		snprintf(iv_path, sizeof(iv_path), "%saes_iv.bin", dir);
	} else {
		snprintf(key_path, sizeof(key_path), "%s/aes_key.bin", dir);
		snprintf(iv_path, sizeof(iv_path), "%s/aes_iv.bin", dir);
	}

    if (read_bytes_from_file(key_path, key, AES_KEYLEN) != 0) {
        return -1;
    }
    if (read_bytes_from_file(iv_path, iv, AES_IVLEN) != 0) {
        return -1;
    }

    initialized = 1;
    return 0;
}

/* ================================================================ */
/* Legacy API: Base64 Encoding and AES Encryption (with malloc)      */
/* ================================================================ */

/* Base64 Encoding function */
static char * base64_encode(const unsigned char* input, int length)
{
    int out_len = 4 * ((length + 2) / 3);
    char *encoded = (char*)malloc(out_len + 1);
    if (!encoded) return NULL;

    int olen = EVP_EncodeBlock((unsigned char*)encoded, input, length);
    if (olen < 0) {
        free(encoded);
        return NULL;
    }
    encoded[olen] = '\0';
    return encoded;
}

char * aes256cbc_base64_encrypt(const char* plaintext)
{
    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return NULL;

    int plaintext_len = strlen(plaintext);

    if (!EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }

    unsigned char * ciphertext = (unsigned char*)malloc(plaintext_len + AES_BLOCK_SIZE);
    if (!ciphertext) {
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }

    int len, ciphertext_len;

    if (!EVP_EncryptUpdate(ctx, ciphertext, &len, (const unsigned char*)plaintext, plaintext_len)) {
        free(ciphertext);
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    ciphertext_len = len;

    if (!EVP_EncryptFinal_ex(ctx, ciphertext + len, &len)) {
        free(ciphertext);
        EVP_CIPHER_CTX_free(ctx);
        return NULL;
    }
    ciphertext_len += len;

    EVP_CIPHER_CTX_free(ctx);

    char* encoded = base64_encode(ciphertext, ciphertext_len);
    free(ciphertext);

    return encoded;
}

/* ================================================================ */
/* Legacy API: Base64 Decoding and AES Decryption (with malloc)      */
/* ================================================================ */

/* Base64 Decoding function */
static unsigned char * base64_decode(const char* input, int* out_len)
{
    int input_len = strlen(input);
    int max_out = 3 * (input_len / 4) + 3;
    unsigned char* buffer = (unsigned char*)malloc(max_out);
    if (!buffer) return NULL;

    int olen = EVP_DecodeBlock(buffer, (const unsigned char*)input, input_len);
    if (olen < 0) {
        free(buffer);
        return NULL;
    }
    /* Adjust for padding '=' characters */
    int padding = 0;
    if (input_len >= 1 && input[input_len - 1] == '=') padding++;
    if (input_len >= 2 && input[input_len - 2] == '=') padding++;
    olen -= padding;
    if (olen < 0) {
        free(buffer);
        return NULL;
    }
    *out_len = olen;
    return buffer;
}

char * aes256cbc_base64_decrypt(const char* base64_input)
{
    int ciphertext_len = 0;
    unsigned char* ciphertext = base64_decode(base64_input, &ciphertext_len);
    if (!ciphertext) {
        fprintf(stderr, "Base64 decode failed\n");
        return NULL;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        free(ciphertext);
        return NULL;
    }

    if (!EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) {
        EVP_CIPHER_CTX_free(ctx);
        free(ciphertext);
        return NULL;
    }

    unsigned char * plaintext = (unsigned char*)malloc(ciphertext_len + 1);
    if (!plaintext) {
        EVP_CIPHER_CTX_free(ctx);
        free(ciphertext);
        return NULL;
    }

    int len, plaintext_len;

    if (!EVP_DecryptUpdate(ctx, plaintext, &len, ciphertext, ciphertext_len)) {
        fprintf(stderr, "DecryptUpdate failed\n");
        EVP_CIPHER_CTX_free(ctx);
        free(ciphertext);
        free(plaintext);
        return NULL;
    }
    plaintext_len = len;

    if (!EVP_DecryptFinal_ex(ctx, plaintext + len, &len)) {
        fprintf(stderr, "DecryptFinal failed ? padding error or invalid key/iv\n");
        EVP_CIPHER_CTX_free(ctx);
        free(ciphertext);
        free(plaintext);
        return NULL;
    }
    plaintext_len += len;
    plaintext[plaintext_len] = '\0';

    EVP_CIPHER_CTX_free(ctx);
    free(ciphertext);

    return (char*)plaintext;
}

/* ================================================================ */
/* Optimized API: User-provided buffer (no malloc)                  */
/* ================================================================ */

/**
 * Base64 Encoding (write directly to user buffer)
 * @return: Number of encoded bytes (-1 on failure)
 */
static int base64_encode_buf(const unsigned char* input, int length, 
                             char* output, size_t output_size)
{
    int out_len = 4 * ((length + 2) / 3);
    if ((size_t)(out_len + 1) > output_size) return -1;

    int olen = EVP_EncodeBlock((unsigned char*)output, input, length);
    if (olen < 0) return -1;
    output[olen] = '\0';
    return olen;
}

/**
 * AES-256-CBC Base64 Encryption (user-provided buffer)
 * @return: Length of encrypted string (-1 on failure)
 */
int aes256cbc_base64_encrypt_buf(const char* plaintext, 
                                  char* output, 
                                  size_t output_size)
{
    if (!plaintext || !output || output_size == 0) {
        return -1;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return -1;

    int plaintext_len = strlen(plaintext);
    unsigned char ciphertext[plaintext_len + AES_BLOCK_SIZE];
    int len, ciphertext_len;

    if (!EVP_EncryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    if (!EVP_EncryptUpdate(ctx, ciphertext, &len, 
                          (const unsigned char*)plaintext, plaintext_len)) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len = len;

    if (!EVP_EncryptFinal_ex(ctx, ciphertext + len, &len)) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    ciphertext_len += len;

    EVP_CIPHER_CTX_free(ctx);

    /* Base64 encode */
    int result = base64_encode_buf(ciphertext, ciphertext_len, output, output_size);
    return result;
}

/**
 * Base64 Decoding (decode directly to user buffer)
 * @return: Number of decoded bytes (-1 on failure)
 */
static int base64_decode_buf(const char* input, 
                             unsigned char* output, 
                             size_t output_size)
{
    if (!input || !output || output_size == 0) {
        return -1;
    }

    int input_len = strlen(input);
    int expected_out = 3 * (input_len / 4) + 3;
    if ((size_t)expected_out > output_size) return -1;

    int olen = EVP_DecodeBlock(output, (const unsigned char*)input, input_len);
    if (olen < 0) return -1;
    int padding = 0;
    if (input_len >= 1 && input[input_len - 1] == '=') padding++;
    if (input_len >= 2 && input[input_len - 2] == '=') padding++;
    olen -= padding;
    if (olen < 0) return -1;
    return olen;
}

/**
 * AES-256-CBC Base64 Decryption (user-provided buffer)
 * @return: Length of decrypted string (-1 on failure)
 */
int aes256cbc_base64_decrypt_buf(const char* base64_input,
                                  char* output,
                                  size_t output_size)
{
    if (!base64_input || !output || output_size == 0) {
        return -1;
    }

    unsigned char ciphertext[strlen(base64_input) + 1];
    int ciphertext_len = base64_decode_buf(base64_input, ciphertext, sizeof(ciphertext));
    
    if (ciphertext_len <= 0) {
        fprintf(stderr, "Base64 decode failed\n");
        return -1;
    }

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) {
        return -1;
    }

    if (!EVP_DecryptInit_ex(ctx, EVP_aes_256_cbc(), NULL, key, iv)) {
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }

    unsigned char plaintext_buf[ciphertext_len + AES_BLOCK_SIZE];
    int len, plaintext_len;

    if (!EVP_DecryptUpdate(ctx, plaintext_buf, &len, ciphertext, ciphertext_len)) {
        fprintf(stderr, "DecryptUpdate failed\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    plaintext_len = len;

    if (!EVP_DecryptFinal_ex(ctx, plaintext_buf + len, &len)) {
        fprintf(stderr, "DecryptFinal failed ? padding error or invalid key/iv\n");
        EVP_CIPHER_CTX_free(ctx);
        return -1;
    }
    plaintext_len += len;

    EVP_CIPHER_CTX_free(ctx);

    /* Copy to output buffer */
    if (plaintext_len + 1 > output_size) {
        return -1;  /* Buffer too small */
    }

    memcpy(output, plaintext_buf, plaintext_len);
    output[plaintext_len] = '\0';

    return plaintext_len;
}
