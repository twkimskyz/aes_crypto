#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "aescrypt_lib.h"

int main()
{
    char plaintext[1024];
    printf("Input text: ");
    fgets(plaintext, sizeof(plaintext), stdin);
    plaintext[strcspn(plaintext, "\n")] = '\0';  // remove newline

    if (init_key_iv("../key") != 0) { // read aes_key.bin, aes_iv.bin
        fprintf(stderr, "Failed to initialize key/iv\n");
        return 1;
    }

    /* Call encryption function */
    char * encrypted = aes256cbc_base64_encrypt((const char *)plaintext);
    if (!encrypted) {
        fprintf(stderr, "Encryption failed\n");
        return 1;
    }

    printf("AES+Base64: %s\n", encrypted);
    free(encrypted);

    return 0;
}
