#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "aescrypt_lib.h"

int main()
{
    char input_base64[2048];
    printf("Input AES+Base64 string: ");
    fgets(input_base64, sizeof(input_base64), stdin);
    input_base64[strcspn(input_base64, "\n")] = '\0';

    if (init_key_iv("../key") != 0) { /* read aes_key.bin, aes_iv.bin */
        fprintf(stderr, "Failed to initialize key/iv\n");
        return 1;
    }

    char * decrypted = aes256cbc_base64_decrypt(input_base64);
    if (decrypted) {
        printf("Decoded text: %s\n", decrypted);
        free(decrypted);
    } else {
        printf("Decryption failed\n");
    }

    return 0;
}
