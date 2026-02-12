#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>

#include "aescrypt_lib.h"

#define TEST_ITERATIONS 100000
#define TEST_DATA_SIZE 256

/* Calculate time difference in microseconds using clock_gettime (POSIX) */
static long get_time_diff_us(struct timespec start, struct timespec end)
{
    return (end.tv_sec - start.tv_sec) * 1000000 + 
           (end.tv_nsec - start.tv_nsec) / 1000;
}

int main()
{
    struct timespec start, end;
    char testdata[TEST_DATA_SIZE];
    char encrypted[2048];
    char decrypted[2048];
    long total_time_legacy = 0, total_time_optimized = 0;
    int i;
    
    /* Generate test data */
    memset(testdata, 'A', TEST_DATA_SIZE - 1);
    testdata[TEST_DATA_SIZE - 1] = '\0';
    
    if (init_key_iv("../key") != 0) {
        fprintf(stderr, "Failed to initialize key/iv\n");
        return 1;
    }
    
    printf("===============================================\n");
    printf("AES Encryption/Decryption Performance Benchmark\n");
    printf("===============================================\n");
    printf("Test data size: %d bytes\n", TEST_DATA_SIZE - 1);
    printf("Iterations: %d\n\n", TEST_ITERATIONS);
    /* Warm-up to mitigate one-time initialization costs */
    for (i = 0; i < 100; i++) {
        aes256cbc_base64_encrypt_buf(testdata, encrypted, sizeof(encrypted));
        aes256cbc_base64_decrypt_buf(encrypted, decrypted, sizeof(decrypted));
    }
    
    /* ===== Legacy API (with malloc) test ===== */
    printf("[1] Legacy API (with malloc):\n");
    printf("-----------\n");
    
    total_time_legacy = 0;
    for (i = 0; i < TEST_ITERATIONS; i++) {
        clock_gettime(CLOCK_MONOTONIC, &start);

        char *result = aes256cbc_base64_encrypt(testdata);
        if (result) {
            free(result);
        }
        
        clock_gettime(CLOCK_MONOTONIC, &end);
        total_time_legacy += get_time_diff_us(start, end);
    }
    
    printf("Total time for %d encryptions: %.2f ms\n", TEST_ITERATIONS, 
           total_time_legacy / 1000.0);
    printf("Average time: %.2f us per operation\n\n", 
           total_time_legacy / (double)TEST_ITERATIONS);
    
    /* ===== Optimized API (stack buffer) test ===== */
    printf("[2] Optimized API (stack buffer):\n");
    printf("-----------\n");
    
    total_time_optimized = 0;
    for (i = 0; i < TEST_ITERATIONS; i++) {
        clock_gettime(CLOCK_MONOTONIC, &start);

        int result = aes256cbc_base64_encrypt_buf(testdata, encrypted, sizeof(encrypted));
        (void)result;  /* Suppress unused variable warning */
        
        clock_gettime(CLOCK_MONOTONIC, &end);
        total_time_optimized += get_time_diff_us(start, end);
    }
    
    printf("Total time for %d encryptions: %.2f ms\n", TEST_ITERATIONS, 
           total_time_optimized / 1000.0);
    printf("Average time: %.2f us per operation\n\n", 
           total_time_optimized / (double)TEST_ITERATIONS);
    
    /* ===== Performance improvement ===== */
    printf("===============================================\n");
    printf("Performance Improvement:\n");
    printf("===============================================\n");
    double improvement = (total_time_legacy - total_time_optimized) / (double)total_time_legacy * 100.0;
    printf("Speed improvement: %.2f%%\n", improvement);
    printf("Speedup factor: %.2f x faster\n\n", 
           total_time_legacy / (double)total_time_optimized);
    
    /* ===== Decryption test ===== */
    printf("[3] Decryption Performance Comparison:\n");
    printf("-----------\n");
    
    /* Prepare encrypted data in advance */
    aes256cbc_base64_encrypt_buf(testdata, encrypted, sizeof(encrypted));
    
    /* Legacy */
    total_time_legacy = 0;
    for (i = 0; i < TEST_ITERATIONS; i++) {
        clock_gettime(CLOCK_MONOTONIC, &start);

        char *result = aes256cbc_base64_decrypt(encrypted);
        if (result) {
            free(result);
        }
        
        clock_gettime(CLOCK_MONOTONIC, &end);
        total_time_legacy += get_time_diff_us(start, end);
    }
    
    printf("Legacy API: %.2f us per operation\n", 
           total_time_legacy / (double)TEST_ITERATIONS);
    
    /* Optimized */
    total_time_optimized = 0;
    for (i = 0; i < TEST_ITERATIONS; i++) {
        clock_gettime(CLOCK_MONOTONIC, &start);

        int result = aes256cbc_base64_decrypt_buf(encrypted, decrypted, sizeof(decrypted));
        (void)result;  /* Suppress unused variable warning */
        
        clock_gettime(CLOCK_MONOTONIC, &end);
        total_time_optimized += get_time_diff_us(start, end);
    }
    
    printf("Optimized API: %.2f us per operation\n", 
           total_time_optimized / (double)TEST_ITERATIONS);
    
    improvement = (total_time_legacy - total_time_optimized) / (double)total_time_legacy * 100.0;
    printf("Performance improvement: %.2f%%\n\n", improvement);
    
    printf("===============================================\n");
    printf("Benchmark Complete\n");
    printf("===============================================\n");
    
    return 0;
}
