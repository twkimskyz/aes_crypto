
Directory Structure:
--------------------
aes_crypto/
    |_ app/        # sample code for enc, dec
    |_ include/    # library header file
    |_ key         # key iv file
    |_ lib/        # Compiled static library (libaescrypt.a)
    |_ libsrc/     # Source code for libaesdec.a
    |_ Makefile    # Top-level makefile to build everything
    |_ readme.txt  # This file



Program Descriptions:
---------------------

enc.c :
    1) Read 'original string' from stdin
    2) Use aes256cbc_base64_encrypt() to get 'encrypted string'
    3) print out 'encrypted string'

dec.c :
    1) Read 'encrypted string' from stdin
    2) Use aes256cbc_base64_decrypt() to get 'original string'
    3) print out 'original string'

libaescrypt.a :
    1) 'original string' --> AES encryption --> BASE64 encoding --> 'encrypted string'
    2) 'encrypted string' --> BASE64 decoding --> AES decryption --> 'original string'


