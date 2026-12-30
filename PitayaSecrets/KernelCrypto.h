/* Copyright 2026 Alex Garcia
 * SPDX-License-Identifier: Apache-2.0
 * KernelCrypto.h: the functions for SHA-256 and AES that the kernel exports and the SDK has no header for, declared here. The SHA-256 is
 * libkern's, the AES corecrypto's (com.apple.kec.corecrypto). */
#pragma once
#include <stddef.h>
#include <stdint.h>

#ifdef __cplusplus
extern "C" {
#endif

typedef struct { uint64_t opaque[14]; } SHA256_CTX;     /* as large as libkern's: 108 bytes, in units of 8 */
void SHA256_Init(SHA256_CTX *context);
void SHA256_Update(SHA256_CTX *context, const void *data, size_t size);
void SHA256_Final(void *digest, SHA256_CTX *context);

struct ccmode_cbc;                                      /* one direction of CBC with one cipher */
const struct ccmode_cbc *ccaes_cbc_encrypt_mode(void);
const struct ccmode_cbc *ccaes_cbc_decrypt_mode(void);
int cccbc_one_shot(const struct ccmode_cbc *mode, size_t keySize, const void *key, const void *iv, size_t blocks, const void *from, void *to);   /* 0: done */

#ifdef __cplusplus
}
#endif
