// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

#pragma once

#include "boot2_core.h"

#define BOOT2_SHA1_SIZE 20u
#define BOOT2_AES_KEY_SIZE 16u
#define BOOT2_AES_BLOCK_SIZE 16u

struct Boot2CryptoStatus {
    int init_result;
    int operation_result;
    int close_result;
};

bool Boot2Sha1(const u8 *data, size_t size, u8 *digest);
bool Boot2Sha1Status(const u8 *data, size_t size, u8 *digest,
                     struct Boot2CryptoStatus *status);
bool Boot2Aes128CbcDecrypt(const u8 *key, const u8 *iv, const u8 *input,
                           u8 *output, size_t size);
bool Boot2Aes128CbcEncrypt(const u8 *key, const u8 *iv, const u8 *input,
                           u8 *output, size_t size);
bool Boot2Aes128CbcEncryptStatus(const u8 *key, const u8 *iv, const u8 *input,
                                 u8 *output, size_t size,
                                 struct Boot2CryptoStatus *status);

enum Boot2SignatureStatus Boot2VerifyChain(const u8 *data, size_t data_size,
                                            const u8 *certificates,
                                            size_t certificates_size);
