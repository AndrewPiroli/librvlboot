// This Source Code Form is subject to the terms of the Mozilla Public
// License, v. 2.0. If a copy of the MPL was not distributed with this
// file, You can obtain one at https://mozilla.org/MPL/2.0/.

// Cross platform crypto for boot2
// SHA and AES are OpenSSL on PC and on Wii their respective native accelerators are used
// BigInts and RSA is hand rolled on all platforms :)

#include "boot2_crypto.h"

#include <string.h>

#ifdef HW_RVL
#include <ogc/aes.h>
#include <ogc/sha.h>
#else
#include <limits.h>
#include <openssl/evp.h>
#endif

static const u8 Boot2EmptySha1[BOOT2_SHA1_SIZE] = {
    0xda, 0x39, 0xa3, 0xee, 0x5e, 0x6b, 0x4b, 0x0d,
    0x32, 0x55, 0xbf, 0xef, 0x95, 0x60, 0x18, 0x90,
    0xaf, 0xd8, 0x07, 0x09,
};

bool Boot2Sha1Status(const u8 *data, size_t size, u8 *digest,
                     struct Boot2CryptoStatus *status) {
    if (status)
        *status = (struct Boot2CryptoStatus){ 0 };
    if (!digest || (!data && size != 0) || size > UINT32_MAX) {
        if (status)
            status->operation_result = -4;
        return false;
    }
    if (size == 0) {
        memcpy(digest, Boot2EmptySha1, sizeof(Boot2EmptySha1));
        return true;
    }

#ifdef HW_RVL
    u8 aligned_digest[BOOT2_SHA1_SIZE] __attribute__((aligned(32)));
    s32 init_result = SHA_Init();
    if (status)
        status->init_result = init_result;
    if (init_result < 0)
        return false;
    s32 result = SHA_Calculate(data, (u32)size, aligned_digest);
    s32 close_result = SHA_Close();
    if (status) {
        status->operation_result = result;
        status->close_result = close_result;
    }
    if (result < 0 || close_result < 0)
        return false;
    memcpy(digest, aligned_digest, sizeof(aligned_digest));
    return true;
#else
    unsigned int digest_size = 0;
    bool ok = EVP_Digest(data, size, digest, &digest_size, EVP_sha1(), NULL) == 1 &&
              digest_size == BOOT2_SHA1_SIZE;
    if (status)
        status->operation_result = ok ? 0 : -1;
    return ok;
#endif
}

bool Boot2Sha1(const u8 *data, size_t size, u8 *digest) {
    return Boot2Sha1Status(data, size, digest, NULL);
}

#ifndef HW_RVL
static bool Boot2AesCbc(const u8 *key, const u8 *iv, const u8 *input,
                        u8 *output, size_t size, bool encrypt) {
    if (!key || !iv || (!input && size != 0) || (!output && size != 0) ||
        size % BOOT2_AES_BLOCK_SIZE != 0 || size > INT_MAX)
        return false;
    if (size == 0)
        return true;

    EVP_CIPHER_CTX *context = EVP_CIPHER_CTX_new();
    if (!context)
        return false;
    int output_size = 0;
    int final_size = 0;
    bool ok = EVP_CipherInit_ex(context, EVP_aes_128_cbc(), NULL, key, iv, encrypt) == 1 &&
              EVP_CIPHER_CTX_set_padding(context, 0) == 1 &&
              EVP_CipherUpdate(context, output, &output_size, input, (int)size) == 1 &&
              EVP_CipherFinal_ex(context, output + output_size, &final_size) == 1 &&
              (size_t)(output_size + final_size) == size;
    EVP_CIPHER_CTX_free(context);
    return ok;
}
#endif

bool Boot2Aes128CbcDecrypt(const u8 *key, const u8 *iv, const u8 *input,
                           u8 *output, size_t size) {
#ifdef HW_RVL
    if (!key || !iv || (!input && size != 0) || (!output && size != 0) ||
        size % BOOT2_AES_BLOCK_SIZE != 0 || size > UINT32_MAX)
        return false;
    if (size == 0)
        return true;

    u8 key_copy[BOOT2_AES_KEY_SIZE] __attribute__((aligned(32)));
    u8 iv_copy[BOOT2_AES_BLOCK_SIZE] __attribute__((aligned(32)));
    memcpy(key_copy, key, sizeof(key_copy));
    memcpy(iv_copy, iv, sizeof(iv_copy));
    s32 init_result = AES_Init();
    if (init_result < 0) {
        memset(key_copy, 0, sizeof(key_copy));
        return false;
    }
    s32 result = AES_Decrypt(key_copy, BOOT2_AES_KEY_SIZE,
                             iv_copy, sizeof(iv_copy), input, output, (u32)size);
    s32 close_result = AES_Close();
    memset(key_copy, 0, sizeof(key_copy));
    return result >= 0 && close_result >= 0;
#else
    return Boot2AesCbc(key, iv, input, output, size, false);
#endif
}

bool Boot2Aes128CbcEncryptStatus(const u8 *key, const u8 *iv, const u8 *input,
                                 u8 *output, size_t size,
                                 struct Boot2CryptoStatus *status) {
    if (status)
        *status = (struct Boot2CryptoStatus){ 0 };
#ifdef HW_RVL
    if (!key || !iv || (!input && size != 0) || (!output && size != 0) ||
        size % BOOT2_AES_BLOCK_SIZE != 0 || size > UINT32_MAX) {
        if (status)
            status->operation_result = -4;
        return false;
    }
    if (size == 0)
        return true;

    u8 key_copy[BOOT2_AES_KEY_SIZE] __attribute__((aligned(32)));
    u8 iv_copy[BOOT2_AES_BLOCK_SIZE] __attribute__((aligned(32)));
    memcpy(key_copy, key, sizeof(key_copy));
    memcpy(iv_copy, iv, sizeof(iv_copy));
    s32 init_result = AES_Init();
    if (status)
        status->init_result = init_result;
    if (init_result < 0) {
        memset(key_copy, 0, sizeof(key_copy));
        return false;
    }
    s32 result = AES_Encrypt(key_copy, BOOT2_AES_KEY_SIZE,
                             iv_copy, sizeof(iv_copy), input, output, (u32)size);
    s32 close_result = AES_Close();
    if (status) {
        status->operation_result = result;
        status->close_result = close_result;
    }
    memset(key_copy, 0, sizeof(key_copy));
    return result >= 0 && close_result >= 0;
#else
    bool ok = Boot2AesCbc(key, iv, input, output, size, true);
    if (status)
        status->operation_result = ok ? 0 : -1;
    return ok;
#endif
}

bool Boot2Aes128CbcEncrypt(const u8 *key, const u8 *iv, const u8 *input,
                           u8 *output, size_t size) {
    return Boot2Aes128CbcEncryptStatus(key, iv, input, output, size, NULL);
}

// RSA stuff now
// Would not recommend using this code outside of this context
#define BOOT2_RSA_MAX_MODULUS_SIZE 512u
#define BOOT2_RSA_MAX_LIMBS (BOOT2_RSA_MAX_MODULUS_SIZE / 4u)
#define BOOT2_MAX_CERTIFICATES 8u

struct Boot2BigInt {
    u32 limbs[BOOT2_RSA_MAX_LIMBS + 1];
};

struct Boot2Certificate {
    const u8 *data;
    size_t size;
    size_t payload;
};

static const char Boot2RootModulusHex[] =
    "F8246C58BAE7500301FBB7C2EBE0010571DA922378F0514EC0031DD0D21ED3D0"
    "7EFC852069B5DE9BB951A8BC90A244926D379295AE9436AAA6A302510C7B1DED"
    "D5FB20869D7F3016F6BE65D383A16DB3321B95351890B17002937EE193F57E99"
    "A2474E9D3824C7AEE38541F567E7518C7A0E38E7EBAF41191BCFF17B42A6B4ED"
    "E6CE8DE7318F7F5204B3990E226745AFD485B24493008B08C7F6B7E56B02B3E8"
    "FE0C9D859CB8B68223B8AB27EE5F6538078B2DB91E2A153E85818072A23B6DD9"
    "3281054F6FB0F6F5AD283ECA0B7AF35455E03DA7B68326F3EC834AF314048AC6"
    "DF20D28508673CAB62A2C7BC131A533E0B66806B1C30664B372331BDC4B0CAD8"
    "D11EE7BBD9285548AAEC1F66E821B3C8A0476900C5E688E80CCE3C61D69CBBA1"
    "37C6604F7A72DD8C7B3E3D51290DAA6A597B081F9D3633A3467A356109ACA7DD"
    "7D2E2FB2C1AEB8E20F4892D8B9F8B46F4E3C11F4F47D8B757DFEFEA3899C3359"
    "5C5EFDEBCBABE8413E3A9A803C69356EB2B2AD5CC4C858455EF5F7B30644B47C"
    "64068CDF809F76025A2DB446E03D7CF62F34E702457B02A4CF5D9DD53CA53A7C"
    "A629788C67CA08BFECCA43A957AD16C94E1CD875CA107DCE7E0118F0DF6BFEE5"
    "1DDBD991C26E60CD4858AA592C820075F29F526C917C6FE5403EA7D4A50CEC3B"
    "7384DE886E82D2EB4D4E42B5F2B149A81EA7CE7144DC2994CFC44E1F91CBD495";

static void Boot2BigFromBytes(struct Boot2BigInt *value, const u8 *bytes, size_t size) {
    memset(value, 0, sizeof(*value));
    for (size_t index = 0; index < size; index++) {
        value->limbs[index / 4] |=
            (u32)bytes[size - index - 1] << ((index % 4) * 8);
    }
}

static void Boot2BigToBytes(const struct Boot2BigInt *value, u8 *bytes, size_t size) {
    for (size_t index = 0; index < size; index++)
        bytes[size - index - 1] = (u8)(value->limbs[index / 4] >> ((index % 4) * 8));
}

static int Boot2BigCompare(const struct Boot2BigInt *left,
                           const struct Boot2BigInt *right, size_t limbs) {
    if (left->limbs[limbs] != right->limbs[limbs])
        return left->limbs[limbs] > right->limbs[limbs] ? 1 : -1;
    for (size_t index = limbs; index > 0; index--) {
        size_t current = index - 1;
        if (left->limbs[current] != right->limbs[current])
            return left->limbs[current] > right->limbs[current] ? 1 : -1;
    }
    return 0;
}

static void Boot2BigSubtract(struct Boot2BigInt *value,
                             const struct Boot2BigInt *modulus, size_t limbs) {
    u64 borrow = 0;
    for (size_t index = 0; index <= limbs; index++) {
        u64 subtrahend = (u64)modulus->limbs[index] + borrow;
        u64 current = value->limbs[index];
        value->limbs[index] = (u32)(current - subtrahend);
        borrow = current < subtrahend;
    }
}

static void Boot2BigAddMod(struct Boot2BigInt *left, struct Boot2BigInt *right,
                           const struct Boot2BigInt *modulus,
                           struct Boot2BigInt *output, size_t limbs) {
    u64 carry = 0;
    memset(output, 0, sizeof(*output));
    for (size_t index = 0; index < limbs; index++) {
        u64 sum = (u64)left->limbs[index] + right->limbs[index] + carry;
        output->limbs[index] = (u32)sum;
        carry = sum >> 32;
    }
    output->limbs[limbs] = (u32)carry;
    if (Boot2BigCompare(output, modulus, limbs) >= 0)
        Boot2BigSubtract(output, modulus, limbs);
}

static void Boot2BigMultiplyMod(const struct Boot2BigInt *left,
                                const struct Boot2BigInt *right,
                                const struct Boot2BigInt *modulus,
                                struct Boot2BigInt *output, size_t limbs) {
    struct Boot2BigInt storage[3];
    struct Boot2BigInt *accumulator = &storage[0];
    struct Boot2BigInt *base = &storage[1];
    struct Boot2BigInt *sum = &storage[2];

    memset(accumulator, 0, sizeof(*accumulator));
    *base = *left;

    size_t bits = limbs * 32;
    while (bits > 0 && !((right->limbs[(bits - 1) / 32] >> ((bits - 1) % 32)) & 1))
        bits--;

    for (size_t bit = 0; bit < bits; bit++) {
        if ((right->limbs[bit / 32] >> (bit % 32)) & 1) {
            Boot2BigAddMod(accumulator, base, modulus, sum, limbs);
            struct Boot2BigInt *swap = accumulator;
            accumulator = sum;
            sum = swap;
        }
        if (bit + 1 < bits) {
            Boot2BigAddMod(base, base, modulus, sum, limbs);
            struct Boot2BigInt *swap = base;
            base = sum;
            sum = swap;
        }
    }

    *output = *accumulator;
}

static void Boot2BigModExp(const u8 *signature, const u8 *modulus_bytes,
                           size_t modulus_size, u32 exponent, u8 *decoded) {
    size_t limbs = modulus_size / 4;
    struct Boot2BigInt modulus;
    struct Boot2BigInt base;
    struct Boot2BigInt result;
    struct Boot2BigInt temporary;

    Boot2BigFromBytes(&modulus, modulus_bytes, modulus_size);
    Boot2BigFromBytes(&base, signature, modulus_size);
    memset(&result, 0, sizeof(result));
    result.limbs[0] = 1;

    int highest_bit = 31;
    while (highest_bit > 0 && !((exponent >> highest_bit) & 1))
        highest_bit--;
    for (int bit = highest_bit; bit >= 0; bit--) {
        Boot2BigMultiplyMod(&result, &result, &modulus, &temporary, limbs);
        result = temporary;
        if ((exponent >> bit) & 1) {
            Boot2BigMultiplyMod(&result, &base, &modulus, &temporary, limbs);
            result = temporary;
        }
    }

    Boot2BigToBytes(&result, decoded, modulus_size);
}

static bool Boot2SignedHeader(const u8 *data, size_t size, size_t *header) {
    u32 type;
    if (!Boot2ReadU32BE(data, size, 0, &type))
        return false;
    switch (type) {
        case 0x10000:
            *header = 0x240;
            return true;
        case 0x10001:
            *header = 0x140;
            return true;
        case 0x10002:
            *header = 0x80;
            return true;
        default:
            return false;
    }
}

static size_t Boot2FixedStringLength(const u8 *data, size_t size) {
    size_t length = 0;
    while (length < size && data[length])
        length++;
    return length;
}

static bool Boot2FixedStringEquals(const u8 *data, size_t size, const char *expected) {
    size_t expected_size = strlen(expected);
    return Boot2FixedStringLength(data, size) == expected_size &&
           !memcmp(data, expected, expected_size);
}

static bool Boot2CertificateNameMatches(const struct Boot2Certificate *certificate,
                                        const u8 *issuer) {
    const u8 *first = certificate->data + certificate->payload;
    const u8 *second = first + 0x44;
    size_t issuer_size = Boot2FixedStringLength(issuer, 0x40);
    size_t first_size = Boot2FixedStringLength(first, 0x40);
    size_t second_size = Boot2FixedStringLength(second, 0x40);

    return issuer_size == first_size + 1 + second_size &&
           !memcmp(issuer, first, first_size) && issuer[first_size] == '-' &&
           !memcmp(issuer + first_size + 1, second, second_size);
}

static int Boot2HexNibble(char value) {
    if (value >= '0' && value <= '9')
        return value - '0';
    if (value >= 'a' && value <= 'f')
        return value - 'a' + 10;
    if (value >= 'A' && value <= 'F')
        return value - 'A' + 10;
    return -1;
}

static bool Boot2DecodeRootModulus(u8 *modulus) {
    if (strlen(Boot2RootModulusHex) != BOOT2_RSA_MAX_MODULUS_SIZE * 2)
        return false;
    for (size_t index = 0; index < BOOT2_RSA_MAX_MODULUS_SIZE; index++) {
        int high = Boot2HexNibble(Boot2RootModulusHex[index * 2]);
        int low = Boot2HexNibble(Boot2RootModulusHex[index * 2 + 1]);
        if (high < 0 || low < 0)
            return false;
        modulus[index] = (u8)((high << 4) | low);
    }
    return true;
}

static enum Boot2SignatureStatus Boot2VerifyRsa(const u8 *data, size_t data_size,
                                                 size_t header, const u8 *modulus,
                                                 size_t modulus_size, u32 exponent) {
    if (!((header == 0x140 && modulus_size == 256) ||
          (header == 0x240 && modulus_size == 512)) ||
        data_size < header || data_size < 4 + modulus_size)
        return BOOT2_SIGNATURE_BAD;

    const u8 *signature = data + 4;
    if (memcmp(signature, modulus, modulus_size) >= 0)
        return BOOT2_SIGNATURE_BAD;

    struct Boot2BigInt modulus_value;
    Boot2BigFromBytes(&modulus_value, modulus, modulus_size);
    bool modulus_is_zero = true;
    for (size_t index = 0; index < modulus_size / 4; index++) {
        if (modulus_value.limbs[index] != 0) {
            modulus_is_zero = false;
            break;
        }
    }
    if (modulus_is_zero)
        return BOOT2_SIGNATURE_BAD;

    u8 decoded[BOOT2_RSA_MAX_MODULUS_SIZE];
    u8 expected[BOOT2_RSA_MAX_MODULUS_SIZE];
    u8 hash[BOOT2_SHA1_SIZE];
    static const u8 der[16] = {
        0x00, 0x30, 0x21, 0x30, 0x09, 0x06, 0x05, 0x2b,
        0x0e, 0x03, 0x02, 0x1a, 0x05, 0x00, 0x04, 0x14,
    };

    Boot2BigModExp(signature, modulus, modulus_size, exponent, decoded);
    if (!Boot2Sha1(data + header, data_size - header, hash))
        return BOOT2_SIGNATURE_NOT_CHECKED;

    memset(expected, 0xff, modulus_size);
    expected[0] = 0;
    expected[1] = 1;
    memcpy(expected + modulus_size - 36, der, sizeof(der));
    memcpy(expected + modulus_size - BOOT2_SHA1_SIZE, hash, sizeof(hash));
    if (!memcmp(decoded, expected, modulus_size))
        return BOOT2_SIGNATURE_OFFICIAL;

    for (size_t index = 0; index < sizeof(hash); index++) {
        if (hash[index] != decoded[modulus_size - sizeof(hash) + index])
            return BOOT2_SIGNATURE_BAD;
        if (hash[index] == 0)
            return BOOT2_SIGNATURE_FAKESIGNED;
    }
    return BOOT2_SIGNATURE_FAKESIGNED;
}

static bool Boot2ParseCertificates(const u8 *data, size_t size,
                                   struct Boot2Certificate *certificates,
                                   size_t *certificate_count) {
    size_t position = 0;
    size_t count = 0;

    while (position < size) {
        bool padding = true;
        for (size_t index = position; index < size; index++) {
            if (data[index] != 0 && data[index] != 0xff) {
                padding = false;
                break;
            }
        }
        if (padding)
            break;

        size_t header;
        u32 key_type;
        if (!Boot2SignedHeader(data + position, size - position, &header) ||
            !Boot2ReadU32BE(data, size, position + header + 0x40, &key_type))
            return false;

        size_t payload;
        size_t modulus_size;
        switch (key_type) {
            case 0:
                payload = 0x2c0;
                modulus_size = 512;
                break;
            case 1:
                payload = 0x1c0;
                modulus_size = 256;
                break;
            case 2:
                payload = 0x100;
                modulus_size = 0;
                break;
            default:
                return false;
        }
        (void)modulus_size;
        if (!Boot2RangeValid(size - position, 0, header) ||
            header > SIZE_MAX - payload ||
            !Boot2RangeValid(size - position, 0, header + payload) || count >= 8)
            return false;

        certificates[count].data = data + position;
        certificates[count].size = header + payload;
        certificates[count].payload = header;
        count++;
        position += header + payload;
    }

    *certificate_count = count;
    return true;
}

enum Boot2SignatureStatus Boot2VerifyChain(const u8 *data, size_t data_size,
                                            const u8 *certificates_data,
                                            size_t certificates_size) {
    struct Boot2Certificate certificates[BOOT2_MAX_CERTIFICATES];
    size_t certificate_count = 0;
    const u8 *current = data;
    size_t current_size = data_size;
    bool fakesigned = false;

    if (!data || !certificates_data ||
        !Boot2ParseCertificates(certificates_data, certificates_size,
                                certificates, &certificate_count))
        return BOOT2_SIGNATURE_NOT_CHECKED;

    for (size_t depth = 0; depth < 8; depth++) {
        size_t header;
        if (!Boot2SignedHeader(current, current_size, &header) ||
            !Boot2RangeValid(current_size, header, 0x40))
            return BOOT2_SIGNATURE_NOT_CHECKED;

        const u8 *issuer = current + header;
        const struct Boot2Certificate *signer = NULL;
        const u8 *modulus = NULL;
        size_t modulus_size = 0;
        u32 exponent = 0;
        u8 root_modulus[BOOT2_RSA_MAX_MODULUS_SIZE];

        if (Boot2FixedStringEquals(issuer, 0x40, "Root")) {
            if (!Boot2DecodeRootModulus(root_modulus))
                return BOOT2_SIGNATURE_NOT_CHECKED;
            modulus = root_modulus;
            modulus_size = sizeof(root_modulus);
            exponent = 0x00010001;
        }
        else {
            for (size_t index = 0; index < certificate_count; index++) {
                if (Boot2CertificateNameMatches(&certificates[index], issuer)) {
                    signer = &certificates[index];
                    break;
                }
            }
            if (!signer)
                return BOOT2_SIGNATURE_NOT_CHECKED;

            u32 key_type;
            if (!Boot2ReadU32BE(signer->data, signer->size,
                                signer->payload + 0x40, &key_type))
                return BOOT2_SIGNATURE_NOT_CHECKED;
            if (key_type == 0)
                modulus_size = 512;
            else if (key_type == 1)
                modulus_size = 256;
            else
                return BOOT2_SIGNATURE_NOT_CHECKED;

            size_t key_offset = signer->payload + 0x88;
            if (!Boot2RangeValid(signer->size, key_offset, modulus_size + 4) ||
                !Boot2ReadU32BE(signer->data, signer->size,
                                key_offset + modulus_size, &exponent))
                return BOOT2_SIGNATURE_NOT_CHECKED;
            modulus = signer->data + key_offset;
        }

        enum Boot2SignatureStatus status =
            Boot2VerifyRsa(current, current_size, header, modulus, modulus_size, exponent);
        if (status == BOOT2_SIGNATURE_FAKESIGNED)
            fakesigned = true;
        else if (status != BOOT2_SIGNATURE_OFFICIAL)
            return status;

        if (!signer)
            return fakesigned ? BOOT2_SIGNATURE_FAKESIGNED : BOOT2_SIGNATURE_OFFICIAL;
        current = signer->data;
        current_size = signer->size;
    }

    return BOOT2_SIGNATURE_NOT_CHECKED;
}
