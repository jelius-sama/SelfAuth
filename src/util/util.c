/*
 * SPDX-License-Identifier: AGPL-3.0-or-later
 * Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>
 */

#include "libmailer.h"
#include "util.h"
#include <openssl/crypto.h>
#include <openssl/evp.h>
#include <openssl/rand.h>
#include <stddef.h>
#include <stdint.h>

Result i_hate_my_life(const char *error) {
    Result res = result.ok_ptr(error);
    res.is_ok = false;
    res.error = (String){.data = NULL, .len = 0};
    return res;
}

Result sendMail(const char *to, const char *subject, const char *body) {
    MailerConfig *config = NULL;
    char *error = NULL;

    // Loads configuration from default location
    int status = LoadConfig(&config, &error);
    if (status != 0) {
        return i_hate_my_life(error);
    }

    status =
        SendMail(config->Host, config->Port, config->Username, config->Password,
                 config->From, to, subject, body, NULL, NULL, NULL, &error);

    if (status != 0) {
        FreeMailerConfig(config);
        return i_hate_my_life(error);
    }

    FreeMailerConfig(config);
    return result.ok_ptr(NULL);
}

static inline int random_bytes(uint8_t *buf, size_t len) {
    return RAND_bytes(buf, (int)len) == 1 ? 1 : 0;
}

static inline int sha256_raw(const uint8_t *data, size_t len,
                             uint8_t out_digest[32]) {
    unsigned int digest_len = 0;
    if (EVP_Digest(data, len, out_digest, &digest_len, EVP_sha256(), NULL) !=
        1) {
        return 0;
    }
    return digest_len == 32 ? 1 : 0;
}

static inline int consttime_equal(const uint8_t *a, const uint8_t *b,
                                  size_t len) {
    return CRYPTO_memcmp(a, b, len) == 0 ? 1 : 0;
}

// Writes 64 lowercase hex chars + NUL into out_hex (must be >= 65 bytes).
// Returns 1 on success, 0 on failure.
static inline int sha256_hex(const uint8_t *data, size_t len,
                             char out_hex[65]) {
    unsigned char digest[EVP_MAX_MD_SIZE];
    unsigned int digest_len = 0;

    if (EVP_Digest(data, len, digest, &digest_len, EVP_sha256(), NULL) != 1) {
        return 0;
    }

    static const char hex[] = "0123456789abcdef";
    for (unsigned int i = 0; i < digest_len; i++) {
        out_hex[i * 2] = hex[digest[i] >> 4];
        out_hex[i * 2 + 1] = hex[digest[i] & 0x0F];
    }
    out_hex[digest_len * 2] = '\0';
    return 1;
}

const UtilNamespace Util = {
    .checksum =
        {
            .sha256Hex = sha256_hex,
            .sha256Raw = sha256_raw,
            .consttimeEqual = consttime_equal,
            .randomBytes = random_bytes,
        },
    .sendMail = sendMail,
};
