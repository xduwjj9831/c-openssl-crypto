/**
 * ============================================================================
 *  kdf.c — 密钥派生函数实现
 *
 *  使用 OpenSSL 标准 API。
 * ============================================================================
 */

#include "kdf.h"
#include <string.h>
#include <openssl/evp.h>
#include <openssl/kdf.h>
#include <openssl/rand.h>

int kdf_pbkdf2(const Buffer *password, const Buffer *salt,
               int iterations, size_t key_len, Buffer *key)
{
    if (!password || !salt || !key) return ERR_NULL_PTR;
    if (iterations < 1) return ERR_INVALID_PARAM;

    if (buffer_alloc(key, key_len) != CRYPTO_OK)
        return ERR_MEMORY;

    if (PKCS5_PBKDF2_HMAC((const char *)password->data,
                          (int)password->len,
                          salt->data, (int)salt->len,
                          iterations, EVP_sha256(),
                          (int)key_len, key->data) != 1) {
        buffer_free(key);
        return ERR_OPENSSL;
    }

    return CRYPTO_OK;
}

int kdf_hkdf(const Buffer *ikm, const Buffer *salt,
             const Buffer *info, size_t key_len, Buffer *key)
{
    if (!ikm || !key) return ERR_NULL_PTR;

    if (buffer_alloc(key, key_len) != CRYPTO_OK)
        return ERR_MEMORY;

    /* 使用 EVP_KDF API (OpenSSL 3.x) 或 HKDF 扩展 */
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
    EVP_KDF *kdf = EVP_KDF_fetch(NULL, "HKDF", NULL);
    if (!kdf) { buffer_free(key); return ERR_OPENSSL; }

    EVP_KDF_CTX *kctx = EVP_KDF_CTX_new(kdf);
    EVP_KDF_free(kdf);

    if (!kctx) { buffer_free(key); return ERR_MEMORY; }

    OSSL_PARAM params[5], *p = params;
    *p++ = OSSL_PARAM_construct_utf8_string("digest", "SHA256", 0);
    *p++ = OSSL_PARAM_construct_octet_string("key", ikm->data, ikm->len);
    if (salt && salt->len > 0)
        *p++ = OSSL_PARAM_construct_octet_string("salt", salt->data, salt->len);
    if (info && info->len > 0)
        *p++ = OSSL_PARAM_construct_octet_string("info", info->data, info->len);
    *p = OSSL_PARAM_construct_end();

    int ret;
    if (EVP_KDF_derive(kctx, key->data, key_len, params) != 1) {
        ret = ERR_OPENSSL;
    } else {
        ret = CRYPTO_OK;
    }

    EVP_KDF_CTX_free(kctx);
    if (ret != CRYPTO_OK) buffer_free(key);
    return ret;
#else
    /* OpenSSL 1.1.1: 使用 HKDF 扩展 */
    EVP_PKEY_CTX *pctx = EVP_PKEY_CTX_new_id(EVP_PKEY_HKDF, NULL);
    if (!pctx) { buffer_free(key); return ERR_MEMORY; }

    int ret;
    if (EVP_PKEY_derive_init(pctx) <= 0 ||
        EVP_PKEY_CTX_set_hkdf_md(pctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set1_hkdf_key(pctx, ikm->data, (int)ikm->len) <= 0) {
        ret = ERR_OPENSSL; goto cleanup;
    }

    if (salt && salt->len > 0) {
        if (EVP_PKEY_CTX_set1_hkdf_salt(pctx, salt->data, (int)salt->len) <= 0) {
            ret = ERR_OPENSSL; goto cleanup;
        }
    }

    if (info && info->len > 0) {
        if (EVP_PKEY_CTX_add1_hkdf_info(pctx, info->data, (int)info->len) <= 0) {
            ret = ERR_OPENSSL; goto cleanup;
        }
    }

    size_t out_len = key_len;
    if (EVP_PKEY_derive(pctx, key->data, &out_len) <= 0) {
        ret = ERR_OPENSSL; goto cleanup;
    }
    key->len = out_len;
    ret = CRYPTO_OK;

cleanup:
    EVP_PKEY_CTX_free(pctx);
    if (ret != CRYPTO_OK) buffer_free(key);
    return ret;
#endif
}

int kdf_generate_salt(size_t salt_len, Buffer *salt)
{
    if (!salt) return ERR_NULL_PTR;
    if (buffer_alloc(salt, salt_len) != CRYPTO_OK)
        return ERR_MEMORY;

    if (RAND_bytes(salt->data, (int)salt_len) != 1) {
        buffer_free(salt);
        return ERR_OPENSSL;
    }
    return CRYPTO_OK;
}
