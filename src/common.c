/**
 * ============================================================================
 *  common.c — 全局类型实现
 * ============================================================================ */

#include "common.h"
#include <string.h>
#include <openssl/opensslv.h>
#include <openssl/crypto.h>

/* ---------------------------------------------------------------------------
 *  算法元信息表（集中管理，一处修改全局生效）
 * --------------------------------------------------------------------------- */

#define INFO(_name, _cat, _ks, _iv, _bs, _pad, _auth, _tag) \
    { .name = _name, .category = _cat, .key_size = _ks, .iv_size = _iv, \
      .block_size = _bs, .need_padding = _pad, .authenticated = _auth, .tag_size = _tag }

static const AlgoInfo s_cipher_info[CIPHER_COUNT] = {
    [CIPHER_AES_128_ECB] = INFO("AES-128-ECB", ALGO_CIPHER, 16,  0, 16, true,  false, 0),
    [CIPHER_AES_128_CBC] = INFO("AES-128-CBC", ALGO_CIPHER, 16, 16, 16, true,  false, 0),
    [CIPHER_AES_128_CTR] = INFO("AES-128-CTR", ALGO_CIPHER, 16, 16, 16, false, false, 0),
    [CIPHER_AES_128_GCM] = INFO("AES-128-GCM", ALGO_CIPHER, 16, 12, 16, false, true,  16),
    [CIPHER_AES_192_ECB] = INFO("AES-192-ECB", ALGO_CIPHER, 24,  0, 16, true,  false, 0),
    [CIPHER_AES_192_CBC] = INFO("AES-192-CBC", ALGO_CIPHER, 24, 16, 16, true,  false, 0),
    [CIPHER_AES_192_CTR] = INFO("AES-192-CTR", ALGO_CIPHER, 24, 16, 16, false, false, 0),
    [CIPHER_AES_192_GCM] = INFO("AES-192-GCM", ALGO_CIPHER, 24, 12, 16, false, true,  16),
    [CIPHER_AES_256_ECB] = INFO("AES-256-ECB", ALGO_CIPHER, 32,  0, 16, true,  false, 0),
    [CIPHER_AES_256_CBC] = INFO("AES-256-CBC", ALGO_CIPHER, 32, 16, 16, true,  false, 0),
    [CIPHER_AES_256_CTR] = INFO("AES-256-CTR", ALGO_CIPHER, 32, 16, 16, false, false, 0),
    [CIPHER_AES_256_GCM] = INFO("AES-256-GCM", ALGO_CIPHER, 32, 12, 16, false, true,  16),
    [CIPHER_DES_ECB]     = INFO("DES-ECB",     ALGO_CIPHER,  8,  0,  8, true,  false, 0),
    [CIPHER_DES_CBC]     = INFO("DES-CBC",     ALGO_CIPHER,  8,  8,  8, true,  false, 0),
    [CIPHER_3DES_ECB]    = INFO("3DES-ECB",    ALGO_CIPHER, 24,  0,  8, true,  false, 0),
    [CIPHER_3DES_CBC]    = INFO("3DES-CBC",    ALGO_CIPHER, 24,  8,  8, true,  false, 0),
    [CIPHER_SM4_ECB]     = INFO("SM4-ECB",     ALGO_CIPHER, 16,  0, 16, true,  false, 0),
    [CIPHER_SM4_CBC]     = INFO("SM4-CBC",     ALGO_CIPHER, 16, 16, 16, true,  false, 0),
};

static const AlgoInfo s_hash_info[HASH_COUNT] = {
    [HASH_MD5]      = INFO("MD5",       ALGO_HASH, 0, 0, 0, false, false, 16),
    [HASH_SHA1]     = INFO("SHA-1",     ALGO_HASH, 0, 0, 0, false, false, 20),
    [HASH_SHA256]   = INFO("SHA-256",   ALGO_HASH, 0, 0, 0, false, false, 32),
    [HASH_SHA384]   = INFO("SHA-384",   ALGO_HASH, 0, 0, 0, false, false, 48),
    [HASH_SHA512]   = INFO("SHA-512",   ALGO_HASH, 0, 0, 0, false, false, 64),
    [HASH_SHA3_256] = INFO("SHA3-256",  ALGO_HASH, 0, 0, 0, false, false, 32),
    [HASH_SM3]      = INFO("SM3",       ALGO_HASH, 0, 0, 0, false, false, 32),
};

/* ---------------------------------------------------------------------------
 *  查询接口
 * --------------------------------------------------------------------------- */

const AlgoInfo *cipher_get_info(CipherAlgo algo)
{
    if (algo < 0 || algo >= CIPHER_COUNT) return NULL;
    return &s_cipher_info[algo];
}

const AlgoInfo *hash_get_info(HashAlgo algo)
{
    if (algo < 0 || algo >= HASH_COUNT) return NULL;
    return &s_hash_info[algo];
}

const char *cipher_algo_name(CipherAlgo algo)
{
    const AlgoInfo *info = cipher_get_info(algo);
    return info ? info->name : NULL;
}

const char *hash_algo_name(HashAlgo algo)
{
    const AlgoInfo *info = hash_get_info(algo);
    return info ? info->name : NULL;
}

/* 名称 → CipherAlgo 枚举 */
CipherAlgo cipher_from_name(const char *name)
{
    for (int i = 0; i < CIPHER_COUNT; i++) {
        if (strcmp(s_cipher_info[i].name, name) == 0)
            return (CipherAlgo)i;
    }
    return -1;
}

/* ---------------------------------------------------------------------------
 *  内存管理
 * --------------------------------------------------------------------------- */

void buffer_free(Buffer *buf)
{
    if (buf && buf->data) {
        free(buf->data);
        buf->data = NULL;
        buf->len  = 0;
    }
}

void buffer_secure_free(Buffer *buf)
{
    if (buf && buf->data && buf->len > 0) {
        OPENSSL_cleanse(buf->data, buf->len);
        free(buf->data);
        buf->data = NULL;
        buf->len  = 0;
    }
}

int buffer_alloc(Buffer *buf, size_t size)
{
    if (!buf) return ERR_NULL_PTR;
    buf->data = (uint8_t *)calloc(1, size);
    if (!buf->data && size > 0) return ERR_MEMORY;
    buf->len = size;
    return CRYPTO_OK;
}

int buffer_alloc_and_copy(Buffer *buf, const uint8_t *data, size_t len)
{
    if (!buf || !data) return ERR_NULL_PTR;
    int ret = buffer_alloc(buf, len);
    if (ret != CRYPTO_OK) return ret;
    memcpy(buf->data, data, len);
    return CRYPTO_OK;
}

/* ---------------------------------------------------------------------------
 *  版本信息
 * --------------------------------------------------------------------------- */

const char *crypto_version(void)
{
    return "1.0.0";
}

const char *openssl_version_str(void)
{
    return OpenSSL_version(OPENSSL_VERSION);
}
