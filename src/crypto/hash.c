/**
 * ============================================================================
 *  hash.c — 哈希计算实现
 *
 *  全部使用 OpenSSL EVP_MD 高层 API。
 * ============================================================================
 */

#include "hash.h"
#include <string.h>
#include <openssl/evp.h>
#include <openssl/err.h>

struct HashCtx {
    EVP_MD_CTX *ctx;
    HashAlgo    algo;
    bool        finalized;
};

/* ---------------------------------------------------------------------------
 *  算法 → EVP_MD 映射
 * --------------------------------------------------------------------------- */
static const EVP_MD *algo_to_evp(HashAlgo algo)
{
    switch (algo) {
        case HASH_MD5:      return EVP_md5();
        case HASH_SHA1:     return EVP_sha1();
        case HASH_SHA256:   return EVP_sha256();
        case HASH_SHA384:   return EVP_sha384();
        case HASH_SHA512:   return EVP_sha512();
        case HASH_SHA3_256: return EVP_sha3_256();
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        case HASH_SM3:      return EVP_sm3();
#else
        case HASH_SM3:      return NULL;
#endif
        default: return NULL;
    }
}

/* ---------------------------------------------------------------------------
 *  一次性哈希
 * --------------------------------------------------------------------------- */
int hash_compute(HashAlgo algo, const Buffer *data, Buffer *digest)
{
    const AlgoInfo *info = hash_get_info(algo);
    const EVP_MD *md = algo_to_evp(algo);

    if (!info || !md) return ERR_ALGO_NOT_SUPPORTED;
    if (!data || !digest) return ERR_NULL_PTR;

    if (buffer_alloc(digest, (size_t)info->tag_size) != CRYPTO_OK)
        return ERR_MEMORY;

    unsigned int out_len = 0;
    if (EVP_Digest(data->data, data->len, digest->data, &out_len, md, NULL) != 1) {
        buffer_free(digest);
        return ERR_HASH;
    }

    digest->len = out_len;
    return CRYPTO_OK;
}

/* ---------------------------------------------------------------------------
 *  增量哈希
 * --------------------------------------------------------------------------- */
HashCtx *hash_init(HashAlgo algo)
{
    const EVP_MD *md = algo_to_evp(algo);
    if (!md) return NULL;

    HashCtx *h = (HashCtx *)calloc(1, sizeof(HashCtx));
    if (!h) return NULL;

    h->ctx = EVP_MD_CTX_new();
    if (!h->ctx) { free(h); return NULL; }

    if (EVP_DigestInit_ex(h->ctx, md, NULL) != 1) {
        EVP_MD_CTX_free(h->ctx);
        free(h);
        return NULL;
    }

    h->algo = algo;
    h->finalized = false;
    return h;
}

int hash_update(HashCtx *h, const Buffer *data)
{
    if (!h || !h->ctx || !data || h->finalized) return ERR_NULL_PTR;
    if (EVP_DigestUpdate(h->ctx, data->data, data->len) != 1)
        return ERR_HASH;
    return CRYPTO_OK;
}

int hash_final(HashCtx *h, Buffer *digest)
{
    if (!h || !h->ctx || !digest) return ERR_NULL_PTR;

    const AlgoInfo *info = hash_get_info(h->algo);
    if (!info) { hash_abort(h); return ERR_ALGO_NOT_SUPPORTED; }

    if (buffer_alloc(digest, (size_t)info->tag_size) != CRYPTO_OK) {
        hash_abort(h);
        return ERR_MEMORY;
    }

    unsigned int out_len = 0;
    if (EVP_DigestFinal_ex(h->ctx, digest->data, &out_len) != 1) {
        buffer_free(digest);
        hash_abort(h);
        return ERR_HASH;
    }

    digest->len = out_len;
    h->finalized = true;
    EVP_MD_CTX_free(h->ctx);
    free(h);
    return CRYPTO_OK;
}

void hash_abort(HashCtx *h)
{
    if (!h) return;
    if (h->ctx) EVP_MD_CTX_free(h->ctx);
    OPENSSL_cleanse(h, sizeof(HashCtx));
    free(h);
}
