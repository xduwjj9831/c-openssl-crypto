/**
 * ============================================================================
 *  cipher.c — 对称加密实现
 *
 *  全部使用 OpenSSL EVP_CIPHER 高层 API，不手写任何加密逻辑。
 *
 *  GCM 模式处理：
 *    - 加密：输出 cipher = 密文 + 认证标签(最后 tag_size 字节)
 *    - 解密：输入 cipher = 密文 + 认证标签(最后 tag_size 字节)
 * ============================================================================
 */

#include "cipher.h"
#include <string.h>
#include <openssl/evp.h>
#include <openssl/err.h>

/* ---------------------------------------------------------------------------
 *  算法 → EVP_CIPHER 映射表
 * --------------------------------------------------------------------------- */
struct CipherCtx {
    EVP_CIPHER_CTX *ctx;
};

CipherCtx *cipher_ctx_new(void)
{
    CipherCtx *c = (CipherCtx *)calloc(1, sizeof(CipherCtx));
    if (!c) return NULL;
    c->ctx = EVP_CIPHER_CTX_new();
    if (!c->ctx) { free(c); return NULL; }
    return c;
}

void cipher_ctx_free(CipherCtx *c)
{
    if (!c) return;
    if (c->ctx) {
        EVP_CIPHER_CTX_free(c->ctx);
    }
    OPENSSL_cleanse(c, sizeof(CipherCtx));
    free(c);
}

/* ---------------------------------------------------------------------------
 *  算法 → EVP_CIPHER 映射
 * --------------------------------------------------------------------------- */
static const EVP_CIPHER *algo_to_evp(CipherAlgo algo)
{
    switch (algo) {
        case CIPHER_AES_128_ECB: return EVP_aes_128_ecb();
        case CIPHER_AES_128_CBC: return EVP_aes_128_cbc();
        case CIPHER_AES_128_CTR: return EVP_aes_128_ctr();
        case CIPHER_AES_128_GCM: return EVP_aes_128_gcm();
        case CIPHER_AES_192_ECB: return EVP_aes_192_ecb();
        case CIPHER_AES_192_CBC: return EVP_aes_192_cbc();
        case CIPHER_AES_192_CTR: return EVP_aes_192_ctr();
        case CIPHER_AES_192_GCM: return EVP_aes_192_gcm();
        case CIPHER_AES_256_ECB: return EVP_aes_256_ecb();
        case CIPHER_AES_256_CBC: return EVP_aes_256_cbc();
        case CIPHER_AES_256_CTR: return EVP_aes_256_ctr();
        case CIPHER_AES_256_GCM: return EVP_aes_256_gcm();
        case CIPHER_DES_ECB:     return EVP_des_ecb();
        case CIPHER_DES_CBC:     return EVP_des_cbc();
        case CIPHER_3DES_ECB:    return EVP_des_ede3_ecb();
        case CIPHER_3DES_CBC:    return EVP_des_ede3_cbc();
#if OPENSSL_VERSION_NUMBER >= 0x30000000L
        case CIPHER_SM4_ECB:     return EVP_sm4_ecb();
        case CIPHER_SM4_CBC:     return EVP_sm4_cbc();
#else
        case CIPHER_SM4_ECB:     return NULL;  /* SM4 需要 OpenSSL 3.x */
        case CIPHER_SM4_CBC:     return NULL;
#endif
        default: return NULL;
    }
}

const char *cipher_get_evp_name(CipherAlgo algo)
{
    const EVP_CIPHER *c = algo_to_evp(algo);
    return c ? EVP_CIPHER_get0_name(c) : NULL;
}

/* ---------------------------------------------------------------------------
 *  加密
 * --------------------------------------------------------------------------- */
int cipher_encrypt(CipherAlgo algo,
                   const Buffer *key, const Buffer *iv,
                   const Buffer *plain, Buffer *cipher)
{
    const AlgoInfo *info = cipher_get_info(algo);
    const EVP_CIPHER *evp = algo_to_evp(algo);

    if (!info || !evp) return ERR_ALGO_NOT_SUPPORTED;
    if (!key || !plain || !cipher) return ERR_NULL_PTR;
    if (key->len != (size_t)info->key_size) return ERR_KEY_SIZE;
    if (info->iv_size > 0 && (!iv || iv->len != (size_t)info->iv_size)) return ERR_INVALID_PARAM;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return ERR_MEMORY;

    int ret = CRYPTO_OK;
    int out_len = 0, tmp_len = 0;

    /* 分配输出缓冲区：密文最大长度 = 明文 + 块大小 */
    size_t max_out = plain->len + info->block_size;
    if (info->authenticated) max_out += info->tag_size;

    if (buffer_alloc(cipher, max_out) != CRYPTO_OK) {
        EVP_CIPHER_CTX_free(ctx);
        return ERR_MEMORY;
    }

    /* 初始化加密 */
    const uint8_t *iv_ptr = (info->iv_size > 0 && iv) ? iv->data : NULL;
    if (EVP_EncryptInit_ex(ctx, evp, NULL, key->data, iv_ptr) != 1) {
        ret = ERR_ENCRYPT; goto cleanup;
    }

    /* 如果 IV 长度为 0 但算法需要（比如 ECB），OpenSSL 会忽略 IV */

    /* 加密 */
    if (EVP_EncryptUpdate(ctx, cipher->data, &out_len, plain->data, (int)plain->len) != 1) {
        ret = ERR_ENCRYPT; goto cleanup;
    }
    int total = out_len;

    /* Finalize */
    if (EVP_EncryptFinal_ex(ctx, cipher->data + total, &tmp_len) != 1) {
        ret = ERR_ENCRYPT; goto cleanup;
    }
    total += tmp_len;

    /* GCM 模式：提取认证标签追加到密文后 */
    if (info->authenticated) {
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_GET_TAG, info->tag_size,
                                cipher->data + total) != 1) {
            ret = ERR_ENCRYPT; goto cleanup;
        }
        total += info->tag_size;
    }

    cipher->len = (size_t)total;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    if (ret != CRYPTO_OK) buffer_free(cipher);
    return ret;
}

/* ---------------------------------------------------------------------------
 *  解密
 * --------------------------------------------------------------------------- */
int cipher_decrypt(CipherAlgo algo,
                   const Buffer *key, const Buffer *iv,
                   const Buffer *cipher_in, Buffer *plain)
{
    const AlgoInfo *info = cipher_get_info(algo);
    const EVP_CIPHER *evp = algo_to_evp(algo);

    if (!info || !evp) return ERR_ALGO_NOT_SUPPORTED;
    if (!key || !cipher_in || !plain) return ERR_NULL_PTR;
    if (key->len != (size_t)info->key_size) return ERR_KEY_SIZE;
    if (info->iv_size > 0 && (!iv || iv->len != (size_t)info->iv_size)) return ERR_INVALID_PARAM;

    /* GCM 模式最低长度：认证标签 */
    if (info->authenticated && cipher_in->len < (size_t)info->tag_size)
        return ERR_INVALID_PARAM;

    EVP_CIPHER_CTX *ctx = EVP_CIPHER_CTX_new();
    if (!ctx) return ERR_MEMORY;

    int ret = CRYPTO_OK;
    int out_len = 0, tmp_len = 0;

    /* 实际密文数据（GCM 去掉尾部认证标签） */
    size_t cipher_len = cipher_in->len;
    if (info->authenticated) cipher_len -= (size_t)info->tag_size;

    /* 明文最大长度不超过密文 */
    if (buffer_alloc(plain, cipher_len + info->block_size) != CRYPTO_OK) {
        EVP_CIPHER_CTX_free(ctx);
        return ERR_MEMORY;
    }

    /* 初始化解密 */
    const uint8_t *iv_ptr = (info->iv_size > 0 && iv) ? iv->data : NULL;
    if (EVP_DecryptInit_ex(ctx, evp, NULL, key->data, iv_ptr) != 1) {
        ret = ERR_DECRYPT; goto cleanup;
    }

    /* GCM：设置预期认证标签 */
    if (info->authenticated) {
        if (EVP_CIPHER_CTX_ctrl(ctx, EVP_CTRL_GCM_SET_TAG, info->tag_size,
                                (void *)(cipher_in->data + cipher_len)) != 1) {
            ret = ERR_DECRYPT; goto cleanup;
        }
    }

    /* 解密 */
    if (EVP_DecryptUpdate(ctx, plain->data, &out_len,
                          cipher_in->data, (int)cipher_len) != 1) {
        ret = ERR_DECRYPT; goto cleanup;
    }
    int total = out_len;

    /* Finalize（GCM 在此验证认证标签） */
    if (EVP_DecryptFinal_ex(ctx, plain->data + total, &tmp_len) != 1) {
        ret = ERR_AUTH_TAG_MISMATCH;  /* GCM 认证失败 */
        goto cleanup;
    }
    total += tmp_len;

    plain->len = (size_t)total;

cleanup:
    EVP_CIPHER_CTX_free(ctx);
    if (ret != CRYPTO_OK) buffer_free(plain);
    return ret;
}
