/**
 * ============================================================================
 *  rsa.c — RSA 非对称加密实现
 *
 *  使用 OpenSSL EVP_PKEY 高层 API + OAEP 填充。
 *  与原项目的区别：
 *    - 原项目手写大数运算（仅数学演示，无填充）
 *    - 本项目使用标准 OAEP 填充，可处理任意长度明文
 * ============================================================================
 */

#include "rsa.h"
#include <string.h>
#include <openssl/evp.h>
#include <openssl/pem.h>
#include <openssl/rsa.h>
#include <openssl/err.h>
#include <openssl/bio.h>

struct RSAKeyPair {
    EVP_PKEY *pkey;  /* 包含公钥和私钥 */
    bool has_private;
};

/* ---------------------------------------------------------------------------
 *  密钥生成
 * --------------------------------------------------------------------------- */
int rsa_keygen(int bits, uint64_t e, RSAKeyPair **out)
{
    if (!out) return ERR_NULL_PTR;
    if (bits != 2048 && bits != 4096) return ERR_INVALID_PARAM;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new_id(EVP_PKEY_RSA, NULL);
    if (!ctx) return ERR_OPENSSL;

    uint64_t exp_val = (e == 0) ? RSA_F4 : e;

    int ret = CRYPTO_OK;
    if (EVP_PKEY_keygen_init(ctx) <= 0) {
        ret = ERR_OPENSSL;
        goto cleanup;
    }

    /* 设置密钥长度和公钥指数 */
    /* OpenSSL 3.x 中 EVP_PKEY_CTX_set_rsa_keygen_pubexp 标记为 deprecated，
     * 但仍是跨版本最稳定的方式。 */
    #pragma GCC diagnostic push
    #pragma GCC diagnostic ignored "-Wdeprecated-declarations"
    if (EVP_PKEY_CTX_set_rsa_keygen_bits(ctx, bits) <= 0) {
        ret = ERR_OPENSSL;
        goto cleanup;
    }
    BIGNUM *bn_exp = BN_new();
    if (!bn_exp) { ret = ERR_MEMORY; goto cleanup; }
    BN_set_word(bn_exp, exp_val);
    EVP_PKEY_CTX_set_rsa_keygen_pubexp(ctx, bn_exp);
    BN_free(bn_exp);
    #pragma GCC diagnostic pop

    EVP_PKEY *pkey = NULL;
    if (EVP_PKEY_keygen(ctx, &pkey) <= 0 || !pkey) {
        ret = ERR_OPENSSL;
        goto cleanup;
    }

    RSAKeyPair *kp = (RSAKeyPair *)calloc(1, sizeof(RSAKeyPair));
    if (!kp) { EVP_PKEY_free(pkey); ret = ERR_MEMORY; goto cleanup; }

    kp->pkey = pkey;
    kp->has_private = true;
    *out = kp;

cleanup:
    EVP_PKEY_CTX_free(ctx);
    return ret;
}

void rsa_keypair_free(RSAKeyPair *key)
{
    if (!key) return;
    if (key->pkey) EVP_PKEY_free(key->pkey);
    OPENSSL_cleanse(key, sizeof(RSAKeyPair));
    free(key);
}

/* ---------------------------------------------------------------------------
 *  PEM 导出 / 导入
 * --------------------------------------------------------------------------- */
static int bio_to_buffer(BIO *bio, Buffer *buf)
{
    long len = BIO_get_mem_data(bio, NULL);
    if (len <= 0) return ERR_OPENSSL;

    if (buffer_alloc(buf, (size_t)len + 1) != CRYPTO_OK)
        return ERR_MEMORY;

    BIO_read(bio, buf->data, (int)len);
    buf->data[len] = '\0';
    buf->len = (size_t)len;
    return CRYPTO_OK;
}

int rsa_get_public_pem(const RSAKeyPair *key, Buffer *pem)
{
    if (!key || !key->pkey || !pem) return ERR_NULL_PTR;

    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) return ERR_MEMORY;

    int ret;
    if (PEM_write_bio_PUBKEY(bio, key->pkey) != 1) {
        ret = ERR_OPENSSL; goto cleanup;
    }
    ret = bio_to_buffer(bio, pem);

cleanup:
    BIO_free(bio);
    return ret;
}

int rsa_get_private_pem(const RSAKeyPair *key, Buffer *pem)
{
    if (!key || !key->pkey || !pem) return ERR_NULL_PTR;
    if (!key->has_private) return ERR_NOT_SUPPORTED;

    BIO *bio = BIO_new(BIO_s_mem());
    if (!bio) return ERR_MEMORY;

    int ret;
    if (PEM_write_bio_PrivateKey(bio, key->pkey, NULL, NULL, 0, NULL, NULL) != 1) {
        ret = ERR_OPENSSL; goto cleanup;
    }
    ret = bio_to_buffer(bio, pem);

cleanup:
    BIO_free(bio);
    return ret;
}

int rsa_load_public_pem(const Buffer *pem, RSAKeyPair **out)
{
    if (!pem || !out) return ERR_NULL_PTR;

    BIO *bio = BIO_new_mem_buf(pem->data, (int)pem->len);
    if (!bio) return ERR_MEMORY;

    EVP_PKEY *pkey = PEM_read_bio_PUBKEY(bio, NULL, NULL, NULL);
    BIO_free(bio);

    if (!pkey) return ERR_INVALID_PARAM;

    RSAKeyPair *kp = (RSAKeyPair *)calloc(1, sizeof(RSAKeyPair));
    if (!kp) { EVP_PKEY_free(pkey); return ERR_MEMORY; }

    kp->pkey = pkey;
    kp->has_private = false;
    *out = kp;
    return CRYPTO_OK;
}

int rsa_load_private_pem(const Buffer *pem, RSAKeyPair **out)
{
    if (!pem || !out) return ERR_NULL_PTR;

    BIO *bio = BIO_new_mem_buf(pem->data, (int)pem->len);
    if (!bio) return ERR_MEMORY;

    EVP_PKEY *pkey = PEM_read_bio_PrivateKey(bio, NULL, NULL, NULL);
    BIO_free(bio);

    if (!pkey) return ERR_INVALID_PARAM;

    RSAKeyPair *kp = (RSAKeyPair *)calloc(1, sizeof(RSAKeyPair));
    if (!kp) { EVP_PKEY_free(pkey); return ERR_MEMORY; }

    kp->pkey = pkey;
    kp->has_private = true;
    *out = kp;
    return CRYPTO_OK;
}

/* ---------------------------------------------------------------------------
 *  加密 / 解密 (OAEP/SHA-256/MGF1)
 * --------------------------------------------------------------------------- */
int rsa_encrypt(const RSAKeyPair *key, const Buffer *plain,
                Buffer *cipher, const Buffer *label)
{
    if (!key || !key->pkey || !plain || !cipher) return ERR_NULL_PTR;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key->pkey, NULL);
    if (!ctx) return ERR_MEMORY;

    int ret = CRYPTO_OK;

    if (EVP_PKEY_encrypt_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) <= 0) {
        ret = ERR_OPENSSL; goto cleanup;
    }

    /* 设置 OAEP 标签 */
    if (label && label->len > 0) {
        if (EVP_PKEY_CTX_set0_rsa_oaep_label(ctx, (uint8_t *)label->data,
                                              (int)label->len) <= 0) {
            ret = ERR_OPENSSL; goto cleanup;
        }
    }

    /* 获取密文长度 */
    size_t out_len = 0;
    if (EVP_PKEY_encrypt(ctx, NULL, &out_len, plain->data, plain->len) <= 0) {
        ret = ERR_ENCRYPT; goto cleanup;
    }

    if (buffer_alloc(cipher, out_len) != CRYPTO_OK) {
        ret = ERR_MEMORY; goto cleanup;
    }

    if (EVP_PKEY_encrypt(ctx, cipher->data, &out_len,
                         plain->data, plain->len) <= 0) {
        ret = ERR_ENCRYPT; goto cleanup;
    }
    cipher->len = out_len;

cleanup:
    EVP_PKEY_CTX_free(ctx);
    if (ret != CRYPTO_OK) buffer_free(cipher);
    return ret;
}

int rsa_decrypt(const RSAKeyPair *key, const Buffer *cipher_in,
                Buffer *plain, const Buffer *label)
{
    if (!key || !key->pkey || !cipher_in || !plain) return ERR_NULL_PTR;
    if (!key->has_private) return ERR_NOT_SUPPORTED;

    EVP_PKEY_CTX *ctx = EVP_PKEY_CTX_new(key->pkey, NULL);
    if (!ctx) return ERR_MEMORY;

    int ret = CRYPTO_OK;

    if (EVP_PKEY_decrypt_init(ctx) <= 0 ||
        EVP_PKEY_CTX_set_rsa_padding(ctx, RSA_PKCS1_OAEP_PADDING) <= 0 ||
        EVP_PKEY_CTX_set_rsa_oaep_md(ctx, EVP_sha256()) <= 0 ||
        EVP_PKEY_CTX_set_rsa_mgf1_md(ctx, EVP_sha256()) <= 0) {
        ret = ERR_OPENSSL; goto cleanup;
    }

    if (label && label->len > 0) {
        if (EVP_PKEY_CTX_set0_rsa_oaep_label(ctx, (uint8_t *)label->data,
                                              (int)label->len) <= 0) {
            ret = ERR_OPENSSL; goto cleanup;
        }
    }

    size_t out_len = 0;
    if (EVP_PKEY_decrypt(ctx, NULL, &out_len,
                         cipher_in->data, cipher_in->len) <= 0) {
        ret = ERR_DECRYPT; goto cleanup;
    }

    if (buffer_alloc(plain, out_len) != CRYPTO_OK) {
        ret = ERR_MEMORY; goto cleanup;
    }

    if (EVP_PKEY_decrypt(ctx, plain->data, &out_len,
                         cipher_in->data, cipher_in->len) <= 0) {
        ret = ERR_DECRYPT; goto cleanup;
    }
    plain->len = out_len;

cleanup:
    EVP_PKEY_CTX_free(ctx);
    if (ret != CRYPTO_OK) buffer_free(plain);
    return ret;
}

int rsa_get_key_size(const RSAKeyPair *key)
{
    if (!key || !key->pkey) return 0;
    return EVP_PKEY_get_size(key->pkey);
}
