/**
 * ============================================================================
 *  cipher.h — 对称加密统一接口
 *
 *  完全基于 OpenSSL EVP_CIPHER API，支持：
 *    - AES-128/192/256 (ECB, CBC, CTR, GCM)
 *    - DES, 3DES (ECB, CBC)
 *    - SM4 (ECB, CBC) — OpenSSL 3.x
 *
 *  使用原则：
 *    1. 密钥和 IV 由调用者提供（可通过 KDF 从密码派生）
 *    2. GCM 模式自动附加认证标签到密文末尾
 *    3. ECB/CBC 模式使用 PKCS#7 填充（OpenSSL 内置）
 * ============================================================================
 */

#ifndef CRYPTO_CIPHER_H
#define CRYPTO_CIPHER_H

#include "../common.h"

/**
 * CipherCtx — 对称加密上下文（不透明类型）
 *
 * 封装 EVP_CIPHER_CTX，使用者无需关心内部细节。
 */
typedef struct CipherCtx CipherCtx;

/**
 * cipher_ctx_new — 创建加密上下文
 */
CipherCtx *cipher_ctx_new(void);

/**
 * cipher_ctx_free — 销毁加密上下文（自动清零密钥）
 */
void cipher_ctx_free(CipherCtx *ctx);

/**
 * cipher_encrypt — 加密数据
 *
 * @param algo    算法标识符
 * @param key     密钥（长度必须匹配 algo 要求）
 * @param iv      IV/Nonce（长度必须匹配 algo 要求，ECB 模式可传 NULL）
 * @param plain   明文
 * @param cipher  输出密文（调用者用 buffer_free 释放）
 *                 对于 GCM 模式，密文末尾附加认证标签（tag）
 * @return        错误码
 */
int cipher_encrypt(CipherAlgo algo,
                   const Buffer *key, const Buffer *iv,
                   const Buffer *plain, Buffer *cipher);

/**
 * cipher_decrypt — 解密数据
 *
 * @param algo    算法标识符
 * @param key     密钥
 * @param iv      IV/Nonce
 * @param cipher  密文（GCM 模式：密文末尾需包含认证标签）
 * @param plain   输出明文（调用者用 buffer_free 释放）
 * @return        错误码（GCM 认证失败返回 ERR_AUTH_TAG_MISMATCH）
 */
int cipher_decrypt(CipherAlgo algo,
                   const Buffer *key, const Buffer *iv,
                   const Buffer *cipher, Buffer *plain);

/**
 * cipher_get_evp_name — 获取对应的 OpenSSL EVP_CIPHER 名称字符串
 */
const char *cipher_get_evp_name(CipherAlgo algo);

#endif /* CRYPTO_CIPHER_H */
