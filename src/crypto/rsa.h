/**
 * ============================================================================
 *  rsa.h — RSA 非对称加密
 *
 *  基于 OpenSSL EVP_PKEY API，使用 OAEP 填充（SHA-256）。
 *  OAEP 是 RSA 的标准安全填充方案，替代不安全的 PKCS#1 v1.5。
 *
 *  支持：
 *    - RSA-2048 / RSA-4096 密钥生成
 *    - 加密 / 解密（OAEP/SHA-256/MGF1）
 *    - PEM 格式密钥导入/导出
 *    - 签名 / 验证
 * ============================================================================
 */

#ifndef CRYPTO_RSA_H
#define CRYPTO_RSA_H

#include "../common.h"

/**
 * RSAKeyPair — RSA 密钥对（不透明类型）
 *
 * 内部持有 EVP_PKEY 指针，管理公钥和私钥。
 */
typedef struct RSAKeyPair RSAKeyPair;

/**
 * rsa_keygen — 生成 RSA 密钥对
 * @param bits 密钥位数（2048 或 4096）
 * @param e    公钥指数（通常传 65537，0 表示使用默认值 65537）
 */
int rsa_keygen(int bits, uint64_t e, RSAKeyPair **key);

/**
 * rsa_keypair_free — 释放密钥对
 */
void rsa_keypair_free(RSAKeyPair *key);

/**
 * rsa_get_public_pem — 导出公钥为 PEM 字符串
 * @param key  密钥对
 * @param pem  输出 PEM 字符串
 */
int rsa_get_public_pem(const RSAKeyPair *key, Buffer *pem);

/**
 * rsa_get_private_pem — 导出私钥为 PEM 字符串
 * @param key  密钥对
 * @param pem  输出 PEM 字符串
 */
int rsa_get_private_pem(const RSAKeyPair *key, Buffer *pem);

/**
 * rsa_load_public_pem — 从 PEM 字符串加载公钥
 */
int rsa_load_public_pem(const Buffer *pem, RSAKeyPair **key);

/**
 * rsa_load_private_pem — 从 PEM 字符串加载私钥
 */
int rsa_load_private_pem(const Buffer *pem, RSAKeyPair **key);

/**
 * rsa_encrypt — 使用公钥加密（OAEP/SHA-256/MGF1）
 *
 * @param key      密钥对（必须已加载公钥）
 * @param plain    明文数据
 * @param cipher   输出密文
 * @param label    OAEP 标签（可为 NULL）
 */
int rsa_encrypt(const RSAKeyPair *key, const Buffer *plain,
                Buffer *cipher, const Buffer *label);

/**
 * rsa_decrypt — 使用私钥解密
 */
int rsa_decrypt(const RSAKeyPair *key, const Buffer *cipher,
                Buffer *plain, const Buffer *label);

/**
 * rsa_get_key_size — 获取密钥的 RSA 模数长度（字节数）
 */
int rsa_get_key_size(const RSAKeyPair *key);

#endif /* CRYPTO_RSA_H */
