/**
 * ============================================================================
 *  kdf.h — 密钥派生函数
 *
 *  提供标准的 PBKDF2 和 HKDF 派生，用于从密码生成加密密钥。
 *  相比原项目自研 KDF，本项目使用 OpenSSL 标准实现。
 * ============================================================================
 */

#ifndef CRYPTO_KDF_H
#define CRYPTO_KDF_H

#include "../common.h"

/**
 * kdf_pbkdf2 — 使用 PBKDF2-HMAC-SHA256 从密码派生密钥
 *
 * @param password  密码
 * @param salt      盐值（建议至少 16 字节随机数）
 * @param iterations 迭代次数（建议 ≥ 100000）
 * @param key_len   目标密钥长度（字节）
 * @param key       输出密钥
 */
int kdf_pbkdf2(const Buffer *password, const Buffer *salt,
               int iterations, size_t key_len, Buffer *key);

/**
 * kdf_hkdf — 使用 HKDF (RFC 5869) 从输入密钥材料派生密钥
 *
 * @param ikm    输入密钥材料
 * @param salt   盐值（可为 NULL）
 * @param info   上下文信息（可为 NULL）
 * @param key_len 目标密钥长度
 * @param key    输出密钥
 */
int kdf_hkdf(const Buffer *ikm, const Buffer *salt,
             const Buffer *info, size_t key_len, Buffer *key);

/**
 * kdf_generate_salt — 生成随机盐值
 * @param salt_len 盐值长度（建议 16）
 */
int kdf_generate_salt(size_t salt_len, Buffer *salt);

#endif /* CRYPTO_KDF_H */
