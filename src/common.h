/**
 * ============================================================================
 *  common.h — 全局类型、错误码、公共常量
 *
 *  所有模块共享的类型定义。采用 Buffer 模式替代裸指针+长度参数，
 *  是现代 C 项目中常用的安全封装模式。
 * ============================================================================
 */

#ifndef CRYPTO_COMMON_H
#define CRYPTO_COMMON_H

#include <stdint.h>
#include <stddef.h>
#include <stdbool.h>

/* ============================================================================
 *  错误码 (所有函数返回 int，0=成功，负数=错误)
 * ============================================================================ */
typedef enum {
    CRYPTO_OK                =  0,
    ERR_NULL_PTR             = -1,
    ERR_INVALID_PARAM        = -2,
    ERR_MEMORY               = -3,
    ERR_OPENSSL              = -4,   /* OpenSSL 内部错误，调用 ERR_get_error() 获取详情 */
    ERR_ALGO_NOT_SUPPORTED   = -5,
    ERR_KEY_SIZE             = -6,
    ERR_ENCRYPT              = -7,
    ERR_DECRYPT              = -8,
    ERR_HASH                 = -9,
    ERR_FILE_IO              = -10,
    ERR_HEADER_CORRUPT       = -11,
    ERR_VERIFY_FAILED        = -12,
    ERR_AUTH_TAG_MISMATCH    = -13,  /* GCM 认证失败 */
    ERR_PADDING              = -14,
    ERR_BUFFER_TOO_SMALL     = -15,
    ERR_NOT_SUPPORTED        = -16,
} ErrorCode;

/* ============================================================================
 *  Buffer 类型 — 安全的数据封装
 *
 *  现代 C 项目推荐用这种结构体代替裸指针+长度参数对：
 *    - 避免函数参数过多
 *    - 明确表达"这是一个数据块"
 *    - 便于内存管理
 * ============================================================================ */
typedef struct {
    uint8_t *data;
    size_t   len;
} Buffer;

/* 创建 Buffer 的便捷宏 */
#define BUF_INIT { .data = NULL, .len = 0 }
#define BUF(ptr, len) ((Buffer){ .data = (uint8_t *)(ptr), .len = (len) })

/* ============================================================================
 *  算法类别
 * ============================================================================ */
typedef enum {
    ALGO_CIPHER,        /* 对称加密 */
    ALGO_HASH,          /* 哈希 */
    ALGO_ASYMMETRIC,    /* 非对称加密 */
} AlgoCategory;

/* ============================================================================
 *  对称加密算法标识符
 * ============================================================================ */
typedef enum {
    CIPHER_AES_128_ECB,  CIPHER_AES_128_CBC,  CIPHER_AES_128_CTR,  CIPHER_AES_128_GCM,
    CIPHER_AES_192_ECB,  CIPHER_AES_192_CBC,  CIPHER_AES_192_CTR,  CIPHER_AES_192_GCM,
    CIPHER_AES_256_ECB,  CIPHER_AES_256_CBC,  CIPHER_AES_256_CTR,  CIPHER_AES_256_GCM,
    CIPHER_DES_ECB,      CIPHER_DES_CBC,
    CIPHER_3DES_ECB,     CIPHER_3DES_CBC,
    CIPHER_SM4_ECB,      CIPHER_SM4_CBC,
    CIPHER_COUNT,
} CipherAlgo;

/* ============================================================================
 *  哈希算法标识符
 * ============================================================================ */
typedef enum {
    HASH_MD5,       /* 仅用于兼容，不推荐安全场景 */
    HASH_SHA1,      /* 仅用于兼容 */
    HASH_SHA256,
    HASH_SHA384,
    HASH_SHA512,
    HASH_SHA3_256,
    HASH_SM3,
    HASH_COUNT,
} HashAlgo;

/* ============================================================================
 *  算法元信息
 * ============================================================================ */
typedef struct {
    const char *name;       /* 人类可读名称，如 "AES-256-GCM" */
    AlgoCategory category;
    int          key_size;  /* 密钥长度（字节），仅对称加密 */
    int          iv_size;   /* IV 长度（字节），0 表示不需要 */
    int          block_size;/* 块大小（字节） */
    bool         need_padding; /* 是否需要填充 */
    bool         authenticated; /* 是否认证加密（如 GCM） */
    int          tag_size;  /* 认证标签长度，0 表示无 */
} AlgoInfo;

/* 获取算法元信息 */
const AlgoInfo *cipher_get_info(CipherAlgo algo);
const AlgoInfo *hash_get_info(HashAlgo algo);
const char     *cipher_algo_name(CipherAlgo algo);
const char     *hash_algo_name(HashAlgo algo);
CipherAlgo      cipher_from_name(const char *name);

/* ============================================================================
 *  内存管理 — 安全清零释放
 * ============================================================================ */
void buffer_free(Buffer *buf);
void buffer_secure_free(Buffer *buf);  /* 释放前自动 memset 清零 */
int  buffer_alloc(Buffer *buf, size_t size);
int  buffer_alloc_and_copy(Buffer *buf, const uint8_t *data, size_t len);

/* ============================================================================
 *  版本信息
 * ============================================================================ */
const char *crypto_version(void);
const char *openssl_version_str(void);

#endif /* CRYPTO_COMMON_H */
