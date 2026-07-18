/**
 * ============================================================================
 *  envelope.h — 文件信封格式
 *
 *  加密后的文件使用结构化头部保存元数据，确保：
 *    1. 算法标识、IV、认证标签等随密文一起存储
 *    2. 解密的完整性校验（嵌入原文哈希）
 *    3. 支持 RSA 混合加密模式（对称密钥被 RSA 加密后存入头部）
 *
 *  文件布局：
 *    +-----------------+-------------------+----------------+
 *    | FileHeader (定长) | 密文数据 (变长)    | 原文哈希 (定长) |
 *    +-----------------+-------------------+----------------+
 * ============================================================================
 */

#ifndef CRYPTO_ENVELOPE_H
#define CRYPTO_ENVELOPE_H

#include "../common.h"

/* 魔数：用于文件格式校验 */
#define ENVELOPE_MAGIC 0x45505601  /* "ENV\x01" */

#pragma pack(1)
typedef struct {
    uint32_t magic;             /* 魔数 */
    uint8_t  version;           /* 版本号，当前为 1 */
    char     algo_name[24];     /* 加密算法名称，如 "AES-256-GCM" */
    uint8_t  key_len;           /* 对称密钥长度 */
    uint8_t  iv[16];            /* IV/Nonce（最大 16 字节） */
    uint8_t  iv_len;            /* IV 实际长度 */
    uint8_t  tag[16];           /* GCM 认证标签 / 预留 */
    uint8_t  tag_len;           /* 标签实际长度 */
    uint64_t original_size;     /* 原文大小 */
    uint8_t  hash_algo[16];     /* 完整性校验哈希算法 */
    uint8_t  hash_digest[64];   /* 原文哈希值 */
    uint8_t  hybrid_key[512];   /* RSA 混合加密的加密密钥（0 表示不使用） */
    uint16_t hybrid_key_len;    /* 加密密钥长度（0 表示不使用混合加密） */
} FileHeader;
#pragma pack()

/* 定长头部尺寸 */
#define ENVELOPE_HEADER_SIZE ((int)sizeof(FileHeader))

/**
 * envelope_encrypt_file — 加密文件并写入信封格式
 *
 * @param algo        对称加密算法
 * @param key         对称密钥
 * @param iv          IV
 * @param input_path  输入文件路径
 * @param output_path 输出文件路径
 * @param rsa_key     RSA 密钥对（可选，非 NULL 时使用混合加密）
 */
int envelope_encrypt_file(CipherAlgo algo,
                          const Buffer *key, Buffer *iv,
                          const char *input_path, const char *output_path,
                          void *rsa_key);

/**
 * envelope_decrypt_file — 解密信封格式文件
 *
 * @param algo        输出：检测到的算法
 * @param key         输出：加密使用的密钥（混合加密模式由 RSA 解密得到）
 * @param input_path  输入文件路径
 * @param output_path 输出文件路径
 * @param rsa_key     RSA 密钥对（可选，混合加密时用于解密对称密钥）
 */
int envelope_decrypt_file(CipherAlgo *algo, Buffer *key,
                          const char *input_path, const char *output_path,
                          void *rsa_key);

/**
 * envelope_print_header — 打印信封头部信息
 */
int envelope_print_header(const char *path);

#endif /* CRYPTO_ENVELOPE_H */
