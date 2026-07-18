/**
 * ============================================================================
 *  hash.h — 哈希计算统一接口
 *
 *  基于 OpenSSL EVP_MD API，支持 MD5/SHA-1/SHA-2/SHA-3/SM3。
 *  提供一次性计算和增量（流式）计算两种接口。
 * ============================================================================
 */

#ifndef CRYPTO_HASH_H
#define CRYPTO_HASH_H

#include "../common.h"

/**
 * HashCtx — 哈希上下文（不透明类型，用于增量计算）
 */
typedef struct HashCtx HashCtx;

/* ======================== 一次性接口 ======================== */

/**
 * hash_compute — 计算数据的哈希值（一次性）
 *
 * @param algo  哈希算法
 * @param data  输入数据
 * @param digest 输出摘要（调用者用 buffer_free 释放）
 */
int hash_compute(HashAlgo algo, const Buffer *data, Buffer *digest);

/* ======================== 增量（流式）接口 ======================== */

/**
 * hash_init — 初始化哈希上下文
 */
HashCtx *hash_init(HashAlgo algo);

/**
 * hash_update — 向哈希上下文添加数据
 * @param ctx   上下文
 * @param data  数据块，可重复调用
 */
int hash_update(HashCtx *ctx, const Buffer *data);

/**
 * hash_final — 完成哈希计算，输出摘要
 * @param ctx    上下文（函数内部会 free ctx）
 * @param digest 输出摘要
 */
int hash_final(HashCtx *ctx, Buffer *digest);

/**
 * hash_abort — 放弃哈希计算，释放资源
 */
void hash_abort(HashCtx *ctx);

#endif /* CRYPTO_HASH_H */
