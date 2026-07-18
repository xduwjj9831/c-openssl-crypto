#ifndef CRYPTO_HEX_H
#define CRYPTO_HEX_H

#include "../common.h"  /* Buffer, ErrorCode */

/**
 * hex_encode — 二进制数据 → 十六进制字符串
 * @param in    输入二进制数据
 * @param out   输出 Buffer（调用者用 buffer_free 释放）
 * @param upper true = 大写 (AB), false = 小写 (ab)
 */
int hex_encode(const Buffer *in, Buffer *out, bool upper);

/**
 * hex_decode — 十六进制字符串 → 二进制数据
 * @param in  输入十六进制字符串
 * @param out 输出 Buffer
 * @return 如果输入不是合法 hex 字符串返回 ERR_INVALID_PARAM
 */
int hex_decode(const Buffer *in, Buffer *out);

#endif /* CRYPTO_HEX_H */
