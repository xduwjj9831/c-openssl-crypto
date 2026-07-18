#ifndef CRYPTO_BASE64_H
#define CRYPTO_BASE64_H

#include "../common.h"

/**
 * base64_encode — Base64 编码
 * @param in  输入二进制数据
 * @param out 输出 Base64 字符串（URL-safe = false 时标准 MIME Base64）
 */
int base64_encode(const Buffer *in, Buffer *out);

/**
 * base64_decode — Base64 解码
 * @param in  输入 Base64 字符串
 * @param out 输出二进制数据
 */
int base64_decode(const Buffer *in, Buffer *out);

#endif /* CRYPTO_BASE64_H */
