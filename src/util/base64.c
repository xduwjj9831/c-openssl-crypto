#include "base64.h"
#include <openssl/evp.h>
#include <string.h>

int base64_encode(const Buffer *in, Buffer *out)
{
    if (!in || !out || !in->data) return ERR_NULL_PTR;

    /* 计算输出缓冲区大小 */
    size_t out_len = ((in->len + 2) / 3) * 4 + 1;
    if (buffer_alloc(out, out_len) != CRYPTO_OK) return ERR_MEMORY;

    EVP_EncodeBlock(out->data, in->data, (int)in->len);
    out->len = strlen((char *)out->data);
    return CRYPTO_OK;
}

int base64_decode(const Buffer *in, Buffer *out)
{
    if (!in || !out || !in->data) return ERR_NULL_PTR;

    size_t max_len = (in->len / 4) * 3;
    if (buffer_alloc(out, max_len) != CRYPTO_OK) return ERR_MEMORY;

    int ret = EVP_DecodeBlock(out->data, in->data, (int)in->len);
    if (ret < 0) {
        buffer_free(out);
        return ERR_INVALID_PARAM;
    }
    out->len = (size_t)ret;

    /* 根据 = 填充数裁剪实际长度 */
    size_t pad = 0;
    if (in->len >= 1 && in->data[in->len - 1] == '=') pad++;
    if (in->len >= 2 && in->data[in->len - 2] == '=') pad++;
    if (pad > 0) out->len -= pad;

    return CRYPTO_OK;
}
