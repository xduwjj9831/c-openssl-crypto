#include "hex.h"
#include <string.h>
#include <ctype.h>

int hex_encode(const Buffer *in, Buffer *out, bool upper)
{
    if (!in || !out || !in->data) return ERR_NULL_PTR;

    size_t out_len = in->len * 2 + 1;
    if (buffer_alloc(out, out_len) != CRYPTO_OK) return ERR_MEMORY;

    static const char *upper_fmt = "0123456789ABCDEF";
    static const char *lower_fmt = "0123456789abcdef";
    const char *fmt = upper ? upper_fmt : lower_fmt;
    for (size_t i = 0; i < in->len; i++) {
        out->data[i * 2]     = (uint8_t)fmt[(in->data[i] >> 4) & 0x0F];
        out->data[i * 2 + 1] = (uint8_t)fmt[ in->data[i]       & 0x0F];
    }
    out->data[out_len - 1] = '\0';
    out->len = strlen((char *)out->data);
    return CRYPTO_OK;
}

static int hex_val(char c)
{
    if (c >= '0' && c <= '9') return c - '0';
    if (c >= 'A' && c <= 'F') return c - 'A' + 10;
    if (c >= 'a' && c <= 'f') return c - 'a' + 10;
    return -1;
}

int hex_decode(const Buffer *in, Buffer *out)
{
    if (!in || !out || !in->data) return ERR_NULL_PTR;
    if (in->len % 2 != 0) return ERR_INVALID_PARAM;

    size_t out_len = in->len / 2;
    if (buffer_alloc(out, out_len) != CRYPTO_OK) return ERR_MEMORY;

    for (size_t i = 0; i < out_len; i++) {
        int hi = hex_val((char)in->data[i * 2]);
        int lo = hex_val((char)in->data[i * 2 + 1]);
        if (hi < 0 || lo < 0) return ERR_INVALID_PARAM;
        out->data[i] = (uint8_t)((hi << 4) | lo);
    }
    return CRYPTO_OK;
}
