#include "file_io.h"
#include <stdio.h>
#include <string.h>

int file_read(const char *path, Buffer *out)
{
    if (!path || !out) return ERR_NULL_PTR;

    FILE *f = fopen(path, "rb");
    if (!f) return ERR_FILE_IO;

    fseek(f, 0, SEEK_END);
    long sz = ftell(f);
    rewind(f);

    if (sz < 0) { fclose(f); return ERR_FILE_IO; }

    int ret = buffer_alloc(out, (size_t)sz);
    if (ret != CRYPTO_OK) { fclose(f); return ret; }

    size_t nread = fread(out->data, 1, (size_t)sz, f);
    fclose(f);

    if ((long)nread != sz) {
        buffer_free(out);
        return ERR_FILE_IO;
    }
    return CRYPTO_OK;
}

int file_write(const char *path, const Buffer *data, const char *mode)
{
    if (!path || !data || !mode) return ERR_NULL_PTR;

    FILE *f = fopen(path, mode);
    if (!f) return ERR_FILE_IO;

    size_t written = fwrite(data->data, 1, data->len, f);
    fclose(f);

    return (written == data->len) ? CRYPTO_OK : ERR_FILE_IO;
}

bool file_exists(const char *path)
{
    FILE *f = fopen(path, "rb");
    if (f) { fclose(f); return true; }
    return false;
}
