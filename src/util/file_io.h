#ifndef CRYPTO_FILE_IO_H
#define CRYPTO_FILE_IO_H

#include "../common.h"

/**
 * file_read — 将整个文件读入 Buffer
 * @param path  文件路径
 * @param out   输出 Buffer（调用者用 buffer_free 释放）
 */
int file_read(const char *path, Buffer *out);

/**
 * file_write — 将 Buffer 写入文件
 * @param path  文件路径
 * @param data  要写入的数据
 * @param mode  "wb" 覆盖写入, "ab" 追加写入
 */
int file_write(const char *path, const Buffer *data, const char *mode);

/**
 * file_exists — 检查文件是否存在
 */
bool file_exists(const char *path);

#endif /* CRYPTO_FILE_IO_H */
