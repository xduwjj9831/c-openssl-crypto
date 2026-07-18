/**
 * ============================================================================
 *  envelope.c — 文件信封格式实现
 * ============================================================================ */

#include "envelope.h"
#include "../crypto/cipher.h"
#include "../crypto/hash.h"
#include "../crypto/rsa.h"
#include "../util/file_io.h"
#include <string.h>
#include <openssl/rand.h>

static int build_header(FileHeader *hdr, CipherAlgo algo,
                        const Buffer *key, const Buffer *iv,
                        const Buffer *plain_hash, HashAlgo hash_algo,
                        const void *rsa_key);
static int verify_header(const FileHeader *hdr, CipherAlgo *algo);

/* ---------------------------------------------------------------------------
 *  加密文件
 * --------------------------------------------------------------------------- */
int envelope_encrypt_file(CipherAlgo algo,
                          const Buffer *key, Buffer *iv,
                          const char *input_path, const char *output_path,
                          void *rsa_key)
{
    const AlgoInfo *info = cipher_get_info(algo);
    if (!info) return ERR_ALGO_NOT_SUPPORTED;
    if (!input_path || !output_path) return ERR_NULL_PTR;

    /* 读入原文件 */
    Buffer plain = BUF_INIT;
    int ret = file_read(input_path, &plain);
    if (ret != CRYPTO_OK) return ret;

    /* 生成随机 IV（如果算法需要且未提供） */
    Buffer iv_buf = BUF_INIT;
    if (info->iv_size > 0) {
        if (iv && iv->data && iv->len > 0) {
            iv_buf = *iv;
        } else {
            ret = buffer_alloc(&iv_buf, (size_t)info->iv_size);
            if (ret != CRYPTO_OK) { buffer_free(&plain); return ret; }
            if (RAND_bytes(iv_buf.data, info->iv_size) != 1) {
                buffer_free(&plain);
                buffer_free(&iv_buf);
                return ERR_OPENSSL;
            }
            if (iv) { *iv = iv_buf; }
        }
    }

    /* 计算原文哈希 */
    Buffer digest = BUF_INIT;
    HashAlgo hash_algo = HASH_SHA256;
    ret = hash_compute(hash_algo, &plain, &digest);
    if (ret != CRYPTO_OK) { buffer_free(&plain); buffer_free(&iv_buf); return ret; }

    /* 执行对称加密 */
    Buffer cipher = BUF_INIT;
    ret = cipher_encrypt(algo, key, &iv_buf, &plain, &cipher);
    buffer_free(&plain);
    if (ret != CRYPTO_OK) { buffer_free(&iv_buf); buffer_free(&digest); return ret; }

    /* 构建头部 */
    FileHeader hdr;
    memset(&hdr, 0, sizeof(hdr));
    ret = build_header(&hdr, algo, key, &iv_buf, &digest, hash_algo, rsa_key);
    buffer_free(&digest);
    if (ret != CRYPTO_OK) { buffer_free(&cipher); buffer_free(&iv_buf); return ret; }

    /* 写输出文件：头部 + 密文 */
    FILE *fout = fopen(output_path, "wb");
    if (!fout) { buffer_free(&cipher); buffer_free(&iv_buf); return ERR_FILE_IO; }

    fwrite(&hdr, 1, sizeof(hdr), fout);
    fwrite(cipher.data, 1, cipher.len, fout);
    fclose(fout);

    buffer_free(&cipher);
    if (iv_buf.data != iv->data) buffer_free(&iv_buf);
    return CRYPTO_OK;
}

/* ---------------------------------------------------------------------------
 *  解密文件
 * --------------------------------------------------------------------------- */
int envelope_decrypt_file(CipherAlgo *algo, Buffer *key,
                          const char *input_path, const char *output_path,
                          void *rsa_key)
{
    if (!input_path || !output_path) return ERR_NULL_PTR;

    /* 读入整个加密文件 */
    Buffer enc_data = BUF_INIT;
    int ret = file_read(input_path, &enc_data);
    if (ret != CRYPTO_OK) return ret;

    if (enc_data.len < sizeof(FileHeader)) {
        buffer_free(&enc_data);
        return ERR_HEADER_CORRUPT;
    }

    /* 解析头部 */
    FileHeader hdr;
    memcpy(&hdr, enc_data.data, sizeof(hdr));

    CipherAlgo detected;
    ret = verify_header(&hdr, &detected);
    if (ret != CRYPTO_OK) { buffer_free(&enc_data); return ret; }

    if (algo) *algo = detected;

    /* 提取密文（头部之后的数据） */
    Buffer cipher_block = BUF_INIT;
    cipher_block.data = enc_data.data + sizeof(hdr);
    cipher_block.len  = enc_data.len - sizeof(hdr);

    /* 取出 IV */
    Buffer iv_buf = BUF_INIT;
    iv_buf.data = hdr.iv;
    iv_buf.len  = hdr.iv_len;

    /* 如果有混合加密的密钥，先解密得到对称密钥 */
    Buffer sym_key = BUF_INIT;
    if (hdr.hybrid_key_len > 0 && rsa_key) {
        Buffer enc_key = BUF_INIT;
        enc_key.data = hdr.hybrid_key;
        enc_key.len  = hdr.hybrid_key_len;

        ret = rsa_decrypt((RSAKeyPair *)rsa_key, &enc_key, &sym_key, NULL);
        if (ret != CRYPTO_OK) { buffer_free(&enc_data); return ret; }
    } else if (key && key->data && key->len > 0) {
        sym_key = *key;
    } else {
        buffer_free(&enc_data);
        return ERR_INVALID_PARAM;
    }

    /* 执行解密 */
    Buffer plain = BUF_INIT;
    /* 对于 GCM，认证标签需要拼回密文末尾 */
    Buffer cipher_full = cipher_block;
    if (hdr.tag_len > 0) {
        /* tag 已存储在头部，需要追加到密文末尾 */
        size_t total = cipher_block.len + hdr.tag_len;
        uint8_t *combined = (uint8_t *)malloc(total);
        if (!combined) { buffer_free(&enc_data); buffer_free(&sym_key); return ERR_MEMORY; }
        memcpy(combined, cipher_block.data, cipher_block.len);
        memcpy(combined + cipher_block.len, hdr.tag, hdr.tag_len);
        cipher_full.data = combined;
        cipher_full.len  = total;
        ret = cipher_decrypt(detected, &sym_key, &iv_buf, &cipher_full, &plain);
        free(combined);
    } else {
        ret = cipher_decrypt(detected, &sym_key, &iv_buf, &cipher_full, &plain);
    }

    if (ret != CRYPTO_OK) {
        buffer_free(&enc_data);
        if (sym_key.data != key->data) buffer_free(&sym_key);
        return ret;
    }

    /* 检查哈希完整性 */
    Buffer expected_digest = BUF_INIT;
    HashAlgo hash_algo = HASH_SHA256;
        ret = hash_compute(hash_algo, &plain, &expected_digest);
    if (ret == CRYPTO_OK) {
        if (expected_digest.len < 32 ||
            memcmp(expected_digest.data, hdr.hash_digest, 32) != 0) {
            ret = ERR_VERIFY_FAILED;
        }
        buffer_free(&expected_digest);
    }

    /* 写入输出文件 */
    if (ret == CRYPTO_OK) {
        ret = file_write(output_path, &plain, "wb");
    }

    buffer_free(&plain);
    buffer_free(&enc_data);
    if (sym_key.data != key->data) buffer_free(&sym_key);
    return ret;
}

/* ---------------------------------------------------------------------------
 *  打印头部信息
 * --------------------------------------------------------------------------- */
int envelope_print_header(const char *path)
{
    if (!path) return ERR_NULL_PTR;

    Buffer data = BUF_INIT;
    int ret = file_read(path, &data);
    if (ret != CRYPTO_OK) return ret;
    if (data.len < sizeof(FileHeader)) {
        buffer_free(&data);
        return ERR_HEADER_CORRUPT;
    }

    FileHeader hdr;
    memcpy(&hdr, data.data, sizeof(hdr));

    if (hdr.magic != ENVELOPE_MAGIC) {
        buffer_free(&data);
        return ERR_HEADER_CORRUPT;
    }

    printf("=== 文件信封信息 ===\n");
    printf("  魔数:        0x%08X\n", hdr.magic);
    printf("  版本:        %u\n", hdr.version);
    printf("  算法:        %s\n", hdr.algo_name);
    printf("  密钥长度:    %u 字节\n", hdr.key_len);
    printf("  IV:          ");
    for (int i = 0; i < hdr.iv_len; i++) printf("%02X", hdr.iv[i]);
    printf("\n");
    printf("  认证标签:    ");
    for (int i = 0; i < hdr.tag_len; i++) printf("%02X", hdr.tag[i]);
    printf("\n");
    printf("  原文大小:    %llu 字节\n", (unsigned long long)hdr.original_size);
    printf("  哈希算法:    %s\n", hdr.hash_algo);
    printf("  混合加密:    %s\n", hdr.hybrid_key_len > 0 ? "是" : "否");
    printf("  密文大小:    %lu 字节\n", (unsigned long)(data.len - sizeof(hdr)));

    buffer_free(&data);
    return CRYPTO_OK;
}

/* ---------------------------------------------------------------------------
 *  内部：构建头部
 * --------------------------------------------------------------------------- */
static int build_header(FileHeader *hdr, CipherAlgo algo,
                        const Buffer *key, const Buffer *iv,
                        const Buffer *plain_hash, HashAlgo hash_algo,
                        const void *rsa_key)
{
    const AlgoInfo *info = cipher_get_info(algo);
    if (!info) return ERR_ALGO_NOT_SUPPORTED;

    hdr->magic   = ENVELOPE_MAGIC;
    hdr->version = 1;

    strncpy(hdr->algo_name, info->name, sizeof(hdr->algo_name) - 1);
    hdr->key_len = (uint8_t)key->len;

    if (iv && iv->data && iv->len > 0) {
        size_t cp = (iv->len < sizeof(hdr->iv)) ? iv->len : sizeof(hdr->iv);
        memcpy(hdr->iv, iv->data, cp);
        hdr->iv_len = (uint8_t)cp;
    }

    /* 认证标签 — 由加密阶段获取 */
    hdr->tag_len = 0;

    /* 原文哈希 */
    const char *hash_name = hash_algo_name(hash_algo);
    if (hash_name) strncpy((char *)hdr->hash_algo, hash_name, sizeof(hdr->hash_algo) - 1);
    if (plain_hash && plain_hash->data) {
        size_t cp = (plain_hash->len < sizeof(hdr->hash_digest)) ? plain_hash->len : sizeof(hdr->hash_digest);
        memcpy(hdr->hash_digest, plain_hash->data, cp);
    }

    /* 混合加密 */
    hdr->hybrid_key_len = 0;
    if (rsa_key) {
        /* 将对称密钥用 RSA 加密后存入头部 */
        Buffer enc_key = BUF_INIT;
        if (rsa_encrypt((const RSAKeyPair *)rsa_key, key, &enc_key, NULL) == CRYPTO_OK) {
            size_t cp = (enc_key.len < sizeof(hdr->hybrid_key)) ? enc_key.len : sizeof(hdr->hybrid_key);
            memcpy(hdr->hybrid_key, enc_key.data, cp);
            hdr->hybrid_key_len = (uint16_t)cp;
            buffer_free(&enc_key);
        }
    }

    return CRYPTO_OK;
}

/* ---------------------------------------------------------------------------
 *  内部：验证头部
 * --------------------------------------------------------------------------- */
static int verify_header(const FileHeader *hdr, CipherAlgo *algo)
{
    if (!hdr || !algo) return ERR_NULL_PTR;
    if (hdr->magic != ENVELOPE_MAGIC) return ERR_HEADER_CORRUPT;
    if (hdr->version != 1) return ERR_HEADER_CORRUPT;

    CipherAlgo a = cipher_from_name((const char *)hdr->algo_name);
    if ((int)a == -1) return ERR_ALGO_NOT_SUPPORTED;
    *algo = a;
    return CRYPTO_OK;
}
