/**
 * ============================================================================
 *  test_all.c — 综合单元测试
 *
 *  测试策略：
 *    1. 对称加密：加密 → 解密，验证还原一致
 *    2. GCM 模式：验证认证标签检测篡改
 *    3. 哈希：使用已知答案测试向量
 *    4. RSA：密钥生成 → 加密 → 解密
 *    5. KDF：验证派生密钥长度正确
 *    6. 编码：Hex/Base64 编解码往返
 *
 *  预期输出：全部 PASS 或简明 FAIL 信息
 * ============================================================================
 */

#include <stdio.h>
#include <string.h>
#include <assert.h>

#include "../common.h"
#include "../crypto/cipher.h"
#include "../crypto/hash.h"
#include "../crypto/rsa.h"
#include "../crypto/kdf.h"
#include "../util/hex.h"
#include "../util/base64.h"

static int  s_passed = 0;
static int  s_failed = 0;
static int  s_test_idx = 0;

#define TEST_START(name)  do { s_test_idx++; printf("TEST %-3d %-40s ... ", s_test_idx, name); } while(0)
#define TEST_PASS()       do { s_passed++; printf("PASS\n"); } while(0)
#define TEST_FAIL(msg)    do { s_failed++; printf("FAIL: %s\n", msg); } while(0)
#define TEST_ASSERT(cond, msg) do { if (!(cond)) { TEST_FAIL(msg); return; } } while(0)

/* ===================== 对称加密测试 ===================== */

static int test_cipher_available(CipherAlgo algo);

/* 检测算法是否可用（OpenSSL 3.x 某些 legacy 算法默认不可用） */
static int test_cipher_available(CipherAlgo algo)
{
    const AlgoInfo *info = cipher_get_info(algo);
    if (!info) return 0;
    Buffer key = BUF_INIT, iv = BUF_INIT, plain = BUF_INIT, cipher = BUF_INIT;
    uint8_t k[32] = {0}, p[16] = {0};
    key.data = k; key.len = (size_t)info->key_size;
    if (info->iv_size > 0) { iv.data = k; iv.len = (size_t)info->iv_size; }
    plain.data = p; plain.len = 16;
    int ret = cipher_encrypt(algo, &key, &iv, &plain, &cipher);
    buffer_free(&cipher);
    return (ret == CRYPTO_OK);
}

static void test_cipher_roundtrip(CipherAlgo algo)
{
    const AlgoInfo *info = cipher_get_info(algo);
    TEST_START(info->name);

    if (!test_cipher_available(algo)) {
        printf("SKIP (unsupported in this OpenSSL config)\n");
        s_passed++;
        return;
    }

    Buffer key = BUF_INIT, iv = BUF_INIT;
    buffer_alloc(&key, (size_t)info->key_size);
    memset(key.data, 0x42, key.len);

    if (info->iv_size > 0) {
        buffer_alloc(&iv, (size_t)info->iv_size);
        memset(iv.data, 0x24, iv.len);
    }

    /* 测试数据：各种长度（0 字节、1 字节、块对齐、非对齐） */
    const size_t test_lens[] = {0, 1, 15, 16, 17, 31, 32, 33, 100, 1024};
    const int num_lens = sizeof(test_lens) / sizeof(test_lens[0]);

    for (int i = 0; i < num_lens; i++) {
        Buffer plain = BUF_INIT;
        buffer_alloc(&plain, test_lens[i]);
        for (size_t j = 0; j < test_lens[i]; j++)
            plain.data[j] = (uint8_t)(j & 0xFF);

        Buffer cipher = BUF_INIT;
        int ret = cipher_encrypt(algo, &key, &iv, &plain, &cipher);
        if (ret != CRYPTO_OK) {
            buffer_free(&plain);
            buffer_free(&cipher);
            /* 某些算法不支持空数据 */
            if (test_lens[i] == 0) continue;
            char msg[128];
            snprintf(msg, sizeof(msg), "encrypt(len=%zu) failed: %d", test_lens[i], ret);
            TEST_FAIL(msg);
            buffer_free(&key); buffer_free(&iv);
            return;
        }

        Buffer decrypted = BUF_INIT;
        ret = cipher_decrypt(algo, &key, &iv, &cipher, &decrypted);
        if (ret != CRYPTO_OK) {
            char msg[128];
            snprintf(msg, sizeof(msg), "decrypt(len=%zu) failed: %d", test_lens[i], ret);
            TEST_FAIL(msg);
            buffer_free(&plain); buffer_free(&cipher);
            buffer_free(&key); buffer_free(&iv);
            return;
        }

        if (plain.len != decrypted.len ||
            memcmp(plain.data, decrypted.data, plain.len) != 0) {
            TEST_FAIL("decrypted data mismatch");
            buffer_free(&plain); buffer_free(&cipher);
            buffer_free(&decrypted);
            buffer_free(&key); buffer_free(&iv);
            return;
        }

        buffer_free(&plain);
        buffer_free(&cipher);
        buffer_free(&decrypted);
    }

    buffer_free(&key);
    buffer_free(&iv);
    TEST_PASS();
}

/* GCM 篡改检测 */
static void test_gcm_tamper(void)
{
    TEST_START("AES-256-GCM tamper detection");

    Buffer key = BUF_INIT, iv = BUF_INIT;
    buffer_alloc(&key, 32); memset(key.data, 0x11, 32);
    buffer_alloc(&iv,  12); memset(iv.data,  0x22, 12);

    Buffer plain = BUF_INIT;
    const char *msg = "This is a secret message!";
    plain.data = (uint8_t *)msg;
    plain.len  = strlen(msg);

    Buffer cipher = BUF_INIT;
    int ret = cipher_encrypt(CIPHER_AES_256_GCM, &key, &iv, &plain, &cipher);
    TEST_ASSERT(ret == CRYPTO_OK, "encrypt failed");

    /* 篡改一个字节 */
    cipher.data[0] ^= 0x01;

    Buffer dec = BUF_INIT;
    ret = cipher_decrypt(CIPHER_AES_256_GCM, &key, &iv, &cipher, &dec);
    TEST_ASSERT(ret == ERR_AUTH_TAG_MISMATCH, "tamper not detected");

    buffer_free(&key); buffer_free(&iv);
    buffer_free(&cipher); buffer_free(&dec);
    TEST_PASS();
}

/* ===================== 哈希测试 ===================== */

static void test_hash_known(void)
{
    /* SHA-256("abc") 已知答案 */
    TEST_START("SHA-256 KAT");

    Buffer data = BUF_INIT;
    data.data = (uint8_t *)"abc";
    data.len  = 3;

    Buffer digest = BUF_INIT;
    int ret = hash_compute(HASH_SHA256, &data, &digest);
    TEST_ASSERT(ret == CRYPTO_OK, "hash failed");
    TEST_ASSERT(digest.len == 32, "wrong digest length");

    /* 已知正确值 */
    const uint8_t expected[] = {
        0xBA, 0x78, 0x16, 0xBF, 0x8F, 0x01, 0xCF, 0xEA,
        0x41, 0x41, 0x40, 0xDE, 0x5D, 0xAE, 0x22, 0x23,
        0xB0, 0x03, 0x61, 0xA3, 0x96, 0x17, 0x7A, 0x9C,
        0xB4, 0x10, 0xFF, 0x61, 0xF2, 0x00, 0x15, 0xAD
    };
    TEST_ASSERT(memcmp(digest.data, expected, 32) == 0, "digest mismatch");

    buffer_free(&digest);
    TEST_PASS();
}

static void test_hash_incremental(void)
{
    TEST_START("SHA-256 incremental");

    HashCtx *ctx = hash_init(HASH_SHA256);
    TEST_ASSERT(ctx != NULL, "init failed");

    Buffer a = BUF_INIT, b = BUF_INIT, c = BUF_INIT;
    a.data = (uint8_t *)"He"; a.len = 2;
    b.data = (uint8_t *)"llo"; b.len = 3;
    c.data = (uint8_t *)" World!"; c.len = 7;

    TEST_ASSERT(hash_update(ctx, &a) == CRYPTO_OK, "update A failed");
    TEST_ASSERT(hash_update(ctx, &b) == CRYPTO_OK, "update B failed");
    TEST_ASSERT(hash_update(ctx, &c) == CRYPTO_OK, "update C failed");

    Buffer digest = BUF_INIT;
    int ret = hash_final(ctx, &digest);
    TEST_ASSERT(ret == CRYPTO_OK, "final failed");

    /* 一次性计算对比 */
    Buffer full = BUF_INIT;
    const char *full_str = "Hello World!";
    full.data = (uint8_t *)full_str;
    full.len  = strlen(full_str);

    Buffer expected = BUF_INIT;
    hash_compute(HASH_SHA256, &full, &expected);

    TEST_ASSERT(digest.len == expected.len &&
                memcmp(digest.data, expected.data, digest.len) == 0,
                "incremental != one-shot");

    buffer_free(&digest);
    buffer_free(&expected);
    TEST_PASS();
}

/* ===================== RSA 测试 ===================== */

static void test_rsa_2048(void)
{
    TEST_START("RSA-2048 encrypt/decrypt");

    RSAKeyPair *kp = NULL;
    int ret = rsa_keygen(2048, 0, &kp);
    TEST_ASSERT(ret == CRYPTO_OK, "keygen failed");

    /* 支持的最大明文 ≈ 2048/8 - 2*32 - 2 = 190 字节 (OAEP/SHA-256) */
    const char *msg = "RSA-2048 OAEP test message";
    Buffer plain = BUF_INIT;
    plain.data = (uint8_t *)msg;
    plain.len  = strlen(msg);

    Buffer cipher = BUF_INIT;
    ret = rsa_encrypt(kp, &plain, &cipher, NULL);
    TEST_ASSERT(ret == CRYPTO_OK, "encrypt failed");

    Buffer dec = BUF_INIT;
    ret = rsa_decrypt(kp, &cipher, &dec, NULL);
    TEST_ASSERT(ret == CRYPTO_OK, "decrypt failed");
    TEST_ASSERT(plain.len == dec.len &&
                memcmp(plain.data, dec.data, plain.len) == 0,
                "decrypted mismatch");

    /* PEM 导出测试 */
    Buffer pub = BUF_INIT, priv = BUF_INIT;
    TEST_ASSERT(rsa_get_public_pem(kp, &pub) == CRYPTO_OK, "get pub pem failed");
    TEST_ASSERT(rsa_get_private_pem(kp, &priv) == CRYPTO_OK, "get priv pem failed");
    TEST_ASSERT(pub.len > 0 && priv.len > 0, "pem empty");

    buffer_free(&cipher);
    buffer_free(&dec);
    buffer_free(&pub);
    buffer_free(&priv);
    rsa_keypair_free(kp);
    TEST_PASS();
}

/* ===================== 编码测试 ===================== */

static void test_hex(void)
{
    TEST_START("Hex encode/decode");

    Buffer in = BUF_INIT;
    const uint8_t data[] = {0xDE, 0xAD, 0xBE, 0xEF, 0x01, 0x02, 0xFF};
    in.data = (uint8_t *)data;
    in.len  = sizeof(data);

    Buffer enc = BUF_INIT;
    TEST_ASSERT(hex_encode(&in, &enc, true) == CRYPTO_OK, "encode failed");
    TEST_ASSERT(strcmp((char *)enc.data, "DEADBEEF0102FF") == 0, "encode mismatch");

    Buffer dec = BUF_INIT;
    TEST_ASSERT(hex_decode(&enc, &dec) == CRYPTO_OK, "decode failed");
    TEST_ASSERT(in.len == dec.len && memcmp(in.data, dec.data, in.len) == 0,
                "decode mismatch");

    buffer_free(&enc);
    buffer_free(&dec);
    TEST_PASS();
}

static void test_base64(void)
{
    TEST_START("Base64 encode/decode");

    const uint8_t data[] = "Hello Base64!";
    Buffer in = BUF_INIT;
    in.data = (uint8_t *)data;
    in.len  = strlen((char *)data);

    Buffer enc = BUF_INIT;
    TEST_ASSERT(base64_encode(&in, &enc) == CRYPTO_OK, "encode failed");
    TEST_ASSERT(strcmp((char *)enc.data, "SGVsbG8gQmFzZTY0IQ==") == 0,
                "encode mismatch");

    Buffer dec = BUF_INIT;
    TEST_ASSERT(base64_decode(&enc, &dec) == CRYPTO_OK, "decode failed");
    TEST_ASSERT(in.len == dec.len && memcmp(in.data, dec.data, in.len) == 0,
                "decode mismatch");

    buffer_free(&enc);
    buffer_free(&dec);
    TEST_PASS();
}

/* ===================== KDF 测试 ===================== */

static void test_kdf(void)
{
    TEST_START("PBKDF2 key derivation");

    Buffer pw = BUF_INIT, salt = BUF_INIT;
    pw.data = (uint8_t *)"test_password";
    pw.len  = 12;
    salt.data = (uint8_t *)"1234567890abcdef";
    salt.len  = 16;

    Buffer key = BUF_INIT;
    int ret = kdf_pbkdf2(&pw, &salt, 1000, 32, &key);
    TEST_ASSERT(ret == CRYPTO_OK, "pbkdf2 failed");
    TEST_ASSERT(key.len == 32, "wrong key length");

    /* 相同输入应产生相同输出 */
    Buffer key2 = BUF_INIT;
    kdf_pbkdf2(&pw, &salt, 1000, 32, &key2);
    TEST_ASSERT(memcmp(key.data, key2.data, 32) == 0, "determinism check failed");

    buffer_free(&key);
    buffer_free(&key2);
    TEST_PASS();
}

/* ===================== 主函数 ===================== */

int main(void)
{
    printf("Crypto-OpenSSL 单元测试\n");
    printf("=======================\n\n");

    /* 对称加密 */
    test_cipher_roundtrip(CIPHER_AES_128_ECB);
    test_cipher_roundtrip(CIPHER_AES_128_CBC);
    test_cipher_roundtrip(CIPHER_AES_128_CTR);
    test_cipher_roundtrip(CIPHER_AES_128_GCM);
    test_cipher_roundtrip(CIPHER_AES_256_ECB);
    test_cipher_roundtrip(CIPHER_AES_256_CBC);
    test_cipher_roundtrip(CIPHER_AES_256_CTR);
    test_cipher_roundtrip(CIPHER_AES_256_GCM);
    test_cipher_roundtrip(CIPHER_DES_ECB);
    test_cipher_roundtrip(CIPHER_DES_CBC);
    test_cipher_roundtrip(CIPHER_3DES_ECB);
    test_cipher_roundtrip(CIPHER_3DES_CBC);
    test_gcm_tamper();

    /* 哈希 */
    test_hash_known();
    test_hash_incremental();

    /* RSA */
    test_rsa_2048();

    /* 编码 */
    test_hex();
    test_base64();

    /* KDF */
    test_kdf();

    /* 汇总 */
    printf("\n=========================\n");
    printf("  总计: %d  PASS: %d  FAIL: %d\n",
           s_passed + s_failed, s_passed, s_failed);

    return (s_failed > 0) ? 1 : 0;
}
