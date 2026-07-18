/**
 * ============================================================================
 *  cli.c — 交互命令行界面实现
 *
 *  设计原则：
 *    1. 每个功能独立成一个 static 函数
 *    2. 输入校验集中处理
 *    3. 友好的用户提示
 * ============================================================================ */

#include "cli.h"
#include "../common.h"
#include "../crypto/cipher.h"
#include "../crypto/hash.h"
#include "../crypto/rsa.h"
#include "../crypto/kdf.h"
#include "../envelope/envelope.h"
#include "../util/hex.h"
#include "../util/base64.h"
#include "../util/file_io.h"

#include <stdio.h>
#include <string.h>
#include <ctype.h>
#include <openssl/rand.h>

/* ===================== 内部辅助函数 ===================== */

static void trim_newline(char *s)
{
    size_t n = strlen(s);
    while (n > 0 && (s[n-1] == '\n' || s[n-1] == '\r')) s[--n] = '\0';
}

static void print_banner(void)
{
    printf("\n");
    printf("╔══════════════════════════════════════════════════╗\n");
    printf("║       Crypto-OpenSSL v1.0                       ║\n");
    printf("║       基于 OpenSSL  EVP API 的密码学工具        ║\n");
    printf("╠══════════════════════════════════════════════════╣\n");
    printf("║  OpenSSL: %s  ║\n", openssl_version_str());
    printf("╚══════════════════════════════════════════════════╝\n");
}

static void print_hex(const uint8_t *d, size_t n)
{
    for (size_t i = 0; i < n; i++) {
        printf("%02X", d[i]);
        if ((i + 1) % 32 == 0 && i + 1 < n) printf("\n  ");
    }
    printf("\n");
}

static void prompt(const char *msg, char *buf, size_t sz)
{
    /*
     * 这是一个统一的输入提示函数。
     * 1. printf 输出提示信息给用户。
     * 2. fgets 从标准输入 stdin 读取一行文本到 buf。
     * 3. 如果读取成功，则调用 trim_newline 去掉输入末尾的换行符。
     */
    printf("%s", msg);
    if (fgets(buf, (int)sz, stdin)) trim_newline(buf);
}

static CipherAlgo choose_cipher(void)
{
    /*
     * 选择对称加密算法的菜单函数。
     * 返回值类型为 CipherAlgo，表示用户选择的算法枚举值。
     * 如果出现错误或无效输入，返回 -1 表示失败。
     */
    printf("\n选择对称加密算法:\n");
    const char *names[] = {
        "AES-128-ECB", "AES-128-CBC", "AES-128-CTR", "AES-128-GCM",
        "AES-192-ECB", "AES-192-CBC", "AES-192-CTR", "AES-192-GCM",
        "AES-256-ECB", "AES-256-CBC", "AES-256-CTR", "AES-256-GCM",
        "DES-ECB", "DES-CBC",
        "3DES-ECB", "3DES-CBC",
        "SM4-ECB", "SM4-CBC",
    };
    int n = sizeof(names) / sizeof(names[0]);

    for (int i = 0; i < n; i++) {
        printf("  %2d. %s\n", i + 1, names[i]);
    }
    printf("选择 (1-%d): ", n);

    char buf[16];
    /*
     * 这里的 buf 是一个字符数组（字符串缓冲区），用于临时保存用户输入的一整行文本。
     * sizeof(buf) 是这个缓冲区的大小，最多能读 15 个字符，加上末尾的 '\0' 字符。
     */
    /*
     * fgets 从 stdin 读取用户输入。如果读取失败（例如用户按 Ctrl+D / Ctrl+Z，或输入流结束），
     * fgets 会返回 NULL。此处直接返回 -1，表示这个选择函数遇到错误。
     */
    if (!fgets(buf, sizeof(buf), stdin)) return -1;

    int idx;
    /*
     * sscanf 试图从输入字符串中解析一个整数。
     * 如果输入不是数字，sscanf 返回值不会等于 1，表示解析失败。
     */
    if (sscanf(buf, "%d", &idx) != 1) return -1;

    /*
     * 验证用户输入的数字是否在有效范围内。
     * idx < 1 或 idx > n 都表示用户输入了无效选项。
     */
    if (idx < 1 || idx > n) return -1;

    /*
     * 因为菜单显示的是 1 到 n，对应枚举值通常从 0 开始，
     * 所以这里减 1 转换成正确的枚举值。
     */
    return (CipherAlgo)(idx - 1);
}

static HashAlgo choose_hash(void)
{
    /*
     * 与 choose_cipher 类似，选择哈希算法。
     * 逻辑相同：打印选项、读取输入、解析整数、检查范围。
     */
    printf("\n选择哈希算法:\n");
    const char *names[] = {
        "MD5", "SHA-1", "SHA-256", "SHA-384", "SHA-512", "SHA3-256", "SM3"
    };
    int n = sizeof(names) / sizeof(names[0]);

    for (int i = 0; i < n; i++) {
        printf("  %d. %s\n", i + 1, names[i]);
    }
    printf("选择 (1-%d): ", n);

    char buf[16];
    /*
     * buf 用来暂存用户输入的字符串。这里的 16 字节足够读取"1\n"等简单菜单输入。
     */
    if (!fgets(buf, sizeof(buf), stdin)) return -1;

    int idx;
    /*
     * sscanf 从 buf 中提取一个整数。如果输入不是数字，比如 "abc"，
     * sscanf 返回值就不是 1，这里也返回 -1 表示输入无效。
     */
    if (sscanf(buf, "%d", &idx) != 1) return -1;

    if (idx < 1 || idx > n) return -1;
    return (HashAlgo)(idx - 1);
}

/* 读取任意数据（文件或 hex 字符串） */
static int read_input_data(const char *prompt_msg, Buffer *out)
{
    char input[512];
    prompt(prompt_msg, input, sizeof(input));

    /*
     * 如果用户直接按回车，输入为空字符串，则返回错误码。
     * ERR_INVALID_PARAM 是程序定义的错误码，表示参数不合法。
     */
    if (strlen(input) == 0) return ERR_INVALID_PARAM;

    /*
     * 如果输入以 '@' 开头，表示用户想从文件读取数据。
     * 例如输入 @data.txt，表示读取文件 data.txt 的内容。
     */
    if (input[0] == '@') {
        return file_read(input + 1, out);
    }

    /*
     * 不是文件路径时，程序尝试判断用户输入是否为合法的十六进制字符串。
     * 如果是合法 hex 串，则将其解码成原始二进制数据。
     */
    Buffer hex_str = BUF_INIT;
    hex_str.data = (uint8_t *)input;
    hex_str.len  = strlen(input);

    int all_hex = 1;
    for (size_t i = 0; i < hex_str.len; i++) {
        char c = (char)input[i];
        if (!((c >= '0' && c <= '9') || (c >= 'A' && c <= 'F') || (c >= 'a' && c <= 'f'))) {
            all_hex = 0;
            break;
        }
    }

    /*
     * 只有当字符串长度为偶数且全部是十六进制字符时，才认为它是合法的 hex 数据。
     * 例如 "4A6F" 是合法 hex，长度 4；而 "4A6" 不是，因为 hex 需要成对出现。
     */
    if (all_hex && hex_str.len >= 2 && hex_str.len % 2 == 0) {
        int ret = hex_decode(&hex_str, out);
        if (ret == CRYPTO_OK) return CRYPTO_OK;
    }

    /*
     * 不是合法 hex 数据，就把输入当作普通文本处理。
     * buffer_alloc_and_copy 会为 out 分配空间并复制输入内容。
     */
    return buffer_alloc_and_copy(out, (uint8_t *)input, strlen(input));
}

/* 生成随机密钥 */
static int generate_key(CipherAlgo algo, Buffer *key)
{
    const AlgoInfo *info = cipher_get_info(algo);
    if (!info) return ERR_ALGO_NOT_SUPPORTED;
    if (buffer_alloc(key, (size_t)info->key_size) != CRYPTO_OK)
        return ERR_MEMORY;
    if (RAND_bytes(key->data, info->key_size) != 1) {
        buffer_free(key);
        return ERR_OPENSSL;
    }
    return CRYPTO_OK;
}

/* ===================== 功能模块 ===================== */

static void do_encrypt(void)
{
    CipherAlgo algo = choose_cipher();
    if ((int)algo == -1) { printf("无效选择\n"); return; }

    const AlgoInfo *info = cipher_get_info(algo);
    if (!info) return;

    /* 输入明文 */
    Buffer plain = BUF_INIT;
    if (read_input_data("输入明文 (@文件名 或 hex): ", &plain) != CRYPTO_OK) {
        printf("读取输入失败\n");
        return;
    }

    /* 生成密钥 */
    Buffer key = BUF_INIT;
    if (generate_key(algo, &key) != CRYPTO_OK) {
        printf("密钥生成失败\n");
        buffer_free(&plain);
        return;
    }

    /* 生成 IV（如果需要） */
    Buffer iv = BUF_INIT;
    if (info->iv_size > 0) {
        if (buffer_alloc(&iv, (size_t)info->iv_size) != CRYPTO_OK ||
            RAND_bytes(iv.data, info->iv_size) != 1) {
            printf("IV 生成失败\n");
            buffer_free(&plain); buffer_free(&key);
            return;
        }
    }

    /* 执行加密 */
    Buffer cipher = BUF_INIT;
    int ret = cipher_encrypt(algo, &key, &iv, &plain, &cipher);
    if (ret != CRYPTO_OK) {
        printf("加密失败: %d\n", ret);
    } else {
        printf("\n=== 加密结果 ===\n");
        printf("算法: %s\n", info->name);
        printf("密钥 (%d 字节): ", info->key_size); print_hex(key.data, key.len);
        if (info->iv_size > 0) {
            printf("IV   (%d 字节): ", info->iv_size); print_hex(iv.data, iv.len);
        }
        printf("密文 (%lu 字节): ", (unsigned long)cipher.len); print_hex(cipher.data, cipher.len);
    }

    buffer_free(&plain);
    buffer_free(&key);
    buffer_free(&iv);
    buffer_free(&cipher);
}

static void do_decrypt(void)
{
    CipherAlgo algo = choose_cipher();
    if ((int)algo == -1) { printf("无效选择\n"); return; }

    const AlgoInfo *info = cipher_get_info(algo);

    Buffer cipher = BUF_INIT;
    if (read_input_data("输入密文 (@文件名 或 hex): ", &cipher) != CRYPTO_OK) {
        printf("读取输入失败\n"); return;
    }

    /* 输入密钥 */
    Buffer key = BUF_INIT;
    if (read_input_data("输入密钥 (hex): ", &key) != CRYPTO_OK) {
        printf("读取密钥失败\n"); buffer_free(&cipher); return;
    }

    /* 输入 IV（如果需要） */
    Buffer iv = BUF_INIT;
    if (info && info->iv_size > 0) {
        if (read_input_data("输入 IV (hex): ", &iv) != CRYPTO_OK) {
            printf("读取 IV 失败\n");
            buffer_free(&cipher); buffer_free(&key);
            return;
        }
    }

    Buffer plain = BUF_INIT;
    int ret = cipher_decrypt(algo, &key, &iv, &cipher, &plain);
    if (ret != CRYPTO_OK) {
        printf("解密失败: %d", ret);
        if (ret == ERR_AUTH_TAG_MISMATCH) printf(" (认证失败，数据可能被篡改)");
        printf("\n");
    } else {
        printf("\n=== 解密结果 ===\n");
        printf("明文 (%lu 字节): ", (unsigned long)plain.len);
        print_hex(plain.data, plain.len);
        printf("文本形式: %.*s\n", (int)plain.len, plain.data);
    }

    buffer_free(&cipher);
    buffer_free(&key);
    buffer_free(&iv);
    buffer_free(&plain);
}

static void do_hash(void)
{
    HashAlgo algo = choose_hash();
    if ((int)algo == -1) { printf("无效选择\n"); return; }

    Buffer data = BUF_INIT;
    if (read_input_data("输入数据 (@文件名 或 hex): ", &data) != CRYPTO_OK) {
        printf("读取数据失败\n"); return;
    }

    Buffer digest = BUF_INIT;
    int ret = hash_compute(algo, &data, &digest);
    if (ret != CRYPTO_OK) {
        printf("哈希计算失败: %d\n", ret);
    } else {
        const AlgoInfo *info = hash_get_info(algo);
        printf("\n=== %s 哈希结果 ===\n", info ? info->name : "?");
        printf("摘要 (%lu 字节): ", (unsigned long)digest.len);
        print_hex(digest.data, digest.len);
    }

    buffer_free(&data);
    buffer_free(&digest);
}

static void do_rsa_keygen(void)
{
    printf("\nRSA 密钥生成\n");
    printf("  1. RSA-2048\n");
    printf("  2. RSA-4096\n");
    printf("选择: ");
    char buf[16];
    if (!fgets(buf, sizeof(buf), stdin)) return;
    int bits = (buf[0] == '2') ? 4096 : 2048;

    printf("正在生成 RSA-%d 密钥...\n", bits);

    RSAKeyPair *kp = NULL;
    int ret = rsa_keygen(bits, 0, &kp);
    if (ret != CRYPTO_OK) {
        printf("密钥生成失败: %d\n", ret);
        return;
    }

    Buffer pub = BUF_INIT, priv = BUF_INIT;
    rsa_get_public_pem(kp, &pub);
    rsa_get_private_pem(kp, &priv);

    printf("\n=== RSA-%d 密钥对 ===\n", bits);
    printf("\n--- 公钥 ---\n%s\n", pub.data);
    printf("--- 私钥 ---\n%s\n", priv.data);

    /* 保存到文件 */
    file_write("rsa_public.pem", &pub, "wb");
    file_write("rsa_private.pem", &priv, "wb");
    printf("密钥已保存到 rsa_public.pem / rsa_private.pem\n");

    /* 演示加密 */
    printf("\n=== 演示: 使用公钥加密 ===\n");
    Buffer test_plain = BUF_INIT;
    const char *msg = "Hello RSA OAEP!";
    test_plain.data = (uint8_t *)msg;
    test_plain.len  = strlen(msg);

    Buffer enc = BUF_INIT;
    ret = rsa_encrypt(kp, &test_plain, &enc, NULL);
    if (ret != CRYPTO_OK) {
        printf("RSA 加密失败: %d\n", ret);
    } else {
        printf("密文 (%lu 字节): ", (unsigned long)enc.len); print_hex(enc.data, enc.len);

        Buffer dec = BUF_INIT;
        ret = rsa_decrypt(kp, &enc, &dec, NULL);
        if (ret != CRYPTO_OK) {
            printf("RSA 解密失败: %d\n", ret);
        } else {
            printf("解密结果 (%lu 字节): %.*s\n", (unsigned long)dec.len, (int)dec.len, dec.data);
        }
        buffer_free(&dec);
    }

    buffer_free(&test_plain);
    buffer_free(&enc);
    buffer_free(&pub);
    buffer_free(&priv);
    rsa_keypair_free(kp);
}

static void do_base64(void)
{
    printf("\nBase64 编解码\n");
    printf("  1. 编码 (二进制 → Base64)\n");
    printf("  2. 解码 (Base64 → 二进制)\n");
    printf("选择: ");
    char buf[16];
    if (!fgets(buf, sizeof(buf), stdin)) return;

    if (buf[0] == '1') {
        Buffer in = BUF_INIT;
        if (read_input_data("输入二进制数据 (hex): ", &in) != CRYPTO_OK) {
            printf("读取失败\n"); return;
        }
        Buffer out = BUF_INIT;
        if (base64_encode(&in, &out) == CRYPTO_OK) {
            printf("\nBase64: %s\n", out.data);
        }
        buffer_free(&in);
        buffer_free(&out);
    } else {
        char input[1024];
        prompt("输入 Base64 字符串: ", input, sizeof(input));
        Buffer in = BUF_INIT;
        in.data = (uint8_t *)input;
        in.len  = strlen(input);
        Buffer out = BUF_INIT;
        if (base64_decode(&in, &out) == CRYPTO_OK) {
            printf("\n二进制 (hex): ");
            print_hex(out.data, out.len);
        } else {
            printf("Base64 解码失败\n");
        }
        buffer_free(&out);
    }
}

static void do_kdf(void)
{
    char password[256];
    prompt("输入密码: ", password, sizeof(password));

    printf("迭代次数 (默认 100000): ");
    char buf[32];
    if (!fgets(buf, sizeof(buf), stdin)) return;
    int iter = (buf[0] && buf[0] != '\n') ? atoi(buf) : 100000;
    if (iter < 1) iter = 100000;

    printf("目标密钥长度 (字节, 默认 32): ");
    if (!fgets(buf, sizeof(buf), stdin)) return;
    int klen = (buf[0] && buf[0] != '\n') ? atoi(buf) : 32;
    if (klen < 1) klen = 32;

    Buffer salt = BUF_INIT;
    kdf_generate_salt(16, &salt);

    Buffer pw = BUF_INIT;
    pw.data = (uint8_t *)password;
    pw.len  = strlen(password);

    Buffer key = BUF_INIT;
    printf("正在派生密钥 (PBKDF2, %d 次迭代)...\n", iter);
    int ret = kdf_pbkdf2(&pw, &salt, iter, (size_t)klen, &key);
    if (ret != CRYPTO_OK) {
        printf("密钥派生失败: %d\n", ret);
    } else {
        printf("\n=== KDF 结果 ===\n");
        printf("盐值 (16 字节): "); print_hex(salt.data, salt.len);
        printf("密钥 (%d 字节):  ", klen); print_hex(key.data, key.len);
    }

    buffer_free(&salt);
    buffer_free(&key);
}

static void do_envelope_encrypt(void)
{
    CipherAlgo algo = choose_cipher();
    if ((int)algo == -1) return;

    char input_file[256], output_file[256];
    prompt("输入文件路径: ", input_file, sizeof(input_file));
    prompt("输出文件路径: ", output_file, sizeof(output_file));

    if (!file_exists(input_file)) {
        printf("输入文件不存在\n"); return;
    }

    /* 生成密钥和 IV */
    const AlgoInfo *info = cipher_get_info(algo);
    Buffer key = BUF_INIT, iv = BUF_INIT;
    if (generate_key(algo, &key) != CRYPTO_OK) {
        printf("密钥生成失败\n"); return;
    }

    printf("正在加密文件...\n");
    int ret = envelope_encrypt_file(algo, &key, &iv, input_file, output_file, NULL);
    if (ret != CRYPTO_OK) {
        printf("文件加密失败: %d\n", ret);
    } else {
        printf("加密成功: %s → %s\n", input_file, output_file);
        printf("密钥: "); print_hex(key.data, key.len);
        if (info->iv_size > 0) {
            printf("IV:   "); print_hex(iv.data, iv.len);
        }
        envelope_print_header(output_file);
    }

    buffer_free(&key);
    buffer_free(&iv);
}

static void do_envelope_decrypt(void)
{
    char input_file[256], output_file[256];
    prompt("输入文件路径: ", input_file, sizeof(input_file));
    prompt("输出文件路径: ", output_file, sizeof(output_file));

    if (!file_exists(input_file)) {
        printf("输入文件不存在\n"); return;
    }

    /* 输入密钥 */
    CipherAlgo algo;
    Buffer key = BUF_INIT;

    printf("输入密钥 (hex, 空格跳过查看头部信息): ");
    char key_hex[512];
    if (!fgets(key_hex, sizeof(key_hex), stdin)) return;
    trim_newline(key_hex);

    if (strlen(key_hex) == 0) {
        envelope_print_header(input_file);
        return;
    }

    Buffer hex_buf = BUF_INIT;
    hex_buf.data = (uint8_t *)key_hex;
    hex_buf.len  = strlen(key_hex);
    if (hex_decode(&hex_buf, &key) != CRYPTO_OK) {
        printf("密钥格式错误\n"); return;
    }

    printf("正在解密文件...\n");
    int ret = envelope_decrypt_file(&algo, &key, input_file, output_file, NULL);
    if (ret != CRYPTO_OK) {
        printf("文件解密失败: %d", ret);
        if (ret == ERR_VERIFY_FAILED) printf(" (完整性校验失败，文件可能已被篡改)");
        if (ret == ERR_AUTH_TAG_MISMATCH) printf(" (GCM 认证失败)");
        printf("\n");
    } else {
        printf("解密成功: %s → %s\n", input_file, output_file);
        printf("检测到算法: %s\n", cipher_algo_name(algo));
    }

    buffer_free(&key);
}

static void do_list_algos(void)
{
    printf("\n支持的对称加密算法:\n");
    for (int i = 0; i < CIPHER_COUNT; i++) {
        const AlgoInfo *info = cipher_get_info((CipherAlgo)i);
        if (info) {
            printf("  %-16s | key=%d IV=%d block=%d%s%s\n",
                   info->name, info->key_size, info->iv_size, info->block_size,
                   info->authenticated ? " AUTH" : "",
                   info->need_padding ? "" : " stream");
        }
    }

    printf("\n支持的哈希算法:\n");
    for (int i = 0; i < HASH_COUNT; i++) {
        const AlgoInfo *info = hash_get_info((HashAlgo)i);
        if (info) {
            printf("  %-12s | digest=%d 字节\n", info->name, info->tag_size);
        }
    }
}

static void do_rsa_hybrid_encrypt(void)
{
    char input_file[256], output_file[256], pubkey_file[256];
    prompt("输入文件路径: ", input_file, sizeof(input_file));
    prompt("输出文件路径: ", output_file, sizeof(output_file));
    prompt("RSA 公钥文件 (.pem): ", pubkey_file, sizeof(pubkey_file));

    if (!file_exists(input_file)) { printf("输入文件不存在\n"); return; }
    if (!file_exists(pubkey_file)) { printf("公钥文件不存在\n"); return; }

    Buffer pub_data = BUF_INIT;
    if (file_read(pubkey_file, &pub_data) != CRYPTO_OK) {
        printf("读取公钥失败\n"); return;
    }

    RSAKeyPair *rsa_key = NULL;
    if (rsa_load_public_pem(&pub_data, &rsa_key) != CRYPTO_OK) {
        printf("公钥格式错误\n");
        buffer_free(&pub_data);
        return;
    }
    buffer_free(&pub_data);

    /* 使用 AES-256-GCM + RSA 混合加密 */
    CipherAlgo algo = CIPHER_AES_256_GCM;
    const AlgoInfo *info = cipher_get_info(algo);
    Buffer key = BUF_INIT;
    generate_key(algo, &key);

    printf("正在执行 RSA 混合加密...\n");
    Buffer iv = BUF_INIT;
    int ret = envelope_encrypt_file(algo, &key, &iv, input_file, output_file, rsa_key);
    if (ret != CRYPTO_OK) {
        printf("混合加密失败: %d\n", ret);
    } else {
        printf("混合加密成功: %s → %s\n", input_file, output_file);
        printf("使用算法: %s\n", info->name);
        envelope_print_header(output_file);
    }

    buffer_free(&key);
    rsa_keypair_free(rsa_key);
}

static void do_rsa_hybrid_decrypt(void)
{
    char input_file[256], output_file[256], privkey_file[256];
    prompt("输入文件路径: ", input_file, sizeof(input_file));
    prompt("输出文件路径: ", output_file, sizeof(output_file));
    prompt("RSA 私钥文件 (.pem): ", privkey_file, sizeof(privkey_file));

    if (!file_exists(input_file)) { printf("输入文件不存在\n"); return; }
    if (!file_exists(privkey_file)) { printf("私钥文件不存在\n"); return; }

    Buffer priv_data = BUF_INIT;
    if (file_read(privkey_file, &priv_data) != CRYPTO_OK) {
        printf("读取私钥失败\n"); return;
    }

    RSAKeyPair *rsa_key = NULL;
    if (rsa_load_private_pem(&priv_data, &rsa_key) != CRYPTO_OK) {
        printf("私钥格式错误\n");
        buffer_free(&priv_data);
        return;
    }
    buffer_free(&priv_data);

    CipherAlgo algo;
    Buffer key = BUF_INIT;
    printf("正在解密...\n");
    int ret = envelope_decrypt_file(&algo, &key, input_file, output_file, rsa_key);
    if (ret != CRYPTO_OK) {
        printf("混合解密失败: %d", ret);
        if (ret == ERR_VERIFY_FAILED) printf(" (完整性校验失败)");
        printf("\n");
    } else {
        printf("解密成功: %s → %s\n", input_file, output_file);
        printf("检测到算法: %s\n", cipher_algo_name(algo));
    }

    buffer_free(&key);
    rsa_keypair_free(rsa_key);
}

/* ===================== 主菜单 ===================== */

static void print_menu(void)
{
    printf("\n╔══════════════════════════╗\n");
    printf("║       主  菜  单         ║\n");
    printf("╠══════════════════════════╣\n");
    printf("║  1. 对称加密             ║\n");
    printf("║  2. 对称解密             ║\n");
    printf("║  3. 哈希计算             ║\n");
    printf("║  4. RSA 密钥生成         ║\n");
    printf("║  5. RSA 混合加密(文件)   ║\n");
    printf("║  6. RSA 混合解密(文件)   ║\n");
    printf("║  7. 文件加密(信封)       ║\n");
    printf("║  8. 文件解密(信封)       ║\n");
    printf("║  9. Base64 编解码        ║\n");
    printf("║ 10. 密钥派生 (KDF)       ║\n");
    printf("║ 11. 列出所有算法         ║\n");
    printf("║  0. 退出                 ║\n");
    printf("╚══════════════════════════╝\n");
    printf("请选择: ");
}

void cli_run(void)
{
    print_banner();

    int choice;
    do {
        print_menu();
        char buf[16];
        if (!fgets(buf, sizeof(buf), stdin)) break;
        choice = atoi(buf);

        switch (choice) {
            case 1:  do_encrypt();            break;
            case 2:  do_decrypt();            break;
            case 3:  do_hash();               break;
            case 4:  do_rsa_keygen();         break;
            case 5:  do_rsa_hybrid_encrypt(); break;
            case 6:  do_rsa_hybrid_decrypt(); break;
            case 7:  do_envelope_encrypt();   break;
            case 8:  do_envelope_decrypt();   break;
            case 9:  do_base64();             break;
            case 10: do_kdf();                break;
            case 11: do_list_algos();         break;
            case 0:  printf("再见！\n");      break;
            default: printf("无效选择\n");    break;
        }
    } while (choice != 0);
}
