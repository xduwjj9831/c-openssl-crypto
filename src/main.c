/**
 * ============================================================================
 *  main.c — 程序入口
 *
 *  遵循"极简入口"原则：
 *    1. 初始化 OpenSSL
 *    2. 委托控制权给 CLI 层
 *    3. 清理退出
 *
 *  不包含任何业务逻辑，所有功能都在各自模块中实现。
 * ============================================================================
 */

#include <stdio.h>
#include <stdlib.h>
#include "cli/cli.h"

#ifdef _WIN32
#include <windows.h>
#endif

int main(void)
{
#ifdef _WIN32
    /* 启用 UTF-8 控制台输出 */
    SetConsoleOutputCP(CP_UTF8);
    SetConsoleCP(CP_UTF8);
#endif

    cli_run();
    return 0;
}
