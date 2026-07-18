@echo off
setlocal enabledelayedexpansion

set "CC=C:\msys64\mingw64\bin\gcc.exe"
set "CFLAGS=-std=c11 -Wall -Wextra -I src"
set "SRC=src\common.c src\util\hex.c src\util\base64.c src\util\file_io.c src\crypto\cipher.c src\crypto\hash.c src\crypto\kdf.c src\crypto\rsa.c src\envelope\envelope.c src\cli\cli.c src\main.c"
set "LIBS=-LC:\msys64\mingw64\lib -lssl -lcrypto"
set "TEST_SRC=src\common.c src\util\hex.c src\util\base64.c src\util\file_io.c src\crypto\cipher.c src\crypto\hash.c src\crypto\kdf.c src\crypto\rsa.c src\envelope\envelope.c"

echo Compiling crypto_app.exe...
"%CC%" %CFLAGS% %SRC% %LIBS% -o build\crypto_app.exe
if %errorlevel% neq 0 (
    echo ERROR: build failed
    exit /b 1
)
echo OK: crypto_app.exe

echo Compiling crypto_test.exe...
"%CC%" %CFLAGS% %TEST_SRC% src\test\test_all.c %LIBS% -o build\crypto_test.exe
if %errorlevel% neq 0 (
    echo ERROR: test build failed
    exit /b 1
)
echo OK: crypto_test.exe

echo.
echo Build complete!
