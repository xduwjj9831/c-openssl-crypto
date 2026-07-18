cmake_minimum_required(VERSION 3.15)
project(crypto-openssl VERSION 1.0.0 LANGUAGES C)

# ─── C Standard ───
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

# ─── Build type default ───
if(NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release)
endif()

# ─── Warnings ───
if(MSVC)
    add_compile_options(/W4 /utf-8)
else()
    add_compile_options(-Wall -Wextra -Wpedantic -Wstrict-prototypes)
endif()

# ─── Find OpenSSL ───
find_package(OpenSSL REQUIRED)

# ─── Library target ───
add_library(cryptolib STATIC
    src/common.h        src/common.c
    src/util/hex.c       src/util/hex.h
    src/util/base64.c    src/util/base64.h
    src/util/file_io.c   src/util/file_io.h
    src/crypto/cipher.c  src/crypto/cipher.h
    src/crypto/hash.c    src/crypto/hash.h
    src/crypto/rsa.c     src/crypto/rsa.h
    src/crypto/kdf.c     src/crypto/kdf.h
    src/envelope/envelope.c  src/envelope/envelope.h
    src/cli/cli.c        src/cli/cli.h
)

target_include_directories(cryptolib PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_link_libraries(cryptolib PUBLIC OpenSSL::Crypto OpenSSL::SSL)

# ─── Main executable ───
add_executable(crypto_app src/main.c)
target_link_libraries(crypto_app PRIVATE cryptolib)

# ─── Test executable ───
add_executable(crypto_test src/test/test_all.c)
target_link_libraries(crypto_test PRIVATE cryptolib)

# ─── Install ───
install(TARGETS crypto_app RUNTIME DESTINATION bin)
