cmake_minimum_required(VERSION 3.10)
project(zycrypt C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)

option(ZYC_ENABLE_AES256_GCM "Enable AES-256-GCM AEAD" ON)

# Core + internal implementation sources
set(ZYC_SOURCES
    src/core/zyc_random.c
    src/core/zyc_util.c
    src/core/zyc_wipe.c
    src/internal/zyc_aes_core.c
    src/internal/zyc_aes_ctr.c
    src/internal/zyc_gcm.c
    src/zycrypt.c
)

# AEAD implementation
if(ZYC_ENABLE_AES256_GCM)
    list(APPEND ZYC_SOURCES
        src/aead/zyc_aes256_gcm.c
    )
endif()

add_library(zycrypt STATIC ${ZYC_SOURCES})

# Public headers (what users include)
target_include_directories(zycrypt
    PUBLIC
        ${CMAKE_CURRENT_SOURCE_DIR}/include
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

if(ZYC_ENABLE_AES256_GCM)
    target_compile_definitions(zycrypt PUBLIC ZYC_ENABLE_AES256_GCM)
endif()

# ===== Tests =====
enable_testing()

add_executable(test_aes_gcm tests/test_aes_gcm.c)
target_link_libraries(test_aes_gcm zycrypt)
add_test(NAME test_aes_gcm COMMAND test_aes_gcm)

add_executable(test_aes_core tests/test_aes_core.c)
target_link_libraries(test_aes_core zycrypt)
add_test(NAME test_aes_core COMMAND test_aes_core)
