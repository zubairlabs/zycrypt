cmake_minimum_required(VERSION 3.10)
project(zycrypt C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)

option(ZYC_ENABLE_AES256_GCM "Enable AES-256-GCM AEAD" ON)
option(ZYC_BUILD_TESTS "Build ZyCrypt tests" ON)

# Core + internal implementation sources
set(ZYC_SOURCES
    src/core/zyc_random.c
    src/core/zyc_util.c
    src/core/zyc_wipe.c
    src/internal/zyc_aes_core.c
    src/internal/zyc_aes_ctr.c
    src/internal/zyc_gcm.c
)

# AEAD implementation
if(ZYC_ENABLE_AES256_GCM)
    list(APPEND ZYC_SOURCES
        src/aead/zyc_aes256_gcm.c
    )
endif()

add_library(zycrypt STATIC ${ZYC_SOURCES})
add_library(zycrypt::zycrypt ALIAS zycrypt)

set_target_properties(zycrypt PROPERTIES
    OUTPUT_NAME zycrypt
    POSITION_INDEPENDENT_CODE ON
)

# Public headers (what users include)
target_include_directories(zycrypt
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:include>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

if(ZYC_ENABLE_AES256_GCM)
    target_compile_definitions(zycrypt PUBLIC ZYC_ENABLE_AES256_GCM)
endif()

if(MSVC)
    target_compile_options(zycrypt PRIVATE /W4)
else()
    target_compile_options(zycrypt PRIVATE -Wall -Wextra -Wpedantic)
endif()

include(GNUInstallDirs)
install(TARGETS zycrypt
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(FILES
    include/zycrypt.h
    include/zycrypt_core.h
    include/zycrypt_aes_gcm.h
    include/zycrypt_version.h
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}
)

if(ZYC_BUILD_TESTS)
    enable_testing()

    add_executable(test_aes_gcm tests/test_aes_gcm.c)
    target_link_libraries(test_aes_gcm zycrypt)
    add_test(NAME test_aes_gcm COMMAND test_aes_gcm)

    add_executable(test_aes_core tests/test_aes_core.c)
    target_link_libraries(test_aes_core zycrypt)
    add_test(NAME test_aes_core COMMAND test_aes_core)

    add_executable(test_aes_ctr tests/test_aes_ctr.c)
    target_link_libraries(test_aes_ctr zycrypt)
    add_test(NAME test_aes_ctr COMMAND test_aes_ctr)
endif()
