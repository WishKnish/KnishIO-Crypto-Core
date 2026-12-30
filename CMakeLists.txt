# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
cmake_minimum_required(VERSION 3.20)

project(KnishIO-Crypto-Core
    VERSION 0.6.0
    DESCRIPTION "KnishIO shared crypto core: SHAKE256, WOTS+ chains, ML-KEM-1024/768, ML-DSA-87"
    LANGUAGES C)

set(CMAKE_C_STANDARD 17)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_C_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

get_property(KCORE_MULTI_CONFIG GLOBAL PROPERTY GENERATOR_IS_MULTI_CONFIG)
if(NOT KCORE_MULTI_CONFIG AND NOT CMAKE_BUILD_TYPE)
    set(CMAKE_BUILD_TYPE Release CACHE STRING "Build type" FORCE)
endif()

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

option(KCORE_BUILD_TESTS "Build the selftest, loadtest and export checks" OFF)
option(KCORE_BUILD_BENCH "Build the kcore_bench latency and throughput benchmark tool" OFF)
option(KCORE_PORTABLE "mlkem-native and mldsa-native as portable C, no assembly" OFF)
# Toolchains whose executables cannot dlopen (static musl) set this OFF.
option(KCORE_BUILD_LOADTEST "Build the dlopen/LoadLibrary loader test" ON)
# Which library performs the cryptography: native = the vendored mlkem-native and mldsa-native
# (every target); openssl-fips = the OpenSSL FIPS Provider, as libkcore-fips (Linux, see
# cmake/KcoreFips.cmake and docs/FIPS-BACKEND.md).
set(KCORE_BACKEND native CACHE STRING "native or openssl-fips")
set_property(CACHE KCORE_BACKEND PROPERTY STRINGS native openssl-fips)
if(KCORE_BACKEND STREQUAL "openssl-fips")
    include(cmake/KcoreFips.cmake)
    return()
elseif(NOT KCORE_BACKEND STREQUAL "native")
    message(FATAL_ERROR "KCORE_BACKEND must be native or openssl-fips, not '${KCORE_BACKEND}'")
endif()

set(KCORE_MLKEM_DIR ${CMAKE_CURRENT_SOURCE_DIR}/external/mlkem-native/mlkem)
if(NOT EXISTS ${KCORE_MLKEM_DIR}/mlkem_native.c)
    message(FATAL_ERROR "external/mlkem-native is missing: run git submodule update --init")
endif()
set(KCORE_MLDSA_DIR ${CMAKE_CURRENT_SOURCE_DIR}/external/mldsa-native/mldsa)
if(NOT EXISTS ${KCORE_MLDSA_DIR}/mldsa_native.c)
    message(FATAL_ERROR "external/mldsa-native is missing: run git submodule update --init")
endif()

# --- backend selection -------------------------------------------------------------------------
# Native = mlkem-native's assembly backends (x86_64 AVX2 with runtime dispatch, AArch64 NEON and,
# where compiled in, SHA3). MSVC (including clang-cl) and any other architecture use portable C.
if(DEFINED CMAKE_OSX_ARCHITECTURES AND NOT CMAKE_OSX_ARCHITECTURES STREQUAL "")
    set(KCORE_ARCHS ${CMAKE_OSX_ARCHITECTURES})
else()
    set(KCORE_ARCHS ${CMAKE_SYSTEM_PROCESSOR})
endif()

set(KCORE_NATIVE ON)
set(KCORE_HAS_X86_64 OFF)
foreach(arch IN LISTS KCORE_ARCHS)
    if(NOT arch MATCHES "^(x86_64|AMD64|amd64|aarch64|arm64|ARM64)$")
        set(KCORE_NATIVE OFF)
    endif()
    if(arch MATCHES "^(x86_64|AMD64|amd64)$")
        set(KCORE_HAS_X86_64 ON)
    endif()
endforeach()
if(KCORE_PORTABLE OR MSVC)
    set(KCORE_NATIVE OFF)
endif()

if(KCORE_NATIVE)
    message(STATUS "kcore backend: native")
    enable_language(ASM)
    string(APPEND CMAKE_ASM_FLAGS " ${CMAKE_C_FLAGS}")
    set(KCORE_ASM_SOURCES src/mlkem_multilevel_asm.S src/mldsa_native_asm.S)
    set(KCORE_BACKEND_DEFS MLK_CONFIG_USE_NATIVE_BACKEND_ARITH MLK_CONFIG_USE_NATIVE_BACKEND_FIPS202
        MLD_CONFIG_USE_NATIVE_BACKEND_ARITH MLD_CONFIG_USE_NATIVE_BACKEND_FIPS202)
else()
    message(STATUS "kcore backend: portable")
    set(KCORE_ASM_SOURCES "")
    set(KCORE_BACKEND_DEFS KCORE_PORTABLE)
endif()

# --- AES-256-GCM -------------------------------------------------------------------------------
# openssl = OpenSSL 3.5 libcrypto (native targets, cmake/KcoreOpenSSL.cmake); bearssl = the vendored
# BearSSL subset (external/bearssl/PIN), forced for WebAssembly and selectable on a host for testing.
# The same library provides the 0.6.0 SHA-2, HMAC and HKDF (and, with OpenSSL only, P-384).
set(KCORE_AES_BACKEND openssl CACHE STRING "openssl or bearssl")
set_property(CACHE KCORE_AES_BACKEND PROPERTY STRINGS openssl bearssl)
if(CMAKE_SYSTEM_NAME STREQUAL "WASI" OR CMAKE_SYSTEM_PROCESSOR MATCHES "^wasm")
    set(KCORE_AES_BACKEND bearssl CACHE STRING "openssl or bearssl" FORCE)
endif()
set(KCORE_BEARSSL_DIR ${CMAKE_CURRENT_SOURCE_DIR}/external/bearssl)
if(KCORE_AES_BACKEND STREQUAL "openssl")
    include(cmake/KcoreOpenSSL.cmake)
    set(KCORE_AES_SOURCES src/aes_gcm_openssl.c src/evp_extra.c src/backend_native_evp.c)
    set(KCORE_AES_INFO "OpenSSL ${KCORE_OPENSSL_VERSION} libcrypto (default provider)")
elseif(KCORE_AES_BACKEND STREQUAL "bearssl")
    message(STATUS "kcore AES-256-GCM: BearSSL (aes_ct, ghash_ctmul32)")
    set(KCORE_AES_SOURCES src/aes_gcm_bearssl.c src/backend_native_bearssl_extra.c
        external/bearssl/src/symcipher/aes_ct.c external/bearssl/src/symcipher/aes_ct_enc.c
        external/bearssl/src/symcipher/aes_ct_ctr.c external/bearssl/src/hash/ghash_ctmul32.c
        external/bearssl/src/hash/sha2small.c external/bearssl/src/hash/sha2big.c external/bearssl/src/mac/hmac.c
        external/bearssl/src/codec/dec32be.c external/bearssl/src/codec/enc32be.c
        external/bearssl/src/codec/dec64be.c external/bearssl/src/codec/enc64be.c)
    set(KCORE_AES_INFO "BearSSL 7bea48e5 (aes_ct, ghash_ctmul32)")
else()
    message(FATAL_ERROR "KCORE_AES_BACKEND must be openssl or bearssl, not '${KCORE_AES_BACKEND}'")
endif()

set(KCORE_SOURCES src/kcore.c src/backend_native.c src/mlkem_multilevel.c src/mldsa_native_unit.c
    src/kcore_random.c src/lms_verify.c ${KCORE_AES_SOURCES} ${KCORE_ASM_SOURCES})

# kcore_configure(<target> [<exports file>]): the optional file lists the symbols a prelinked static
# archive keeps global (default scripts/exports.txt; the test-hooks archive adds kcore_test_inject).
function(kcore_configure target)
    target_compile_definitions(${target} PRIVATE
        MLK_CONFIG_MULTILEVEL_BUILD=1
        MLK_CONFIG_NO_SUPERCOP=1
        MLK_CONFIG_NO_RANDOMIZED_API=1
        [[MLK_CONFIG_FILE="kcore_mlkem_config.h"]]
        MLD_CONFIG_NO_RANDOMIZED_API=1
        [[MLD_CONFIG_FILE="kcore_mldsa_config.h"]]
        "KCORE_AES_INFO=\"${KCORE_AES_INFO}\""
        ${KCORE_BACKEND_DEFS})
    if(KCORE_AES_BACKEND STREQUAL "openssl")
        kcore_link_openssl(${target} ${ARGN})
    else()
        target_include_directories(${target} SYSTEM PRIVATE ${KCORE_BEARSSL_DIR}/inc ${KCORE_BEARSSL_DIR}/src)
    endif()
    target_include_directories(${target}
        PRIVATE
            ${CMAKE_CURRENT_SOURCE_DIR}/src
            ${KCORE_MLKEM_DIR}/src
            ${KCORE_MLKEM_DIR}
            # After mlkem-native's: kcore_mlkem_config.h resolves "src/sys.h" through this list.
            ${KCORE_MLDSA_DIR}/src
            ${KCORE_MLDSA_DIR}
        PUBLIC
            $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
            $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
    set_target_properties(${target} PROPERTIES
        C_VISIBILITY_PRESET hidden
        POSITION_INDEPENDENT_CODE ON)
    # Skipped on Windows: the MinGW/zig link provides no __stack_chk_fail.
    if(CMAKE_SYSTEM_NAME MATCHES "^(Linux|Android|Darwin)$")
        target_compile_options(${target} PRIVATE -fstack-protector-strong)
        target_compile_definitions(${target} PRIVATE $<$<NOT:$<CONFIG:Debug>>:_FORTIFY_SOURCE=2>)
    endif()
endfunction()

# --- libraries ---------------------------------------------------------------------------------
# The sources compile once per library: on Windows KCORE_API differs (dllexport vs nothing).
add_library(kcore SHARED ${KCORE_SOURCES})
add_library(KnishIO::kcore ALIAS kcore)
kcore_configure(kcore)
target_compile_definitions(kcore PRIVATE KCORE_BUILDING)
set_target_properties(kcore PROPERTIES
    OUTPUT_NAME kcore
    EXPORT_NAME kcore
    VERSION ${PROJECT_VERSION})
if(NOT ANDROID)
    # APKs require an unversioned libkcore.so.
    set_target_properties(kcore PROPERTIES SOVERSION 1)
endif()
if(APPLE)
    # CMake defaults the Mach-O compatibility version to SOVERSION (1.0.0), which would exceed the
    # current version (0.x) and make dyld refuse the library. Each release is compatible with
    # clients linked against it or any earlier release.
    set_target_properties(kcore PROPERTIES
        MACHO_COMPATIBILITY_VERSION ${PROJECT_VERSION}
        MACHO_CURRENT_VERSION ${PROJECT_VERSION})
endif()
if(WIN32)
    set_target_properties(kcore PROPERTIES PREFIX "" IMPORT_PREFIX "")
endif()
if(APPLE)
    target_link_options(kcore PRIVATE LINKER:-exported_symbols_list,${CMAKE_CURRENT_SOURCE_DIR}/src/kcore.exp)
    set_target_properties(kcore PROPERTIES LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/kcore.exp)
elseif(NOT WIN32)
    target_link_options(kcore PRIVATE LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/kcore.map)
    set_target_properties(kcore PROPERTIES LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/kcore.map)
endif()
if(ANDROID)
    target_link_options(kcore PRIVATE LINKER:-z,max-page-size=16384)
endif()

add_library(kcore-static STATIC ${KCORE_SOURCES})
add_library(KnishIO::kcore-static ALIAS kcore-static)
kcore_configure(kcore-static)
target_compile_definitions(kcore-static PUBLIC KCORE_STATIC)
if(WIN32)
    set_target_properties(kcore-static PROPERTIES OUTPUT_NAME kcore_static)
else()
    set_target_properties(kcore-static PROPERTIES OUTPUT_NAME kcore)
endif()
set_target_properties(kcore-static PROPERTIES EXPORT_NAME kcore-static)

# --- install and packaging ---------------------------------------------------------------------
install(TARGETS kcore kcore-static
    EXPORT KnishIOCryptoCoreTargets
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR})
install(FILES include/kcore.h include/kcore.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
install(EXPORT KnishIOCryptoCoreTargets
    FILE KnishIOCryptoCoreTargets.cmake
    NAMESPACE KnishIO::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/KnishIOCryptoCore)

configure_package_config_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/KnishIOCryptoCoreConfig.cmake.in
    KnishIOCryptoCoreConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/KnishIOCryptoCore)
write_basic_package_version_file(
    KnishIOCryptoCoreConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion)
install(FILES
    ${CMAKE_CURRENT_BINARY_DIR}/KnishIOCryptoCoreConfig.cmake
    ${CMAKE_CURRENT_BINARY_DIR}/KnishIOCryptoCoreConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/KnishIOCryptoCore)

# prefix is derived from the .pc file's own location (${pcfiledir}), so the installed package
# works wherever it is extracted. Both paths are rooted at the build directory because "/" is
# not a full path on a Windows host.
file(RELATIVE_PATH KCORE_PC_RELPREFIX
    "${CMAKE_BINARY_DIR}/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "${CMAKE_BINARY_DIR}")
string(REGEX REPLACE "/$" "" KCORE_PC_RELPREFIX "${KCORE_PC_RELPREFIX}")
configure_file(${CMAKE_CURRENT_SOURCE_DIR}/knishio-crypto-core.pc.in knishio-crypto-core.pc @ONLY)
install(FILES ${CMAKE_CURRENT_BINARY_DIR}/knishio-crypto-core.pc
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)

# --- tests -------------------------------------------------------------------------------------
if(KCORE_BUILD_TESTS)
    find_package(Python3 COMPONENTS Interpreter REQUIRED)
    set(KCORE_VECTORS ${CMAKE_BINARY_DIR}/vectors/differential.json)
    set(KCORE_FIXTURE ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/cross-platform-test-vectors.json)
    set(KCORE_ACVP_FIXTURE ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/acvp-kcore-vectors.json)
    set(KCORE_WYCHEPROOF_FIXTURE ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/wycheproof-kcore.json)
    set(KCORE_LMS_FIXTURE ${CMAKE_CURRENT_SOURCE_DIR}/tests/fixtures/lms-kcore-vectors.json)
    add_custom_command(
        OUTPUT ${KCORE_VECTORS}
        COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tests/gen_vectors.py
                ${KCORE_FIXTURE} ${KCORE_ACVP_FIXTURE} ${KCORE_WYCHEPROOF_FIXTURE} ${KCORE_LMS_FIXTURE}
                ${CMAKE_BINARY_DIR}/vectors
        DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/gen_vectors.py ${KCORE_FIXTURE} ${KCORE_ACVP_FIXTURE}
                ${KCORE_WYCHEPROOF_FIXTURE} ${KCORE_LMS_FIXTURE}
        COMMENT "Generating kcore selftest vectors"
        VERBATIM)
    add_custom_target(kcore_vectors ALL DEPENDS ${KCORE_VECTORS})

    # P-384 exists only where OpenSSL provides it; the BearSSL build's selftest expects -1.
    if(KCORE_AES_BACKEND STREQUAL "openssl")
        set(KCORE_TEST_P384 KCORE_HAVE_P384=1)
    else()
        set(KCORE_TEST_P384 "")
    endif()

    add_executable(kcore_selftest tests/kcore_selftest.c)
    target_link_libraries(kcore_selftest PRIVATE kcore-static)
    target_include_directories(kcore_selftest PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_definitions(kcore_selftest PRIVATE ${KCORE_TEST_P384})

    # Test-hooks build (docs/API-SPEC.md section 8.8): the same sources with KCORE_TEST_HOOKS=1, so
    # the selftest can inject seeds, coins, rnd and IVs into the 0.5.0 calls and pin their outputs.
    # Never installed or packaged (scripts/build-dist.sh copies only kcore_selftest*/kcore_loadtest).
    file(READ ${CMAKE_CURRENT_SOURCE_DIR}/scripts/exports.txt KCORE_EXPORTS_TEXT)
    file(WRITE ${CMAKE_BINARY_DIR}/exports-testhooks.txt "${KCORE_EXPORTS_TEXT}kcore_test_inject\n")
    add_library(kcore-testhooks STATIC ${KCORE_SOURCES})
    kcore_configure(kcore-testhooks ${CMAKE_BINARY_DIR}/exports-testhooks.txt)
    target_compile_definitions(kcore-testhooks PRIVATE KCORE_TEST_HOOKS=1 PUBLIC KCORE_STATIC)
    add_executable(kcore_selftest_hooks tests/kcore_selftest.c)
    target_compile_definitions(kcore_selftest_hooks PRIVATE KCORE_TEST_HOOKS=1 ${KCORE_TEST_P384})
    target_link_libraries(kcore_selftest_hooks PRIVATE kcore-testhooks)
    target_include_directories(kcore_selftest_hooks PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)

    enable_testing()
    add_test(NAME selftest COMMAND kcore_selftest ${KCORE_VECTORS})
    set_tests_properties(selftest PROPERTIES PASS_REGULAR_EXPRESSION "SELFTEST ok [0-9]+\n")
    add_test(NAME selftest_hooks COMMAND kcore_selftest_hooks ${KCORE_VECTORS})
    set_tests_properties(selftest_hooks PROPERTIES PASS_REGULAR_EXPRESSION "SELFTEST ok [0-9]+ hooks [1-9][0-9]*\n")

    if(KCORE_NATIVE AND KCORE_HAS_X86_64)
        # Proof build: the same code with the AVX2 capability forced off (portable fallback).
        add_library(kcore-noavx2 STATIC ${KCORE_SOURCES})
        kcore_configure(kcore-noavx2)
        target_compile_definitions(kcore-noavx2 PRIVATE KCORE_FORCE_NO_AVX2 PUBLIC KCORE_STATIC)
        add_executable(kcore_selftest_noavx2 tests/kcore_selftest.c)
        target_compile_definitions(kcore_selftest_noavx2 PRIVATE ${KCORE_TEST_P384})
        target_link_libraries(kcore_selftest_noavx2 PRIVATE kcore-noavx2)
        target_include_directories(kcore_selftest_noavx2 PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
        add_test(NAME selftest_noavx2 COMMAND kcore_selftest_noavx2 ${KCORE_VECTORS})
        set_tests_properties(selftest_noavx2 PROPERTIES PASS_REGULAR_EXPRESSION "SELFTEST ok")
    endif()

    if(KCORE_BUILD_LOADTEST)
        add_executable(kcore_loadtest tests/kcore_loadtest.c)
        target_link_libraries(kcore_loadtest PRIVATE ${CMAKE_DL_LIBS})
        add_dependencies(kcore_loadtest kcore)
        add_test(NAME loadtest COMMAND kcore_loadtest $<TARGET_FILE:kcore>)
        set_tests_properties(loadtest PROPERTIES PASS_REGULAR_EXPRESSION "LOADTEST ok")
    endif()

    if(NOT WIN32)
        if(APPLE)
            set(KCORE_EXPORT_KIND macho)
        else()
            set(KCORE_EXPORT_KIND elf)
        endif()
        add_test(NAME exports
            COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-exports.sh $<TARGET_FILE:kcore> ${KCORE_EXPORT_KIND})
        set_tests_properties(exports PROPERTIES PASS_REGULAR_EXPRESSION "EXPORTS ok")
    endif()

    # The C lane of the cross-binding matrix (docs/API-SPEC.md section 7) and the C quick start.
    # Built, never packaged (scripts/build-dist.sh copies only kcore_selftest*/kcore_loadtest).
    add_executable(kcore_cli tests/kcore_cli.c)
    target_link_libraries(kcore_cli PRIVATE kcore-static)
    add_executable(kcore_quickstart examples/quickstart.c)
    target_link_libraries(kcore_quickstart PRIVATE kcore-static)
    add_test(NAME quickstart_c COMMAND kcore_quickstart)
    set_tests_properties(quickstart_c PROPERTIES PASS_REGULAR_EXPRESSION "^ok\n$")

    if(KCORE_AES_BACKEND STREQUAL "openssl")
        add_executable(kcore_hybrid_p384_mlkem1024 examples/hybrid_p384_mlkem1024.c)
        target_link_libraries(kcore_hybrid_p384_mlkem1024 PRIVATE kcore-static)
        add_test(NAME hybrid_p384_mlkem1024 COMMAND kcore_hybrid_p384_mlkem1024)
        set_tests_properties(hybrid_p384_mlkem1024 PROPERTIES PASS_REGULAR_EXPRESSION "^ok\n$")
    endif()

    # kcore.hpp (header-only C++17): its tests, the C++ matrix lane and the C++ quick start. Only in
    # host builds: the cross toolchains (cmake/toolchains/zig-*.cmake, the NDK) configure C alone,
    # and a release package never carries these programs.
    if(NOT CMAKE_CROSSCOMPILING)
        enable_language(CXX)
        foreach(t kcore_hpp_test:tests/kcore_hpp_test.cpp kcore_cli_cpp:tests/kcore_cli.cpp
                  kcore_quickstart_cpp:examples/quickstart.cpp)
            string(REPLACE ":" ";" pair ${t})
            list(GET pair 0 name)
            list(GET pair 1 src)
            add_executable(${name} ${src})
            target_compile_features(${name} PRIVATE cxx_std_17)
            set_target_properties(${name} PROPERTIES CXX_EXTENSIONS OFF)
            target_link_libraries(${name} PRIVATE kcore-static)
        endforeach()
        if(KCORE_NATIVE)
            target_compile_definitions(kcore_hpp_test PRIVATE [[KCORE_EXPECT_BUILD="native"]])
        else()
            target_compile_definitions(kcore_hpp_test PRIVATE [[KCORE_EXPECT_BUILD="portable"]])
        endif()
        add_test(NAME hpp_test COMMAND kcore_hpp_test)
        set_tests_properties(hpp_test PROPERTIES PASS_REGULAR_EXPRESSION "HPPTEST ok [0-9]+\n")
        add_test(NAME quickstart_cpp COMMAND kcore_quickstart_cpp)
        set_tests_properties(quickstart_cpp PROPERTIES PASS_REGULAR_EXPRESSION "^ok\n$")
    endif()
endif()

if(KCORE_BUILD_BENCH)
    add_executable(kcore_bench tests/kcore_bench.c)
    target_link_libraries(kcore_bench PRIVATE kcore-static)
    if(KCORE_BUILD_TESTS)
        add_test(NAME bench_smoke COMMAND kcore_bench --iters 10 --json)
        set_tests_properties(bench_smoke PROPERTIES PASS_REGULAR_EXPRESSION "\"mlkem1024_seal_1KiB\"")
    endif()
endif()

# --- lint --------------------------------------------------------------------------------------
# clang-tidy over the first-party sources (vendored mlkem-native excluded) against .clang-tidy.
# Read-only (no --fix). Run: cmake --build build --target lint
find_program(CLANG_TIDY_EXE NAMES clang-tidy HINTS /opt/homebrew/opt/llvm/bin)
if(CLANG_TIDY_EXE)
    set(KCORE_LINT_SOURCES src/kcore.c src/backend_native.c src/kcore_random.c src/lms_verify.c)
    if(KCORE_AES_BACKEND STREQUAL "openssl")
        list(APPEND KCORE_LINT_SOURCES src/aes_gcm_openssl.c src/evp_extra.c src/backend_native_evp.c)
    else()
        list(APPEND KCORE_LINT_SOURCES src/aes_gcm_bearssl.c src/backend_native_bearssl_extra.c)
    endif()
    if(KCORE_BUILD_TESTS)
        list(APPEND KCORE_LINT_SOURCES tests/kcore_selftest.c tests/kcore_cli.c examples/quickstart.c)
        if(KCORE_AES_BACKEND STREQUAL "openssl")
            list(APPEND KCORE_LINT_SOURCES examples/hybrid_p384_mlkem1024.c)
        endif()
        if(KCORE_BUILD_LOADTEST)
            list(APPEND KCORE_LINT_SOURCES tests/kcore_loadtest.c)
        endif()
        if(NOT CMAKE_CROSSCOMPILING)
            list(APPEND KCORE_LINT_SOURCES tests/kcore_hpp_test.cpp tests/kcore_cli.cpp examples/quickstart.cpp)
        endif()
    endif()
    if(KCORE_BUILD_BENCH)
        list(APPEND KCORE_LINT_SOURCES tests/kcore_bench.c)
    endif()
    list(TRANSFORM KCORE_LINT_SOURCES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
    # macOS: Apple clang's implicit SDK sysroot differs from Homebrew LLVM clang-tidy's.
    set(KCORE_TIDY_EXTRA "")
    if(APPLE)
        execute_process(COMMAND xcrun --show-sdk-path
            OUTPUT_VARIABLE KCORE_MACOS_SDK OUTPUT_STRIP_TRAILING_WHITESPACE)
        set(KCORE_TIDY_EXTRA --extra-arg=-isysroot${KCORE_MACOS_SDK})
    endif()
    add_custom_target(lint
        COMMAND ${CLANG_TIDY_EXE} ${KCORE_TIDY_EXTRA} -p ${CMAKE_BINARY_DIR} ${KCORE_LINT_SOURCES}
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
        COMMENT "Running clang-tidy static analysis (lint gate)"
        VERBATIM)
else()
    message(STATUS "clang-tidy: NOT found; lint target unavailable")
endif()
