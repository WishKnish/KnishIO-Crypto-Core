# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
# KCORE_BACKEND=openssl-fips: libkcore-fips, the kcore C ABI with every operation performed by the
# OpenSSL FIPS Provider (src/backend_ossl.c). Included by CMakeLists.txt, which stops after it.
# Linux only; docs/FIPS-BACKEND.md describes provisioning and use.
#
#   KCORE_OPENSSL_ROOT     <prefix>/libcrypto from scripts/build-openssl-fips.sh: include/openssl and
#                          lib/libcrypto.a (OpenSSL 3.5.x, static, -fPIC), linked in with its symbols
#                          hidden.
#   KCORE_FIPS_MODULE_DIR  Default directory of fips.so, KCORE_FIPS_CONF default configuration; both
#                          are compiled in and overridden at run time by the environment variables
#                          of the same names.
#   KCORE_FIPS_TEST_HOOKS  Test-only variant libkcore-fips-testhooks: caller coins and rnd reach the
#                          module (non-approved), kcore_fips_mode() is 2. Never installed.

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
    message(FATAL_ERROR "KCORE_BACKEND=openssl-fips is Linux only")
endif()

set(KCORE_OPENSSL_ROOT "" CACHE PATH "OpenSSL 3.5.x prefix with include/ and a static -fPIC lib/libcrypto.a")
set(KCORE_FIPS_MODULE_DIR "/opt/knishio-openssl-fips/module/lib/ossl-modules" CACHE STRING
    "Default directory of the FIPS provider (fips.so); environment KCORE_FIPS_MODULE_DIR overrides it")
set(KCORE_FIPS_CONF "/opt/knishio-openssl-fips/module/ssl/kcore-fips.cnf" CACHE STRING
    "Default OpenSSL configuration that loads the FIPS provider; environment KCORE_FIPS_CONF overrides it")
option(KCORE_FIPS_TEST_HOOKS "Test-only: caller coins and rnd reach the module (not approved)" OFF)

set(KCORE_LIBCRYPTO "${KCORE_OPENSSL_ROOT}/lib/libcrypto.a")
set(KCORE_OPENSSLV "${KCORE_OPENSSL_ROOT}/include/openssl/opensslv.h")
if(NOT EXISTS "${KCORE_LIBCRYPTO}" OR NOT EXISTS "${KCORE_OPENSSLV}")
    message(FATAL_ERROR "KCORE_OPENSSL_ROOT='${KCORE_OPENSSL_ROOT}' has no lib/libcrypto.a and include/openssl: "
        "run scripts/build-openssl-fips.sh <prefix> and pass -DKCORE_OPENSSL_ROOT=<prefix>/libcrypto")
endif()
file(STRINGS "${KCORE_OPENSSLV}" KCORE_OPENSSL_VERSION_LINE REGEX "^# *define +OPENSSL_VERSION_STR +\"")
string(REGEX MATCH "\"([0-9.]+)\"" _ "${KCORE_OPENSSL_VERSION_LINE}")
set(KCORE_OPENSSL_VERSION "${CMAKE_MATCH_1}")
if(NOT KCORE_OPENSSL_VERSION MATCHES "^3\\.5\\.")
    message(FATAL_ERROR "libcrypto in KCORE_OPENSSL_ROOT is '${KCORE_OPENSSL_VERSION}', expected 3.5.x")
endif()
message(STATUS "kcore backend: openssl-fips (libcrypto ${KCORE_OPENSSL_VERSION}, module ${KCORE_FIPS_MODULE_DIR})")

# The module version the library accepts at run time: fips/openssl.pin OPENSSL_MODULE_VERSION.
file(STRINGS "${CMAKE_CURRENT_SOURCE_DIR}/fips/openssl.pin" KCORE_PIN_LINE REGEX "^OPENSSL_MODULE_VERSION=")
string(REGEX REPLACE "^OPENSSL_MODULE_VERSION=([0-9.]+)$" "\\1" KCORE_FIPS_MODULE_VERSION "${KCORE_PIN_LINE}")
if(NOT KCORE_FIPS_MODULE_VERSION MATCHES "^[0-9]+\\.[0-9]+\\.[0-9]+$")
    message(FATAL_ERROR "fips/openssl.pin: cannot read OPENSSL_MODULE_VERSION ('${KCORE_PIN_LINE}')")
endif()

find_package(Threads REQUIRED)

if(KCORE_FIPS_TEST_HOOKS)
    set(KCORE_FIPS_OUTPUT kcore-fips-testhooks)
else()
    set(KCORE_FIPS_OUTPUT kcore-fips)
endif()

add_library(kcore-fips SHARED src/kcore.c src/backend_ossl.c src/evp_extra.c src/lms_verify.c)
add_library(KnishIO::kcore-fips ALIAS kcore-fips)
target_compile_definitions(kcore-fips PRIVATE
    KCORE_BUILDING
    "KCORE_FIPS_DEFAULT_CONF=\"${KCORE_FIPS_CONF}\""
    "KCORE_FIPS_DEFAULT_MODULE_DIR=\"${KCORE_FIPS_MODULE_DIR}\""
    "KCORE_FIPS_MODULE_VERSION=\"${KCORE_FIPS_MODULE_VERSION}\""
    KCORE_FIPS_TEST_HOOKS=$<BOOL:${KCORE_FIPS_TEST_HOOKS}>
    $<$<NOT:$<CONFIG:Debug>>:_FORTIFY_SOURCE=2>)
target_include_directories(kcore-fips
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>)
# SYSTEM: OpenSSL's headers are not ours to lint (.clang-tidy's header filter matches any */include/).
target_include_directories(kcore-fips SYSTEM PRIVATE ${KCORE_OPENSSL_ROOT}/include)
target_compile_options(kcore-fips PRIVATE -fstack-protector-strong)
set_target_properties(kcore-fips PROPERTIES
    C_VISIBILITY_PRESET hidden
    POSITION_INDEPENDENT_CODE ON
    OUTPUT_NAME ${KCORE_FIPS_OUTPUT}
    EXPORT_NAME kcore-fips
    VERSION ${PROJECT_VERSION}
    SOVERSION 1
    LINK_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/src/kcore.map)
# libcrypto.a stays private: --exclude-libs hides its symbols, the version script exports only the
# kcore ABI, -z nodelete keeps the code mapped after dlclose (libcrypto keeps thread-local state),
# and --no-undefined proves nothing is left for the host process to supply.
target_link_libraries(kcore-fips PRIVATE "${KCORE_LIBCRYPTO}" Threads::Threads ${CMAKE_DL_LIBS})
target_link_options(kcore-fips PRIVATE
    LINKER:--version-script=${CMAKE_CURRENT_SOURCE_DIR}/src/kcore.map
    LINKER:--exclude-libs,ALL
    LINKER:-z,nodelete
    LINKER:--no-undefined)

if(NOT KCORE_FIPS_TEST_HOOKS)
    install(TARGETS kcore-fips
        EXPORT KnishIOCryptoCoreFipsTargets
        LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR})
    install(FILES include/kcore.h include/kcore.hpp DESTINATION ${CMAKE_INSTALL_INCLUDEDIR})
    install(EXPORT KnishIOCryptoCoreFipsTargets
        FILE KnishIOCryptoCoreFipsTargets.cmake
        NAMESPACE KnishIO::
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/KnishIOCryptoCoreFips)
    configure_package_config_file(
        ${CMAKE_CURRENT_SOURCE_DIR}/cmake/KnishIOCryptoCoreFipsConfig.cmake.in
        KnishIOCryptoCoreFipsConfig.cmake
        INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/KnishIOCryptoCoreFips)
    write_basic_package_version_file(
        KnishIOCryptoCoreFipsConfigVersion.cmake
        VERSION ${PROJECT_VERSION}
        COMPATIBILITY SameMajorVersion)
    install(FILES
        ${CMAKE_CURRENT_BINARY_DIR}/KnishIOCryptoCoreFipsConfig.cmake
        ${CMAKE_CURRENT_BINARY_DIR}/KnishIOCryptoCoreFipsConfigVersion.cmake
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/KnishIOCryptoCoreFips)
    file(RELATIVE_PATH KCORE_PC_RELPREFIX
        "${CMAKE_BINARY_DIR}/${CMAKE_INSTALL_LIBDIR}/pkgconfig" "${CMAKE_BINARY_DIR}")
    string(REGEX REPLACE "/$" "" KCORE_PC_RELPREFIX "${KCORE_PC_RELPREFIX}")
    configure_file(${CMAKE_CURRENT_SOURCE_DIR}/knishio-crypto-core-fips.pc.in knishio-crypto-core-fips.pc @ONLY)
    install(FILES ${CMAKE_CURRENT_BINARY_DIR}/knishio-crypto-core-fips.pc
        DESTINATION ${CMAKE_INSTALL_LIBDIR}/pkgconfig)
endif()

# --- tests -------------------------------------------------------------------------------------
# The selftest runs every vector against libkcore-fips. The shipped build pins how many cases it
# skips (those that fix an output of caller randomness); the test-hooks build skips none.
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

    add_executable(kcore_selftest tests/kcore_selftest.c)
    target_link_libraries(kcore_selftest PRIVATE kcore-fips)
    target_include_directories(kcore_selftest PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/src)
    target_compile_definitions(kcore_selftest PRIVATE KCORE_HAVE_P384=1)
    add_executable(kcore_loadtest tests/kcore_loadtest.c)
    target_link_libraries(kcore_loadtest PRIVATE ${CMAKE_DL_LIBS})
    add_dependencies(kcore_loadtest kcore-fips)
    add_executable(kcore_fips_check tests/kcore_fips_check.c)
    target_link_libraries(kcore_fips_check PRIVATE kcore-fips Threads::Threads)

    enable_testing()
    # 4438 cases since 0.5.0 (CAVP AES-GCM, Wycheproof, SDK envelopes added) and 5512 since 0.6.0
    # (Wycheproof HMAC-SHA-384, HKDF-SHA-384 and P-384 ECDH, the LMS vectors); the skip count is
    # unchanged because none of the new cases pins an output of caller randomness. The 0.5.0 lines
    # were measured on 2026-12-07 (Ubuntu 24.04 arm64), the 0.6.0 lines on 2026-12-09 (Debian trixie
    # arm64), both with the OpenSSL FIPS Provider 3.5.9.
    if(KCORE_FIPS_TEST_HOOKS)
        set(KCORE_FIPS_SELFTEST "SELFTEST ok 5512 mode 2 skipped 0\n")
    else()
        set(KCORE_FIPS_SELFTEST "SELFTEST ok 5512 mode 1 skipped 65\n")
    endif()
    add_test(NAME selftest COMMAND kcore_selftest ${KCORE_VECTORS})
    set_tests_properties(selftest PROPERTIES PASS_REGULAR_EXPRESSION "${KCORE_FIPS_SELFTEST}")
    add_test(NAME loadtest COMMAND kcore_loadtest $<TARGET_FILE:kcore-fips>)
    set_tests_properties(loadtest PROPERTIES PASS_REGULAR_EXPRESSION "LOADTEST ok")
    add_test(NAME exports
        COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-exports.sh $<TARGET_FILE:kcore-fips> elf)
    set_tests_properties(exports PROPERTIES PASS_REGULAR_EXPRESSION "EXPORTS ok")
    add_test(NAME fips_threads COMMAND kcore_fips_check threads)
    set_tests_properties(fips_threads PROPERTIES PASS_REGULAR_EXPRESSION "FIPSCHECK threads ok")
    add_test(NAME fips_isolation_python
        COMMAND Python3::Interpreter ${CMAKE_CURRENT_SOURCE_DIR}/tests/fips_isolation.py $<TARGET_FILE:kcore-fips>)
    set_tests_properties(fips_isolation_python PROPERTIES PASS_REGULAR_EXPRESSION "ISOLATION ok")
    if(NOT KCORE_FIPS_TEST_HOOKS)
        add_test(NAME fips_fork COMMAND kcore_fips_check fork)
        set_tests_properties(fips_fork PROPERTIES PASS_REGULAR_EXPRESSION "FIPSCHECK fork ok")
        # <module dir>/../.. is the module prefix scripts/build-openssl-fips.sh installed.
        get_filename_component(KCORE_FIPS_MODULE_PREFIX "${KCORE_FIPS_MODULE_DIR}/../.." ABSOLUTE)
        add_test(NAME fips_build
            COMMAND bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/check-fips-build.sh
                    $<TARGET_FILE:kcore-fips> $<TARGET_FILE:kcore_fips_check> ${KCORE_FIPS_MODULE_PREFIX})
        set_tests_properties(fips_build PROPERTIES FAIL_REGULAR_EXPRESSION "FAIL")
    endif()
    # A Node stand-in: a host executable that carries and exports another libcrypto (static), given
    # as KCORE_ISOLATION_HOST_LIBCRYPTO (e.g. Ubuntu's /usr/lib/x86_64-linux-gnu/libcrypto.a).
    set(KCORE_ISOLATION_HOST_LIBCRYPTO "" CACHE FILEPATH "Static libcrypto.a for the Node-like isolation host test")
    if(KCORE_ISOLATION_HOST_LIBCRYPTO)
        add_executable(kcore_isolation_host tests/kcore_isolation_host.c)
        target_link_libraries(kcore_isolation_host PRIVATE
            "$<LINK_LIBRARY:WHOLE_ARCHIVE,${KCORE_ISOLATION_HOST_LIBCRYPTO}>" Threads::Threads ${CMAKE_DL_LIBS})
        set_target_properties(kcore_isolation_host PROPERTIES ENABLE_EXPORTS ON)
        add_dependencies(kcore_isolation_host kcore-fips)
        add_test(NAME fips_isolation_host COMMAND kcore_isolation_host $<TARGET_FILE:kcore-fips>)
        set_tests_properties(fips_isolation_host PROPERTIES PASS_REGULAR_EXPRESSION "ISOLATION ok")
    endif()
endif()

# --- lint --------------------------------------------------------------------------------------
find_program(CLANG_TIDY_EXE NAMES clang-tidy)
if(CLANG_TIDY_EXE)
    set(KCORE_LINT_SOURCES src/kcore.c src/backend_ossl.c src/evp_extra.c src/lms_verify.c)
    if(KCORE_BUILD_TESTS)
        list(APPEND KCORE_LINT_SOURCES tests/kcore_selftest.c tests/kcore_loadtest.c tests/kcore_fips_check.c)
    endif()
    list(TRANSFORM KCORE_LINT_SOURCES PREPEND "${CMAKE_CURRENT_SOURCE_DIR}/")
    add_custom_target(lint
        COMMAND ${CLANG_TIDY_EXE} -p ${CMAKE_BINARY_DIR} ${KCORE_LINT_SOURCES}
        WORKING_DIRECTORY ${CMAKE_CURRENT_SOURCE_DIR}
        COMMENT "Running clang-tidy static analysis (lint gate)"
        VERBATIM)
endif()
