# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
# KCORE_AES_BACKEND=openssl (the default build on native targets): AES-256-GCM from a trimmed static
# OpenSSL 3.5 libcrypto (src/aes_gcm_openssl.c), linked into libkcore privately with its symbols
# kept out of libkcore's exports. Included by CMakeLists.txt.
#
#   KCORE_OPENSSL_ROOT  <prefix> from scripts/build-openssl-default.sh <target> <prefix>: include/openssl
#                       and lib/libcrypto.a (OpenSSL 3.5.x, static, PIC, hidden visibility).
#
# Defines KCORE_LIBCRYPTO, KCORE_OPENSSL_VERSION and kcore_link_openssl(<target>).

set(KCORE_OPENSSL_ROOT "" CACHE PATH
    "OpenSSL 3.5.x prefix with include/ and a static lib/libcrypto.a (scripts/build-openssl-default.sh)")

set(KCORE_LIBCRYPTO "${KCORE_OPENSSL_ROOT}/lib/libcrypto.a")
set(KCORE_OPENSSLV "${KCORE_OPENSSL_ROOT}/include/openssl/opensslv.h")
if(NOT KCORE_OPENSSL_ROOT OR NOT EXISTS "${KCORE_LIBCRYPTO}" OR NOT EXISTS "${KCORE_OPENSSLV}")
    message(FATAL_ERROR "KCORE_AES_BACKEND=openssl needs -DKCORE_OPENSSL_ROOT=<prefix> with lib/libcrypto.a and "
        "include/openssl (got '${KCORE_OPENSSL_ROOT}'): run scripts/build-openssl-default.sh <target> <prefix>, "
        "or configure with -DKCORE_AES_BACKEND=bearssl")
endif()
file(STRINGS "${KCORE_OPENSSLV}" KCORE_OPENSSL_VERSION_LINE REGEX "^# *define +OPENSSL_VERSION_STR +\"")
string(REGEX MATCH "\"([0-9.]+)\"" _ "${KCORE_OPENSSL_VERSION_LINE}")
set(KCORE_OPENSSL_VERSION "${CMAKE_MATCH_1}")
if(NOT KCORE_OPENSSL_VERSION MATCHES "^3\\.5\\.")
    message(FATAL_ERROR "libcrypto in KCORE_OPENSSL_ROOT is '${KCORE_OPENSSL_VERSION}', expected 3.5.x")
endif()
message(STATUS "kcore AES-256-GCM: OpenSSL libcrypto ${KCORE_OPENSSL_VERSION} (${KCORE_LIBCRYPTO})")

if(NOT APPLE AND NOT WIN32)
    find_package(Threads REQUIRED)
endif()

# <target> compiles src/aes_gcm_openssl.c against the OpenSSL headers. Shared library: libcrypto is
# linked privately; Mach-O and ELF exports are restricted to the kcore ABI (exported-symbols list;
# version script with "local: *", which also covers libcrypto, so no --exclude-libs, which zig's
# linker driver rejects) and the PE exports are the dllexport'd kcore functions.
function(kcore_link_openssl target)  # [<exports file>]
    if(ARGC GREATER 1)
        set(_exports ${ARGV1})
    else()
        set(_exports ${CMAKE_CURRENT_SOURCE_DIR}/scripts/exports.txt)
    endif()
    # SYSTEM: OpenSSL's headers are not ours to lint.
    target_include_directories(${target} SYSTEM PRIVATE ${KCORE_OPENSSL_ROOT}/include)
    get_target_property(_type ${target} TYPE)
    if(_type STREQUAL "SHARED_LIBRARY")
        target_link_libraries(${target} PRIVATE "${KCORE_LIBCRYPTO}")
        if(APPLE)
            target_link_options(${target} PRIVATE LINKER:-dead_strip)
        elseif(WIN32)
            target_link_options(${target} PRIVATE LINKER:--gc-sections)
        else()
            target_link_libraries(${target} PRIVATE Threads::Threads)
            target_link_options(${target} PRIVATE LINKER:--gc-sections)
        endif()
    elseif(_type STREQUAL "STATIC_LIBRARY")
        if(NOT APPLE AND NOT WIN32)
            target_link_libraries(${target} INTERFACE Threads::Threads)
        endif()
        # objcopy and nm must read the target's object format: the cross builds pass llvm-objcopy and
        # llvm-nm (scripts/build-dist.sh); a native build finds the host's.
        if(APPLE)
            set(_format macho)
        elseif(WIN32)
            set(_format coff)
        else()
            set(_format elf)
        endif()
        set(_objcopy objcopy)
        if(CMAKE_OBJCOPY)
            set(_objcopy ${CMAKE_OBJCOPY})
        endif()
        set(_nm nm)
        if(CMAKE_NM)
            set(_nm ${CMAKE_NM})
        endif()
        set(_ar ar)
        if(CMAKE_AR)
            set(_ar ${CMAKE_AR})
        endif()
        # The whole compiler command: zig toolchains give "zig" plus CMAKE_C_COMPILER_ARG1
        # ("cc -target ..."), the NDK gives clang plus CMAKE_C_COMPILER_TARGET.
        set(_cc "${CMAKE_C_COMPILER}")
        if(CMAKE_C_COMPILER_ARG1)
            string(APPEND _cc " ${CMAKE_C_COMPILER_ARG1}")
        endif()
        if(CMAKE_C_COMPILER_TARGET)
            string(APPEND _cc " --target=${CMAKE_C_COMPILER_TARGET}")
        endif()
        set(_env "")
        if(APPLE AND CMAKE_OSX_DEPLOYMENT_TARGET)
            set(_env "MACOSX_DEPLOYMENT_TARGET=${CMAKE_OSX_DEPLOYMENT_TARGET}")
        endif()
        add_custom_command(TARGET ${target} POST_BUILD
            COMMAND ${CMAKE_COMMAND} -E env ${_env} bash ${CMAKE_CURRENT_SOURCE_DIR}/scripts/prelink-static.sh
                    ${_format} $<TARGET_FILE:${target}> ${KCORE_LIBCRYPTO} ${_exports} "${_cc}"
                    ${_objcopy} ${_nm} ${_ar}
            COMMENT "Folding libcrypto into $<TARGET_FILE_NAME:${target}> (only the kcore ABI stays global)"
            VERBATIM)
    endif()
endfunction()
