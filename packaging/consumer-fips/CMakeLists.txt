# SPDX-License-Identifier: GPL-3.0-or-later
# Copyright (C) 2026 WishKnish Corp.
# find_package consumer of an installed libkcore-fips package (KnishIOCryptoCoreFips), built by
# packaging/check-fips-package.sh with -DCMAKE_PREFIX_PATH=<package> -DEXPECTED_VERSION=<ver>.
# The program is the release consumer, ../consumer/main.c.
cmake_minimum_required(VERSION 3.20)
project(kcore_fips_consumer C)

find_package(KnishIOCryptoCoreFips REQUIRED)
if(NOT KnishIOCryptoCoreFips_VERSION VERSION_EQUAL EXPECTED_VERSION)
    message(FATAL_ERROR
        "KnishIOCryptoCoreFips ${KnishIOCryptoCoreFips_VERSION} found at ${KnishIOCryptoCoreFips_DIR}, expected ${EXPECTED_VERSION}")
endif()

add_executable(consumer ${CMAKE_CURRENT_SOURCE_DIR}/../consumer/main.c)
target_link_libraries(consumer PRIVATE KnishIO::kcore-fips)
