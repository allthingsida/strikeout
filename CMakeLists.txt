# Copyright (c) 2019-2026 Elias Bachaalany
# SPDX-License-Identifier: LicenseRef-Human-Origin-Source-1.0
#
# This file is licensed under the Human-Origin Source License v1.0.
# See LICENSE.

cmake_minimum_required(VERSION 3.27)
project(strikeout)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

# ida-cmake bootstrap (installed at $IDASDK/ida-cmake), not the SDK's src/cmake.
include($ENV{IDASDK}/ida-cmake/bootstrap.cmake)
find_package(idasdk REQUIRED)

# Resolve libidacpp: prefer the local monorepo sibling (../libidacpp) for
# development; fall back to FetchContent for CI / out-of-tree builds.
if(EXISTS "${CMAKE_CURRENT_SOURCE_DIR}/../libidacpp/CMakeLists.txt")
    message(STATUS "strikeout: using local libidacpp sibling (../libidacpp)")
    add_subdirectory(${CMAKE_CURRENT_SOURCE_DIR}/../libidacpp ${CMAKE_CURRENT_BINARY_DIR}/libidacpp)
else()
    message(STATUS "strikeout: fetching libidacpp from github.com/allthingsida/libidacpp")
    include(FetchContent)
    FetchContent_Declare(
        libidacpp
        GIT_REPOSITORY https://github.com/allthingsida/libidacpp.git
        GIT_TAG main
    )
    FetchContent_MakeAvailable(libidacpp)
endif()

# Add plugin
ida_add_plugin(strikeout
    SOURCES
        plugin.cpp
        plugin.h
        pch.h
        stmt_patch.hpp
    METADATA_JSON
        ida-plugin.json
    DEBUG_ARGS
        "-t" "-z10000"
)

target_link_libraries(strikeout PRIVATE libidacpp::libidacpp)

option(STRIKEOUT_USE_PCH "Use precompiled headers for faster builds" ON)

if(STRIKEOUT_USE_PCH)
    target_precompile_headers(strikeout PRIVATE
        "$<$<COMPILE_LANGUAGE:CXX>:${CMAKE_CURRENT_SOURCE_DIR}/pch.h>"
    )
endif()
