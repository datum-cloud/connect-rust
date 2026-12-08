# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Builds main.c against an unpacked release archive, the way a C user
# would: once against the shared library and once against the static one.
#
#   cmake -S . -B build -DSDK_ROOT=<unpacked archive>
#   cmake --build build && ctest --test-dir build
#
# SDK_ROOT     The unpacked archive: it holds include/ and lib/.
# SDK_VERSION  Optional. The version the library must report.
#
# Everything else comes from the archive, as it would for a user. The
# static library is linked with the system libraries listed in
# lib/datum_connect-static-libs.txt, one line of linker arguments.

cmake_minimum_required(VERSION 3.16)
project(archive_consumer C)
enable_testing()

if(NOT SDK_ROOT)
  message(FATAL_ERROR "Set SDK_ROOT to an unpacked libdatum_connect archive")
endif()

set(static_libs_file "${SDK_ROOT}/lib/datum_connect-static-libs.txt")
if(NOT EXISTS "${static_libs_file}")
  message(FATAL_ERROR "The archive has no ${static_libs_file}: the system libraries the static library needs")
endif()
file(STRINGS "${static_libs_file}" static_libs_line LIMIT_COUNT 1)
if(static_libs_line STREQUAL "")
  message(FATAL_ERROR "${static_libs_file} is empty")
endif()
# One list item per library, keeping "-framework <name>" together.
string(REGEX MATCHALL "-framework +[^ ]+|[^ ]+" static_libs "${static_libs_line}")

if(WIN32)
  set(shared_lib "${SDK_ROOT}/lib/datum_connect.dll.lib")
  set(static_lib "${SDK_ROOT}/lib/datum_connect.lib")
else()
  set(shared_lib "${SDK_ROOT}/lib/libdatum_connect${CMAKE_SHARED_LIBRARY_SUFFIX}")
  set(static_lib "${SDK_ROOT}/lib/libdatum_connect.a")
endif()

foreach(variant shared static)
  set(target "archive_consumer_${variant}")
  add_executable(${target} main.c)
  set_target_properties(${target} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
  target_include_directories(${target} PRIVATE "${SDK_ROOT}/include")
  if(SDK_VERSION)
    target_compile_definitions(${target} PRIVATE "EXPECTED_SDK_VERSION=\"${SDK_VERSION}\"")
  endif()
  target_link_libraries(${target} PRIVATE "${${variant}_lib}")
  add_test(NAME "archive_${variant}" COMMAND ${target})
endforeach()

foreach(lib IN LISTS static_libs)
  if(MSVC AND lib MATCHES "^/")
    # A linker option such as /defaultlib:msvcrt, not a library.
    target_link_options(archive_consumer_static PRIVATE "${lib}")
  else()
    target_link_libraries(archive_consumer_static PRIVATE "${lib}")
  endif()
endforeach()
