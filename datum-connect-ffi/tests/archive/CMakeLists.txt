# Copyright 2026 Datum Cloud, Inc.
# SPDX-License-Identifier: Apache-2.0
#
# Builds main.c against an unpacked release archive, or against the
# installed .deb or .rpm packages, the way a C user would: once against the
# shared library and once against the static one.
#
#   cmake -S . -B build -DSDK_ROOT=<unpacked archive>
#   cmake -S . -B build              # the installed packages, via pkg-config
#   cmake --build build && ctest --test-dir build
#
# SDK_ROOT     The unpacked archive: it holds include/ and lib/. Without it,
#              every input comes from pkg-config's datum_connect module.
# SDK_VERSION  Optional. The version the library must report.
#
# Everything else comes from the archive or the packages, as it would for a
# user. The static library is linked with the system libraries listed in
# the archive's lib/datum_connect-static-libs.txt, one line of linker
# arguments, or in the pkg-config file's Libs.private.

cmake_minimum_required(VERSION 3.16)
project(archive_consumer C)
enable_testing()

if(NOT SDK_ROOT)
  find_package(PkgConfig REQUIRED)
  pkg_check_modules(DATUM_CONNECT REQUIRED datum_connect)
  pkg_get_variable(sdk_libdir datum_connect libdir)
  if(NOT sdk_libdir)
    message(FATAL_ERROR "datum_connect.pc sets no libdir")
  endif()
  set(sdk_include_dirs ${DATUM_CONNECT_INCLUDE_DIRS})
  set(shared_lib ${DATUM_CONNECT_LINK_LIBRARIES})
  set(static_lib "${sdk_libdir}/libdatum_connect.a")
  # Libs.private, with the library itself left out: it is linked as the
  # .a above, so the shared library can't stand in for it.
  set(static_libs ${DATUM_CONNECT_STATIC_LIBRARIES})
  list(REMOVE_ITEM static_libs datum_connect)
  list(TRANSFORM static_libs PREPEND "-l")
  foreach(lib shared_lib static_lib)
    if(NOT EXISTS "${${lib}}")
      message(FATAL_ERROR "pkg-config's datum_connect points to a missing library: ${${lib}}")
    endif()
  endforeach()
else()
  set(sdk_include_dirs "${SDK_ROOT}/include")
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
endif()

foreach(variant shared static)
  set(target "archive_consumer_${variant}")
  add_executable(${target} main.c)
  set_target_properties(${target} PROPERTIES C_STANDARD 11 C_STANDARD_REQUIRED ON)
  if(sdk_include_dirs)
    target_include_directories(${target} PRIVATE ${sdk_include_dirs})
  endif()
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
