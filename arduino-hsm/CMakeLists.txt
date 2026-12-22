# SPDX-License-Identifier: MIT
#
# Host build of arduino-hsm: the portable firmware core, the OpenSSL-backed
# secure element, the Linux simulator and the GoogleTest suite.
#
# The device firmware itself is built by arduino-cli (see Makefile target
# `firmware`); this CMake project compiles the very same core sources for the
# host so that every protocol layer is unit tested.
#
#   cmake -S . -B build -DAHSM_SANITIZE=ON && cmake --build build -j
#   ctest --test-dir build --output-on-failure
cmake_minimum_required(VERSION 3.16)
project(arduino_hsm VERSION 0.1.0 LANGUAGES C CXX)

option(AHSM_WERROR "Treat warnings as errors" OFF)
option(AHSM_SANITIZE "Build with AddressSanitizer and UBSan" OFF)
option(AHSM_COVERAGE "Build with gcov instrumentation" OFF)
option(AHSM_BUILD_TESTS "Build the unit tests" ON)
set(GTEST_SOURCE_DIR "" CACHE PATH "Path to a GoogleTest source tree (optional)")

set(CMAKE_CXX_STANDARD 14)  # Arduino mbed toolchain level.
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

set(AHSM_WARNINGS -Wall -Wextra -Wpedantic -Wshadow -Wconversion -Wno-sign-conversion)
if(AHSM_WERROR)
  list(APPEND AHSM_WARNINGS -Werror)
endif()
if(AHSM_SANITIZE)
  # vptr checks need RTTI, which the core (like the firmware) is built without.
  add_compile_options(-fsanitize=address,undefined -fno-sanitize=vptr -fno-omit-frame-pointer -fno-sanitize-recover=all)
  add_link_options(-fsanitize=address,undefined -fno-sanitize=vptr)
endif()
if(AHSM_COVERAGE)
  add_compile_options(--coverage -O0)
  add_link_options(--coverage)
endif()

# --- Portable core (identical sources to the device build) -------------------
set(AHSM_CORE_DIR ${CMAKE_CURRENT_SOURCE_DIR}/firmware/arduino-hsm/src/ahsm)
file(GLOB_RECURSE AHSM_CORE_SOURCES CONFIGURE_DEPENDS ${AHSM_CORE_DIR}/*.cpp)
add_library(ahsm_core STATIC ${AHSM_CORE_SOURCES})
target_include_directories(ahsm_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/firmware/arduino-hsm/src)
# The firmware is built without exceptions and RTTI; keep the host identical.
target_compile_options(ahsm_core PRIVATE ${AHSM_WARNINGS} -fno-exceptions -fno-rtti)

# --- Host services: OpenSSL secure element, file storage, simulator ---------
find_package(OpenSSL 1.1 REQUIRED COMPONENTS Crypto)
file(GLOB AHSM_HOST_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/host/lib/*.cpp)
add_library(ahsm_host STATIC ${AHSM_HOST_SOURCES})
target_include_directories(ahsm_host PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/host/lib)
target_link_libraries(ahsm_host PUBLIC ahsm_core OpenSSL::Crypto)
target_compile_options(ahsm_host PRIVATE ${AHSM_WARNINGS})

file(GLOB AHSM_SIM_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/host/sim/*.cpp)
if(AHSM_SIM_SOURCES)
  add_executable(ahsm-sim ${AHSM_SIM_SOURCES})
  target_link_libraries(ahsm-sim PRIVATE ahsm_host)
  target_compile_options(ahsm-sim PRIVATE ${AHSM_WARNINGS})
endif()

# --- Tests --------------------------------------------------------------------
if(AHSM_BUILD_TESTS)
  enable_testing()
  find_package(GTest QUIET)
  if(NOT GTest_FOUND)
    if(GTEST_SOURCE_DIR AND EXISTS ${GTEST_SOURCE_DIR}/src/gtest-all.cc)
      message(STATUS "GoogleTest from ${GTEST_SOURCE_DIR}")
      find_package(Threads REQUIRED)
      add_library(gtest_local STATIC ${GTEST_SOURCE_DIR}/src/gtest-all.cc ${GTEST_SOURCE_DIR}/src/gtest_main.cc)
      target_include_directories(gtest_local SYSTEM PUBLIC ${GTEST_SOURCE_DIR}/include PRIVATE ${GTEST_SOURCE_DIR})
      target_link_libraries(gtest_local PUBLIC Threads::Threads)
      add_library(GTest::gtest_main ALIAS gtest_local)
    else()
      message(STATUS "GoogleTest via FetchContent")
      include(FetchContent)
      FetchContent_Declare(googletest
        URL https://github.com/google/googletest/archive/refs/tags/v1.14.0.tar.gz
        URL_HASH SHA256=8ad598c73ad796e0d8280b082cebd82a630d73e73cd3c70057938a6501bba5d7)
      set(INSTALL_GTEST OFF CACHE BOOL "" FORCE)
      FetchContent_MakeAvailable(googletest)
    endif()
  endif()

  file(GLOB AHSM_TEST_SOURCES CONFIGURE_DEPENDS ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit/*.cpp)
  add_executable(ahsm_tests ${AHSM_TEST_SOURCES})
  target_include_directories(ahsm_tests PRIVATE ${CMAKE_CURRENT_SOURCE_DIR}/tests/unit)
  target_link_libraries(ahsm_tests PRIVATE ahsm_host GTest::gtest_main)
  include(GoogleTest)
  gtest_discover_tests(ahsm_tests DISCOVERY_TIMEOUT 60)
endif()
