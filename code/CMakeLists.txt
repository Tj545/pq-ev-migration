# Adaptive PQC Migration Framework — Thejas Rao (NITK)
# v1: production-hardened build (see trans.md entry 007).
#
#   cmake -S . -B build && cmake --build build -j
#   cmake -S . -B build-asan -DSANITIZE=ON && cmake --build build-asan -j
#   cmake -S . -B build-arm  -DCMAKE_TOOLCHAIN_FILE=toolchain-aarch64.cmake
#
cmake_minimum_required(VERSION 3.16)
project(adaptive_pqc C)

set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
if(NOT CMAKE_BUILD_TYPE)
  set(CMAKE_BUILD_TYPE RelWithDebInfo)
endif()

option(SANITIZE "Build with AddressSanitizer + UBSan" OFF)
option(OQS_TEST_STUB "Link the INSECURE test-only liboqs stub (workspace testing only)" OFF)

option(STATIC "Fully static binaries (for QEMU user-mode / embedded targets)" OFF)

# Hardening (production defaults). FORTIFY needs optimisation; skip at -O0.
add_compile_options(-Wall -Wextra -Wformat=2 -fstack-protector-strong)
if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug" AND NOT SANITIZE)
  add_compile_options(-U_FORTIFY_SOURCE -D_FORTIFY_SOURCE=2)
endif()
if(STATIC)
  set(OPENSSL_USE_STATIC_LIBS TRUE)
  add_link_options(-static -Wl,-z,relro,-z,now)
else()
  add_compile_options(-fPIE)
  add_link_options(-pie -Wl,-z,relro,-z,now)
endif()

option(FUZZ "Build libFuzzer targets (clang)" OFF)

if(SANITIZE)
  add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(OpenSSL 3.0 REQUIRED)

if(OQS_TEST_STUB)
  message(WARNING "OQS_TEST_STUB=ON: fake, INSECURE crypto. Never use for results.")
  add_library(oqs STATIC ${CMAKE_CURRENT_SOURCE_DIR}/../teststub/oqs_stub.c)
  target_include_directories(oqs PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/../teststub)
  target_link_libraries(oqs PUBLIC OpenSSL::Crypto)
  set(OQS_LIB oqs)
else()
  # Thejas's installed liboqs (0.15.0 in /usr/local). Override with -DOQS_ROOT=...
  set(OQS_ROOT "/usr/local" CACHE PATH "liboqs install prefix")
  find_path(OQS_INCLUDE_DIR oqs/oqs.h HINTS ${OQS_ROOT}/include REQUIRED)
  find_library(OQS_LIBRARY NAMES oqs HINTS ${OQS_ROOT}/lib ${OQS_ROOT}/lib64 REQUIRED)
  add_library(oqs UNKNOWN IMPORTED)
  set_target_properties(oqs PROPERTIES IMPORTED_LOCATION ${OQS_LIBRARY}
                        INTERFACE_INCLUDE_DIRECTORIES ${OQS_INCLUDE_DIR})
  set(OQS_LIB oqs)
endif()

set(COMMON_SRC transcript.c migration.c pqc_kem.c signature.c alg.c)
set(POLICY_SRC ade.c capabilities.c input_utils.c policy.c cJSON.c)
set(NET_SRC socket.c wire.c session.c)

add_library(pqt STATIC ${COMMON_SRC} ${POLICY_SRC} ${NET_SRC})
target_include_directories(pqt PUBLIC ${CMAKE_CURRENT_SOURCE_DIR})
target_link_libraries(pqt PUBLIC ${OQS_LIB} OpenSSL::Crypto)

add_executable(server server.c)
add_executable(client client.c)
add_executable(pqc_keygen pqc_keygen.c)
add_executable(adaptive_pqc main.c negotiation.c)     # original interactive demo
add_executable(benchmark benchmark.c)                 # original ADE benchmark
add_executable(test_ade tests/test_ade.c)
add_executable(ade_sweep tests/ade_sweep.c)
add_executable(test_wire tests/test_wire.c)
add_executable(bench_primitives tests/bench_primitives.c)

foreach(t server client pqc_keygen adaptive_pqc benchmark test_ade ade_sweep test_wire bench_primitives)
  target_link_libraries(${t} PRIVATE pqt)
endforeach()

enable_testing()
add_test(NAME ade COMMAND test_ade)
add_test(NAME wire COMMAND test_wire)

if(FUZZ)
  add_executable(fuzz_hello tests/fuzz_hello.c wire.c socket.c)
  target_compile_options(fuzz_hello PRIVATE -fsanitize=fuzzer,address,undefined)
  target_link_options(fuzz_hello PRIVATE -fsanitize=fuzzer,address,undefined)
  target_include_directories(fuzz_hello PRIVATE ${CMAKE_CURRENT_SOURCE_DIR})
  target_link_libraries(fuzz_hello PRIVATE OpenSSL::Crypto)
endif()
