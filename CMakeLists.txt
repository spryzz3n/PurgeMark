cmake_minimum_required(VERSION 3.25)
project(purgemark VERSION 0.4.1 LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

if(NOT CMAKE_SYSTEM_NAME STREQUAL "Linux")
  message(FATAL_ERROR "PurgeMark talks to Linux block devices and only builds on Linux.")
endif()

option(PM_BUILD_TESTS "Build unit tests" ON)
option(PM_BUILD_TUI "Build the purgemark terminal UI" ON)
option(PM_SANITIZE "Build everything with AddressSanitizer and UndefinedBehaviorSanitizer" OFF)
option(PM_BUILD_FUZZERS "Build the libFuzzer targets in fuzz/ (needs clang; implies PM_SANITIZE)" OFF)

if(PM_BUILD_FUZZERS)
  if(NOT CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    message(FATAL_ERROR "PM_BUILD_FUZZERS needs clang, e.g. -DCMAKE_CXX_COMPILER=clang++")
  endif()
  set(PM_SANITIZE ON)
  add_compile_options(-fsanitize=fuzzer-no-link)
endif()
if(PM_SANITIZE)
  # Any report fails the run, rather than printing and carrying on.
  add_compile_options(-fsanitize=address,undefined -fno-sanitize-recover=all -fno-omit-frame-pointer)
  add_link_options(-fsanitize=address,undefined)
endif()

find_package(OpenSSL 3.0 REQUIRED)
find_package(nlohmann_json 3.10 REQUIRED)

# Strict warnings for our code only, not third-party sources.
add_library(pm_warnings INTERFACE)
target_compile_options(pm_warnings INTERFACE -Wall -Wextra -Wpedantic -Wshadow -Wconversion)

add_library(pmcore
  core/src/ata.cpp
  core/src/android_record.cpp
  core/src/blockio.cpp
  core/src/canonical_json.cpp
  core/src/certificate.cpp
  core/src/crypto.cpp
  core/src/device.cpp
  core/src/erase.cpp
  core/src/methods.cpp
  core/src/nvme.cpp
  core/src/overwrite.cpp
  core/src/probe.cpp
  core/src/safety.cpp
  core/src/text.cpp
  core/src/verify.cpp
)
target_include_directories(pmcore PUBLIC core/include)
target_link_libraries(pmcore PUBLIC nlohmann_json::nlohmann_json PRIVATE OpenSSL::Crypto pm_warnings)

add_executable(pmark
  cli/main.cpp
  cli/common.cpp
  cli/cmd_inspect.cpp
  cli/cmd_erase.cpp
  cli/cmd_cert.cpp
  cli/cmd_android.cpp
)
target_link_libraries(pmark PRIVATE pmcore pm_warnings)

# Terminal UI. Uses a system FTXUI if present, else fetches a pinned release.
if(PM_BUILD_TUI)
  find_package(ftxui 5 QUIET)
  if(NOT ftxui_FOUND)
    include(FetchContent)
    set(FTXUI_BUILD_EXAMPLES OFF CACHE BOOL "" FORCE)
    set(FTXUI_BUILD_DOCS OFF CACHE BOOL "" FORCE)
    set(FTXUI_ENABLE_INSTALL OFF CACHE BOOL "" FORCE)
    FetchContent_Declare(ftxui
      GIT_REPOSITORY https://github.com/ArthurSonzogni/FTXUI.git
      GIT_TAG v5.0.0
      GIT_SHALLOW TRUE
      SYSTEM)
    FetchContent_MakeAvailable(ftxui)
  endif()
  add_executable(purgemark tui/main.cpp)
  target_link_libraries(purgemark PRIVATE pmcore pm_warnings ftxui::component ftxui::dom ftxui::screen)
endif()

# Graphical UI for the live ISO. Built when GTK4 is installed.
find_package(PkgConfig QUIET)
if(PkgConfig_FOUND)
  pkg_check_modules(GTK4 QUIET IMPORTED_TARGET gtk4)
endif()
if(GTK4_FOUND)
  add_executable(purgemark-gui gui/main.cpp)
  target_link_libraries(purgemark-gui PRIVATE pmcore PkgConfig::GTK4)
endif()

if(PM_BUILD_TESTS)
  enable_testing()
  foreach(t device identify crypto erase android)
    add_executable(test_${t} tests/test_${t}.cpp)
    target_link_libraries(test_${t} PRIVATE pmcore pm_warnings)
    add_test(NAME ${t} COMMAND test_${t})
  endforeach()
  add_test(NAME cli_invalid_text
           COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_invalid_text.sh $<TARGET_FILE:pmark>)
  # Signs certificates with odd contents, to check that verify-cert copes with them.
  add_executable(sign_test_cert tests/sign_test_cert.cpp)
  target_link_libraries(sign_test_cert PRIVATE pmcore pm_warnings)
  add_test(NAME cli_samples
           COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_samples.sh $<TARGET_FILE:pmark>)
  add_test(NAME cli_verify_cert
           COMMAND sh ${CMAKE_CURRENT_SOURCE_DIR}/tests/cli_verify_cert.sh $<TARGET_FILE:pmark>
                   $<TARGET_FILE:sign_test_cert>)
  # Builds certificate chains to test the record checks against.
  target_link_libraries(test_android PRIVATE OpenSSL::Crypto)
  target_compile_definitions(test_android PRIVATE PM_TEST_DATA_DIR="${CMAKE_CURRENT_SOURCE_DIR}/tests/data")
endif()

if(PM_BUILD_FUZZERS)
  foreach(f certificate android_record attestation_der identify text)
    add_executable(fuzz_${f} fuzz/fuzz_${f}.cpp)
    target_link_libraries(fuzz_${f} PRIVATE pmcore pm_warnings)
    target_link_options(fuzz_${f} PRIVATE -fsanitize=fuzzer)
  endforeach()
endif()
