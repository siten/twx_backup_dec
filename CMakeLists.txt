cmake_minimum_required(VERSION 3.21)
cmake_policy(SET CMP0091 NEW)

# Static CRT (/MT, /MTd). Configure with the vcpkg triplet x64-windows-static
# so OpenSSL, Boost, and fmt are static libraries and each config is one exe.
set(CMAKE_MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

project(twx_backup_dec LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# Configure from a VS x64 prompt with the vcpkg toolchain and the static triplet.
# NMake is single-config, so Debug and Release each get a build directory:
#   cmake -G "NMake Makefiles" -B build/release -S . -DCMAKE_BUILD_TYPE=Release ^
#     -DCMAKE_TOOLCHAIN_FILE=%VCPKG_ROOT%/scripts/buildsystems/vcpkg.cmake ^
#     -DVCPKG_TARGET_TRIPLET=x64-windows-static
#   cmake -G "NMake Makefiles" -B build/debug -S . -DCMAKE_BUILD_TYPE=Debug ...
if(DEFINED VCPKG_TARGET_TRIPLET AND NOT VCPKG_TARGET_TRIPLET MATCHES "static")
  message(FATAL_ERROR "twx_backup_dec requires a static triplet such as x64-windows-static; got ${VCPKG_TARGET_TRIPLET}")
endif()
find_package(OpenSSL REQUIRED)
find_package(Boost CONFIG REQUIRED COMPONENTS filesystem nowide)
find_package(fmt CONFIG REQUIRED)
find_package(spdlog CONFIG REQUIRED)

add_executable(twx_backup_dec
  src/main.cpp
  src/commands.cpp
  src/backup.cpp
  src/common.cpp
  src/container.cpp
  src/crypto.cpp
  src/keys.cpp
  src/commands.hpp
  src/backup.hpp
  src/common.hpp
  src/container.hpp
  src/crypto.hpp
  src/keys.hpp
)

target_include_directories(twx_backup_dec PRIVATE src)
# Header-only spdlog converts UTF-8 log lines to UTF-16 before WriteConsoleW.
target_compile_definitions(twx_backup_dec PRIVATE
  SPDLOG_WCHAR_TO_UTF8_SUPPORT
  SPDLOG_UTF8_TO_WCHAR_CONSOLE
)
target_link_libraries(twx_backup_dec PRIVATE
  OpenSSL::Crypto
  Boost::filesystem
  Boost::nowide
  fmt::fmt
  spdlog::spdlog_header_only
)

if(MSVC)
  target_compile_options(twx_backup_dec PRIVATE /W4 /utf-8)
  set_property(TARGET twx_backup_dec PROPERTY
    MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")
else()
  target_compile_options(twx_backup_dec PRIVATE -Wall -Wextra -Wpedantic)
endif()
