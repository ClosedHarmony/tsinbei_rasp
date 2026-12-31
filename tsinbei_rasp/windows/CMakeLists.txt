# Bundles the prebuilt Rust core (rasp_core.dll) next to the application executable.
# The library is produced by ../../../build-desktop.ps1 (cargo build --release).
cmake_minimum_required(VERSION 3.14)
project(tsinbei_rasp LANGUAGES CXX)

if(CMAKE_GENERATOR_PLATFORM MATCHES "^(ARM64|arm64)$" OR (NOT CMAKE_GENERATOR_PLATFORM AND CMAKE_SYSTEM_PROCESSOR MATCHES "^(ARM64|arm64)$"))
  set(RASP_ARCH arm64)
else()
  set(RASP_ARCH x64)
endif()
set(RASP_CORE "${CMAKE_CURRENT_SOURCE_DIR}/../prebuilt/${RASP_ARCH}/rasp_core.dll")

if(NOT EXISTS "${RASP_CORE}")
  message(FATAL_ERROR "tsinbei_rasp: ${RASP_CORE} is missing. Run build-desktop.ps1 (or build-desktop.sh) in the rasp-sdk directory first.")
endif()

set(tsinbei_rasp_bundled_libraries "${RASP_CORE}" PARENT_SCOPE)
