# Bundles the prebuilt Rust core (librasp_core.so) into the application's lib/ directory.
# The library is produced by ../../../build-desktop.sh (cargo build --release).
cmake_minimum_required(VERSION 3.10)
project(tsinbei_rasp LANGUAGES CXX)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
  set(RASP_ARCH arm64)
else()
  set(RASP_ARCH x64)
endif()
set(RASP_CORE "${CMAKE_CURRENT_SOURCE_DIR}/../prebuilt/${RASP_ARCH}/librasp_core.so")

if(NOT EXISTS "${RASP_CORE}")
  message(FATAL_ERROR "tsinbei_rasp: ${RASP_CORE} is missing. Run build-desktop.sh in the rasp-sdk directory first.")
endif()

set(tsinbei_rasp_bundled_libraries "${RASP_CORE}" PARENT_SCOPE)
