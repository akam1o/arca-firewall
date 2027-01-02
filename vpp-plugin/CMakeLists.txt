cmake_minimum_required(VERSION 3.16)
project(arca_fw_plugin C)

find_package(VPP REQUIRED)

# VPP appends /vpp_plugins even when the standalone output path is unset.
if(NOT CMAKE_LIBRARY_OUTPUT_DIRECTORY)
  set(CMAKE_LIBRARY_OUTPUT_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}")
endif()

# arca_fw binary API definitions are processed by VPP's CMake API
# generator; generated headers are consumed by arca_fw_api_handlers.c.
add_vpp_plugin(arca_fw
  SOURCES arca_fw.c arca_fw_api_handlers.c
  API_FILES arca_fw.api
)

if (TARGET arca_fw_plugin)
  target_compile_definitions(arca_fw_plugin PRIVATE ARCA_FW_HAVE_GENERATED_API=1)
  # These four are already errors in GCC 14 (Debian 13); make GCC 12
  # (Debian 12) equally strict. Other warnings are reported, not fatal.
  target_compile_options(arca_fw_plugin PRIVATE -Wall -Wextra
    -Werror=implicit-function-declaration -Werror=implicit-int
    -Werror=int-conversion -Werror=incompatible-pointer-types)
endif()
