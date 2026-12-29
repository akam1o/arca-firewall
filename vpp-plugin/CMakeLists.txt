cmake_minimum_required(VERSION 3.16)
project(arca_fw_plugin C)

find_package(VPP REQUIRED)

add_vpp_plugin(arca_fw
  SOURCES arca_fw.c
)
