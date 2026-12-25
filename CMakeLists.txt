cmake_minimum_required(VERSION 3.22)
# The version comes from src/version.txt, the same file the P1 builder already reads.
file(STRINGS "${CMAKE_CURRENT_LIST_DIR}/src/version.txt" _v REGEX "^FW_VERSION=")
string(REPLACE "FW_VERSION=" "" PROJECT_VER "${_v}")
include($ENV{IDF_PATH}/tools/cmake/project.cmake)
idf_build_set_property(MINIMAL_BUILD ON)
project(witness_node)
