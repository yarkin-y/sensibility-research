cmake_minimum_required(VERSION 3.20)
project(abi_thunks LANGUAGES CXX ASM_MASM)

if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8 OR NOT WIN32)
    message(FATAL_ERROR "This sample targets Windows x64 (MSVC + ml64).")
endif()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(abi-thunk-selftest selftest.cpp sysv_abi_x64.asm)
target_compile_options(abi-thunk-selftest PRIVATE $<$<COMPILE_LANGUAGE:CXX>:/W4 /permissive- /fp:strict>)
