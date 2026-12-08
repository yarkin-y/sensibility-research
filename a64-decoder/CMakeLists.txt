cmake_minimum_required(VERSION 3.24)
project(sensibility_a64_decoder LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(a64-decoder
    src/a64_decoder.cpp
    src/main.cpp
)
target_include_directories(a64-decoder PRIVATE include)
if (MSVC)
    target_compile_options(a64-decoder PRIVATE /W4 /fp:strict /permissive-)
else()
    target_compile_options(a64-decoder PRIVATE -Wall -Wextra)
endif()
