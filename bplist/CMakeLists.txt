cmake_minimum_required(VERSION 3.24)
project(sensibility_bplist LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_executable(bplist-tool
    src/json.cpp
    src/bplist.cpp
    src/main.cpp
)
target_include_directories(bplist-tool PRIVATE include)
if (MSVC)
    target_compile_options(bplist-tool PRIVATE /W4 /permissive-)
else()
    target_compile_options(bplist-tool PRIVATE -Wall -Wextra)
endif()
