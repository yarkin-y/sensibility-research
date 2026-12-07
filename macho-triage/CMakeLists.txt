cmake_minimum_required(VERSION 3.20)
project(macho_triage LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)

add_executable(macho-triage
    src/main.cpp
    src/macho_triage.cpp
    src/json.cpp)
target_include_directories(macho-triage PRIVATE include)

if(MSVC)
    target_compile_options(macho-triage PRIVATE /W4 /permissive- /utf-8)
else()
    target_compile_options(macho-triage PRIVATE -Wall -Wextra)
endif()
