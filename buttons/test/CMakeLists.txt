cmake_minimum_required(VERSION 3.20)
project(buttons_tests LANGUAGES CXX)

enable_testing()

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

# The groups' state machine needs no board: only the events component's portable concepts and the type lists.
add_executable(group_tests group_tests.cpp)
target_include_directories(group_tests PRIVATE ../include ../../events/include ../../utility/include)

if (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(group_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_test(NAME group_tests COMMAND group_tests)
