cmake_minimum_required(VERSION 3.20)
project(schwi_host_tests LANGUAGES CXX)

enable_testing()

if (NOT TARGET schwi)
    add_subdirectory(.. schwi_build)
endif()

add_executable(schwi_host_tests
    src/schwi_tests.cpp
)

target_link_libraries(schwi_host_tests PRIVATE schwi)

if (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(schwi_host_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()

add_test(NAME schwi_host_tests COMMAND schwi_host_tests)

add_executable(schwi_movement_callback_tests src/movement_callback_tests.cpp)
target_link_libraries(schwi_movement_callback_tests PRIVATE schwi)
add_test(NAME schwi_movement_callback_tests COMMAND schwi_movement_callback_tests)

add_executable(schwi_packet_processing_tests src/packet_processing_tests.cpp)
target_link_libraries(schwi_packet_processing_tests PRIVATE schwi)
add_test(NAME schwi_packet_processing_tests COMMAND schwi_packet_processing_tests)

add_executable(schwi_movement_tests src/movement_tests.cpp)
target_link_libraries(schwi_movement_tests PRIVATE schwi)
if (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
    target_compile_options(schwi_movement_tests PRIVATE -Wall -Wextra -Wpedantic)
endif()
add_test(NAME schwi_movement_tests COMMAND schwi_movement_tests)
