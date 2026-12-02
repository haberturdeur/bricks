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

add_executable(schwi_radio_backend_tests src/radio_backend_tests.cpp)
target_link_libraries(schwi_radio_backend_tests PRIVATE schwi)
add_test(NAME schwi_radio_backend_tests COMMAND schwi_radio_backend_tests)

add_executable(schwi_esp_now_tests src/esp_now_tests.cpp)
target_link_libraries(schwi_esp_now_tests PRIVATE schwi)
add_test(NAME schwi_esp_now_tests COMMAND schwi_esp_now_tests)

if (TARGET schwi_ns3)
    add_executable(schwi_radio_comparison_tests src/radio_comparison_tests.cpp)
    target_link_libraries(schwi_radio_comparison_tests PRIVATE schwi_ns3)
    add_test(NAME schwi_radio_comparison_tests COMMAND schwi_radio_comparison_tests)

    add_executable(schwi_ns3_radio_tests src/ns3_radio_tests.cpp)
    target_link_libraries(schwi_ns3_radio_tests PRIVATE schwi_ns3
        ns3::core ns3::network ns3::mobility ns3::propagation ns3::wifi)
    if (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(schwi_ns3_radio_tests PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME schwi_ns3_radio_tests COMMAND schwi_ns3_radio_tests)

    add_executable(schwi_esp_now_radio_tests src/esp_now_radio_tests.cpp)
    target_link_libraries(schwi_esp_now_radio_tests PRIVATE schwi_ns3
        ns3::core ns3::network ns3::mobility ns3::propagation ns3::wifi)
    if (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(schwi_esp_now_radio_tests PRIVATE -Wall -Wextra -Wpedantic)
    endif()
    add_test(NAME schwi_esp_now_radio_tests COMMAND schwi_esp_now_radio_tests)
endif()
