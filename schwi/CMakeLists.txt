cmake_minimum_required(VERSION 3.20)

project(schwi LANGUAGES CXX)

add_library(schwi INTERFACE)
add_library(bricks::schwi ALIAS schwi)

target_compile_features(schwi INTERFACE cxx_std_20)

target_include_directories(schwi INTERFACE
    $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include>
    $<INSTALL_INTERFACE:include>
)

option(SCHWI_WITH_NS3 "Build the optional ns-3 3.44 Wi-Fi ESP-NOW radio backend" OFF)
if (SCHWI_WITH_NS3)
    find_package(ns3 3.44 EXACT REQUIRED COMPONENTS core network mobility propagation wifi)
    add_library(schwi_ns3 STATIC src/ns3_radio.cpp)
    add_library(bricks::schwi_ns3 ALIAS schwi_ns3)
    target_link_libraries(schwi_ns3 PUBLIC schwi PRIVATE
        ns3::core ns3::network ns3::mobility ns3::propagation ns3::wifi)
    if (CMAKE_CXX_COMPILER_ID MATCHES "GNU|Clang")
        target_compile_options(schwi_ns3 PRIVATE -Wall -Wextra -Wpedantic)
    endif()
endif()

if (CMAKE_SOURCE_DIR STREQUAL CMAKE_CURRENT_SOURCE_DIR)
    enable_testing()
    add_executable(schwi_visualization_export
        examples/export_visualization.cpp
    )
    target_link_libraries(schwi_visualization_export PRIVATE schwi)

    add_executable(schwi_objective_movement examples/objective_movement.cpp)
    target_link_libraries(schwi_objective_movement PRIVATE schwi)

    add_executable(schwi_cpp_game examples/cpp_game.cpp)
    target_link_libraries(schwi_cpp_game PRIVATE schwi)

    add_executable(schwi_packet_congestion examples/packet_congestion.cpp)
    target_link_libraries(schwi_packet_congestion PRIVATE schwi)

    if (SCHWI_WITH_NS3)
        add_executable(schwi_ns3_radio examples/ns3_radio.cpp)
        target_link_libraries(schwi_ns3_radio PRIVATE schwi_ns3)
    endif()

    add_subdirectory(tests)
endif()
