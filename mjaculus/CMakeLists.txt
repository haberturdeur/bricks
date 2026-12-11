cmake_minimum_required(VERSION 3.20)
if(NOT ESP_PLATFORM)
    project(mJaculus LANGUAGES C CXX)
endif()
# IDF first evaluates components in script mode only to discover requirements.
if(CMAKE_SCRIPT_MODE_FILE)
    idf_component_register()
    return()
endif()
include(FetchContent)
FetchContent_Declare(mquickjs
    GIT_REPOSITORY https://github.com/bellard/mquickjs.git
    GIT_TAG 7dbcb772e3370951dda120de9ce38a749b5ca6eb)
FetchContent_MakeAvailable(mquickjs)
set(gen_dir "${CMAKE_CURRENT_BINARY_DIR}/generated")
file(MAKE_DIRECTORY "${gen_dir}")
# The ROM generator runs on the build host, including ESP-IDF cross builds.
find_program(MJACULUS_HOST_CC NAMES cc gcc clang REQUIRED)
set(generator "${gen_dir}/mjaculus_stdlib")
add_custom_command(OUTPUT "${generator}"
    COMMAND "${MJACULUS_HOST_CC}" -std=c99 -D_GNU_SOURCE -I "${mquickjs_SOURCE_DIR}"
        "${CMAKE_CURRENT_LIST_DIR}/src/stdlib.c" "${mquickjs_SOURCE_DIR}/mquickjs_build.c"
        -lm -o "${generator}"
    DEPENDS src/stdlib.c "${mquickjs_SOURCE_DIR}/mquickjs_build.c" "${mquickjs_SOURCE_DIR}/mqjs_stdlib.c"
    VERBATIM)
set(word_flags "")
if(CMAKE_SIZEOF_VOID_P EQUAL 4)
    set(word_flags -m32)
endif()
foreach(kind atoms stdlib)
    if(kind STREQUAL atoms)
        set(output "${gen_dir}/mquickjs_atom.h")
        set(flags -a ${word_flags})
    else()
        set(output "${gen_dir}/mjaculus_stdlib.h")
        set(flags ${word_flags})
    endif()
    add_custom_command(OUTPUT "${output}"
        COMMAND "${CMAKE_COMMAND}" "-DGENERATOR=${generator}" "-DFLAGS=${flags}"
            "-DOUTPUT=${output}" -P "${CMAKE_CURRENT_LIST_DIR}/cmake/generate.cmake"
        DEPENDS "${generator}" cmake/generate.cmake VERBATIM)
endforeach()
# Quoted includes must find this build's atoms, even if the dependency checkout
# already contains headers produced by its own Makefile for another pointer width.
configure_file("${mquickjs_SOURCE_DIR}/mquickjs.c" "${gen_dir}/mquickjs.c" COPYONLY)
set(sources src/runtime.cpp src/stdlib_runtime.c "${gen_dir}/mquickjs.c"
    "${mquickjs_SOURCE_DIR}/dtoa.c" "${mquickjs_SOURCE_DIR}/libm.c" "${mquickjs_SOURCE_DIR}/cutils.c"
    "${gen_dir}/mquickjs_atom.h" "${gen_dir}/mjaculus_stdlib.h")
if(ESP_PLATFORM)
    idf_component_register(SRCS ${sources} INCLUDE_DIRS include "${mquickjs_SOURCE_DIR}" PRIV_INCLUDE_DIRS "${gen_dir}")
    set(lib ${COMPONENT_LIB})
    # Upstream debug printers assume uint32_t is unsigned int; ESP's ILP32
    # typedef uses unsigned long. GCC also flags its push/pop GC root pattern.
    # Keep these warning exceptions local to vendor sources.
    set_source_files_properties("${gen_dir}/mquickjs.c" "${mquickjs_SOURCE_DIR}/dtoa.c"
        PROPERTIES COMPILE_OPTIONS "-Wno-error=format;-Wno-error=type-limits;-Wno-error=dangling-pointer")
    target_compile_options(${lib} PUBLIC $<$<COMPILE_LANGUAGE:CXX>:-fexceptions>)
else()
    add_library(mjaculus STATIC ${sources})
    add_library(mjaculus::mjaculus ALIAS mjaculus)
    set(lib mjaculus)
    target_include_directories(${lib} PUBLIC include "${mquickjs_SOURCE_DIR}" PRIVATE "${gen_dir}")
    target_link_libraries(${lib} PUBLIC m)
    add_library(jac-machine ALIAS mjaculus)
endif()
if(CMAKE_C_COMPILER_ID MATCHES "GNU|Clang")
    # Match upstream's interpreter optimization, retaining Debug symbols.
    # No fused multiply-add, which GCC makes of `a * b + c` where the CPU has one: Math must round alike everywhere.
    target_compile_options(${lib} PRIVATE $<$<COMPILE_LANGUAGE:C>:-Os -ffp-contract=off>)
endif()
target_compile_features(${lib} PUBLIC cxx_std_20)
target_compile_definitions(${lib} PRIVATE _GNU_SOURCE)
option(MJACULUS_BUILD_TESTS "Build mJaculus host tests" OFF)
if(MJACULUS_BUILD_TESTS AND NOT ESP_PLATFORM)
    enable_testing()
    add_executable(mjaculus_tests test/runtime.cpp)
    target_link_libraries(mjaculus_tests PRIVATE mjaculus)
    add_test(NAME mjaculus_tests COMMAND mjaculus_tests)
endif()
