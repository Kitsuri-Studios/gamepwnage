cmake_minimum_required(VERSION 3.20)

project(gamepwnage
    VERSION 1.0.0
    LANGUAGES C
    DESCRIPTION "Cross Platform Game Hacking API(s)"
)

include(GNUInstallDirs)
include(CMakePackageConfigHelpers)

if(BUILD_SHARED_LIB)
    set(GAMEPWNAGE_BUILD_SHARED ON CACHE BOOL "" FORCE)
endif()
if(GPWN_DEBUG_BUILD)
    set(GAMEPWNAGE_DEBUG ON CACHE BOOL "" FORCE)
endif()
if(USING_SIMD)
    set(GAMEPWNAGE_ENABLE_SIMD ON CACHE BOOL "" FORCE)
endif()

option(GAMEPWNAGE_BUILD_SHARED "Build shared library instead of static" OFF)
option(GAMEPWNAGE_ENABLE_SIMD "Enable SIMD optimizations (NEON/AVX2)" OFF)
option(GAMEPWNAGE_DEBUG "Enable debug build helpers (GPWN_DEBUG)" OFF)
option(GAMEPWNAGE_LOGGING "Enable GPWN_LOG (like USING_NEON)" OFF)
option(GAMEPWNAGE_EXPORT_SYM "Export API symbols (EXPORT_SYM / default visibility)" OFF)
option(GAMEPWNAGE_TESTING "Build qemu/host hook tests" OFF)
option(GAMEPWNAGE_SANITIZE "Build with AddressSanitizer and UBSan" OFF)
option(GAMEPWNAGE_TSAN "Build with ThreadSanitizer" OFF)
option(GAMEPWNAGE_UBSAN "Build with UndefinedBehaviorSanitizer only" OFF)
option(GAMEPWNAGE_STRESS "Add the quick real-world stress test to ctest" OFF)

if(GAMEPWNAGE_BUILD_SHARED)
    set(GAMEPWNAGE_EXPORT_SYM ON CACHE BOOL "" FORCE)
endif()

# feed cmake/config.h.in (#cmakedefine)
if(GAMEPWNAGE_DEBUG)
    set(GPWN_DEBUG ON)
    set(GAMEPWNAGE_LOGGING ON CACHE BOOL "" FORCE)
endif()
if(GAMEPWNAGE_LOGGING)
    set(GPWN_LOGGING ON)
endif()
if(GAMEPWNAGE_EXPORT_SYM)
    set(EXPORT_SYM ON)
endif()

configure_file(
    ${CMAKE_CURRENT_SOURCE_DIR}/cmake/config.h.in
    ${CMAKE_CURRENT_BINARY_DIR}/include/gamepwnage/config.h
)

set(GAMEPWNAGE_SOURCES
    src/bknd/dynlib.c
    src/bknd/extras.c
    src/bknd/inlinehook.c
    src/bknd/logger.c
    src/bknd/mem.c
    src/bknd/memscan.c
    src/bknd/nop.c
    src/bknd/plthook.c
    src/bknd/proc.c
    src/bknd/vftable.c
    src/bknd/multihook.c
    src/bknd/signal_hook.c
    src/bknd/steal_check.c
    src/bknd/crash.c
    src/bknd/backtrace.c
    src/bknd/xref.c
    src/bknd/fnwalk.c
    src/bknd/derive.c
    src/arch/decode_host.c
    src/arch/aarch64/decode_aarch64.c
    src/arch/aarch64/prologue_aarch64.c
    src/arch/arm/decode_arm.c
    src/arch/arm/prologue_arm.c
    src/arch/x86/decode_x86.c
    src/arch/x86/prologue_x86.c
)

if(GAMEPWNAGE_SANITIZE)
    add_compile_options(-fsanitize=address,undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=address,undefined)
endif()
if(GAMEPWNAGE_TSAN)
    add_compile_options(-fsanitize=thread -fno-omit-frame-pointer)
    add_link_options(-fsanitize=thread)
endif()
if(GAMEPWNAGE_UBSAN)
    add_compile_options(-fsanitize=undefined -fno-omit-frame-pointer)
    add_link_options(-fsanitize=undefined)
endif()

set(GAMEPWNAGE_HEADERS
    include/gamepwnage/dynlib.h
    include/gamepwnage/extras.h
    include/gamepwnage/inlinehook.h
    include/gamepwnage/logger.h
    include/gamepwnage/mem.h
    include/gamepwnage/memscan.h
    include/gamepwnage/nop.h
    include/gamepwnage/plthook.h
    include/gamepwnage/proc.h
    include/gamepwnage/vftable.h
    include/gamepwnage/platform.h
    include/gamepwnage/reloc.h
    include/gamepwnage/multihook.h
    include/gamepwnage/gpwn_signal.h
    include/gamepwnage/xref.h
    include/gamepwnage/fnwalk.h
    include/gamepwnage/derive.h
)

set(GAMEPWNAGE_ARCH_HEADERS
    include/gamepwnage/arch/decode.h
    include/gamepwnage/arch/aarch64_decode.h
    include/gamepwnage/arch/aarch64_prologue.h
    include/gamepwnage/arch/arm_decode.h
    include/gamepwnage/arch/arm_prologue.h
    include/gamepwnage/arch/x86_decode.h
    include/gamepwnage/arch/x86_prologue.h
)

if(CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64|ARM64")
    enable_language(ASM)
    list(APPEND GAMEPWNAGE_SOURCES
        src/arch/aarch64/armhook.c
        src/arch/aarch64/reloc_aarch64.c
        src/arch/aarch64/pac.c
        src/arch/aarch64/pac_xpaci.S
    )
    list(APPEND GAMEPWNAGE_HEADERS include/gamepwnage/armhook.h)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "arm|ARM")
    list(APPEND GAMEPWNAGE_SOURCES
        src/arch/arm/armhook.c
        src/arch/arm/reloc_arm.c
    )
    list(APPEND GAMEPWNAGE_HEADERS include/gamepwnage/armhook.h)
elseif(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i386|i686|x86")
    list(APPEND GAMEPWNAGE_SOURCES
        src/arch/x86/hook86.c
        src/arch/x86/reloc_x86.c
    )
    list(APPEND GAMEPWNAGE_HEADERS include/gamepwnage/hook86.h)
endif()

if(GAMEPWNAGE_BUILD_SHARED)
    add_library(gamepwnage SHARED ${GAMEPWNAGE_SOURCES})
else()
    add_library(gamepwnage STATIC ${GAMEPWNAGE_SOURCES})
endif()

add_library(gamepwnage::gamepwnage ALIAS gamepwnage)

set_target_properties(gamepwnage PROPERTIES
    C_STANDARD 11
    C_STANDARD_REQUIRED ON
    C_EXTENSIONS ON
    POSITION_INDEPENDENT_CODE ON
    VERSION ${PROJECT_VERSION}
    SOVERSION ${PROJECT_VERSION_MAJOR}
)

target_include_directories(gamepwnage
    PUBLIC
        $<BUILD_INTERFACE:${CMAKE_CURRENT_BINARY_DIR}/include/gamepwnage>
        $<BUILD_INTERFACE:${CMAKE_CURRENT_SOURCE_DIR}/include/gamepwnage>
        $<INSTALL_INTERFACE:${CMAKE_INSTALL_INCLUDEDIR}>
    PRIVATE
        ${CMAKE_CURRENT_SOURCE_DIR}/src
)

target_compile_definitions(gamepwnage
    PUBLIC GPWN_USING_BUILD_CONFIG
)

if(GAMEPWNAGE_DEBUG)
    target_compile_definitions(gamepwnage PRIVATE GPWN_DEBUG GPWN_LOGGING)
elseif(GAMEPWNAGE_LOGGING)
    target_compile_definitions(gamepwnage PRIVATE GPWN_LOGGING)
endif()

if(GAMEPWNAGE_EXPORT_SYM)
    target_compile_definitions(gamepwnage PUBLIC EXPORT_SYM)
endif()

if(GAMEPWNAGE_ENABLE_SIMD)
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "arm|aarch64|ARM|ARM64")
        target_compile_definitions(gamepwnage PRIVATE USING_NEON)
        if(CMAKE_SYSTEM_PROCESSOR MATCHES "arm" AND NOT CMAKE_SYSTEM_PROCESSOR MATCHES "aarch64|arm64")
            target_compile_options(gamepwnage PRIVATE -mfpu=neon -mfloat-abi=hard)
        endif()
    endif()
    if(CMAKE_SYSTEM_PROCESSOR MATCHES "x86_64|AMD64|i386|i686")
        target_compile_definitions(gamepwnage PRIVATE USING_AVX2)
        target_compile_options(gamepwnage PRIVATE -mavx2)
    endif()
endif()

if(CMAKE_SYSTEM_NAME STREQUAL "Linux" AND NOT ANDROID)
    target_compile_definitions(gamepwnage PRIVATE _GNU_SOURCE)
endif()

find_package(Threads REQUIRED)
target_link_libraries(gamepwnage PRIVATE Threads::Threads)

if(CMAKE_SYSTEM_NAME STREQUAL "Linux")
    target_link_libraries(gamepwnage PRIVATE dl)
endif()

if(ANDROID)
    target_link_libraries(gamepwnage PRIVATE log)
endif()

install(
    TARGETS gamepwnage
    EXPORT gamepwnageTargets
    ARCHIVE DESTINATION ${CMAKE_INSTALL_LIBDIR}
    LIBRARY DESTINATION ${CMAKE_INSTALL_LIBDIR}
    RUNTIME DESTINATION ${CMAKE_INSTALL_BINDIR}
)

install(
    FILES
        ${CMAKE_CURRENT_BINARY_DIR}/include/gamepwnage/config.h
        ${GAMEPWNAGE_HEADERS}
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/gamepwnage
)

install(
    FILES ${GAMEPWNAGE_ARCH_HEADERS}
    DESTINATION ${CMAKE_INSTALL_INCLUDEDIR}/gamepwnage/arch
)

install(
    EXPORT gamepwnageTargets
    FILE gamepwnageTargets.cmake
    NAMESPACE gamepwnage::
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/gamepwnage
)

configure_package_config_file(
    cmake/gamepwnageConfig.cmake.in
    ${CMAKE_CURRENT_BINARY_DIR}/gamepwnageConfig.cmake
    INSTALL_DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/gamepwnage
)

write_basic_package_version_file(
    ${CMAKE_CURRENT_BINARY_DIR}/gamepwnageConfigVersion.cmake
    VERSION ${PROJECT_VERSION}
    COMPATIBILITY SameMajorVersion
)

install(
    FILES
        ${CMAKE_CURRENT_BINARY_DIR}/gamepwnageConfig.cmake
        ${CMAKE_CURRENT_BINARY_DIR}/gamepwnageConfigVersion.cmake
    DESTINATION ${CMAKE_INSTALL_LIBDIR}/cmake/gamepwnage
)

install(
    FILES LICENSE
    DESTINATION ${CMAKE_INSTALL_DATAROOTDIR}/licenses/gamepwnage
)

if(GAMEPWNAGE_TESTING)
    if(WIN32)
        message(STATUS "GAMEPWNAGE_TESTING skipped on Windows")
    else()
        enable_language(CXX)
        enable_testing()
        add_subdirectory(tests)
    endif()
endif()

if(GAMEPWNAGE_STRESS AND GAMEPWNAGE_TESTING AND NOT CMAKE_CROSSCOMPILING)
    add_test(NAME gpwn_stress_quick
        COMMAND ${CMAKE_SOURCE_DIR}/tests/stress/run_stress.sh --quick)
    set_tests_properties(gpwn_stress_quick PROPERTIES
        TIMEOUT 600
        LABELS stress)
endif()

