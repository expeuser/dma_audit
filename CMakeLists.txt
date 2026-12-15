cmake_minimum_required(VERSION 3.20)
project(dma_audit LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(dma_core STATIC
    src/sys_posture.cpp
    src/pci_collector.cpp
    src/usb_collector.cpp
    src/cfg_parser.cpp
    src/known_ids.cpp
    src/ac_engine.cpp
)

target_include_directories(dma_core PUBLIC ${CMAKE_CURRENT_SOURCE_DIR}/src)
target_compile_definitions(dma_core PUBLIC
    UNICODE
    _UNICODE
    NOMINMAX
    WIN32_LEAN_AND_MEAN
    _CRT_SECURE_NO_WARNINGS
)
if(MSVC)
    target_compile_options(dma_core PRIVATE /W4 /utf-8 /permissive-)
endif()
target_link_libraries(dma_core PUBLIC
    setupapi
    cfgmgr32
    advapi32
    ntdll
    wintrust
)

add_executable(dma_audit
    src/main.cpp
    src/tui.cpp
)
target_link_libraries(dma_audit PRIVATE dma_core)

enable_testing()
add_executable(dma_audit_tests
    tests/test_dma_audit.cpp
)
target_link_libraries(dma_audit_tests PRIVATE dma_core)
add_test(NAME dma_audit_unit_tests COMMAND dma_audit_tests)
