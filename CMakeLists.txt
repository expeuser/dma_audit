cmake_minimum_required(VERSION 3.20)
project(dma_audit LANGUAGES CXX RC)

set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

add_library(dma_core STATIC
    src/sys_posture.cpp
    src/pci_collector.cpp
    src/usb_collector.cpp
    src/cfg_parser.cpp
    src/known_ids.cpp
    src/active_probes.cpp
    src/kernel_probe.cpp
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
    iphlpapi
    ws2_32
    wlanapi
    dxgi
    wevtapi
)

set(EMBED_SYS_ARG "${CMAKE_BINARY_DIR}/dma_audit_drv.sys")
set(EXE_SOURCES
    src/main.cpp
    src/tui.cpp
)
if(EXISTS "${EMBED_SYS_ARG}")
    message(STATUS "Embedding Ring-0 driver: ${EMBED_SYS_ARG}")
    list(APPEND EXE_SOURCES src/driver_res.rc)
endif()

add_executable(dma_audit ${EXE_SOURCES})
target_link_libraries(dma_audit PRIVATE dma_core)

if(EXISTS "${EMBED_SYS_ARG}")
    set_source_files_properties(src/driver_res.rc PROPERTIES
        COMPILE_DEFINITIONS "EMBEDDED_SYS_PATH=\"${EMBED_SYS_ARG}\""
    )
endif()

enable_testing()
add_executable(dma_audit_tests
    tests/test_dma_audit.cpp
)
target_link_libraries(dma_audit_tests PRIVATE dma_core)
add_test(NAME dma_audit_unit_tests COMMAND dma_audit_tests)
