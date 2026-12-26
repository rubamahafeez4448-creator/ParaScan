cmake_minimum_required(VERSION 3.16)
project(ParaScan VERSION 1.0.0 LANGUAGES C CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_EXTENSIONS OFF)

if(WIN32)
    add_compile_definitions(_WIN32_WINNT=0x0A00 WINVER=0x0A00)
endif()

if(MSVC)
    add_compile_definitions(_CRT_SECURE_NO_WARNINGS NOMINMAX WIN32_LEAN_AND_MEAN)
    add_compile_options(/W4 /EHsc)
else()
    add_compile_options(-Wall -Wextra -Wpedantic)
endif()

# Embedded SQLite3 static library from official amalgamation
add_library(sqlite3 STATIC
    third_party/sqlite/sqlite3.c
)
target_include_directories(sqlite3 PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/sqlite
)
if(NOT MSVC)
    target_compile_options(sqlite3 PRIVATE -w)
endif()

# Core ParaScan backend library
add_library(parascan_core STATIC
    src/config.cpp
    src/high_res_timer.cpp
    src/sha256.cpp
    src/synchronization_manager.cpp
    src/task_scheduler.cpp
    src/thread_manager.cpp
    src/resource_monitor.cpp
    src/threat_detector.cpp
    src/database_manager.cpp
    src/performance_analyzer.cpp
    src/scanner.cpp
    src/wire_protocol.cpp
    src/distributed_manager.cpp
)

target_include_directories(parascan_core PUBLIC
    ${CMAKE_CURRENT_SOURCE_DIR}/include
    ${CMAKE_CURRENT_SOURCE_DIR}/third_party/sqlite
)

target_link_libraries(parascan_core PUBLIC
    sqlite3
    ws2_32
    psapi
)

if(MINGW)
    target_link_libraries(parascan_core PUBLIC pthread)
endif()

# Main console backend application
add_executable(parascan
    main.cpp
)
target_link_libraries(parascan PRIVATE parascan_core)

# Standalone distributed worker node executable
add_executable(parascan_worker
    src/worker_main.cpp
)
target_link_libraries(parascan_worker PRIVATE parascan_core)

# Unit & integration test suite
enable_testing()
add_executable(parascan_tests
    tests/test_main.cpp
)
target_link_libraries(parascan_tests PRIVATE parascan_core)
add_dependencies(parascan_tests parascan_worker)

add_test(NAME ParaScanAllTests COMMAND parascan_tests)
