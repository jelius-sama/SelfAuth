cmake_minimum_required(VERSION 3.29)
project(SelfAuth LANGUAGES Swift)

set(TARGET_NAME "SelfAuth")

set(CMAKE_EXPORT_COMPILE_COMMANDS OFF)

add_executable(${TARGET_NAME}
    src/main.swift
    src/add.swift
)

set(SWIFTFLAGS)

set(LLDFLAGS
    -static-stdlib
    -use-ld=lld
)

string(TOUPPER "${CMAKE_BUILD_TYPE}" UPPER_BUILD_TYPE)
if(CMAKE_BUILD_TYPE AND NOT "${UPPER_BUILD_TYPE}" STREQUAL "DEBUG")
    list(APPEND SWIFTFLAGS
        -O
        -gnone
        -wmo
    )
    list(APPEND LLDFLAGS
        "SHELL:-Xlinker --gc-sections"
        "SHELL:-Xlinker -s"
    )
else()
    list(APPEND SWIFTFLAGS
        -g
    )
    # list(APPEND LLDFLAGS)
endif()

target_compile_options(${TARGET_NAME} PRIVATE ${SWIFTFLAGS})
target_link_options(${TARGET_NAME} PRIVATE ${LLDFLAGS})

# Force the compiler to build the index store for LSP cross-file resolution
target_compile_options(${TARGET_NAME} PRIVATE -index-store-path ${CMAKE_CURRENT_SOURCE_DIR}/.index)

# Dynamically generate compile_flags.txt at configure time.
# This evaluates the target sources automatically and bypasses the Ninja .rsp generation.
set(LSP_FLAGS "-module-name\n${TARGET_NAME}\n-index-store-path\n${CMAKE_CURRENT_SOURCE_DIR}/.index\n$<JOIN:$<TARGET_PROPERTY:${TARGET_NAME},SOURCES>,\n>")

file(GENERATE
    OUTPUT "${CMAKE_CURRENT_SOURCE_DIR}/compile_flags.txt"
    CONTENT "${LSP_FLAGS}\n"
)

