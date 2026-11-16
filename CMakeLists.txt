cmake_minimum_required(VERSION 3.29)
project(SelfAuth LANGUAGES Swift C)

set(TARGET_NAME "SelfAuth")

set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(OpenSSL REQUIRED)



add_executable(${TARGET_NAME}
    src/main.swift
    src/server.c
)

target_include_directories(${TARGET_NAME} PRIVATE 
    ${CMAKE_CURRENT_SOURCE_DIR}/lib/fio
    ${CMAKE_CURRENT_SOURCE_DIR}/src
)

set(SWIFTFLAGS
    -parse-as-library
)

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
    list(APPEND LLDFLAGS)
endif()

target_compile_options(${TARGET_NAME} PRIVATE
    "$<$<COMPILE_LANGUAGE:Swift>:${SWIFTFLAGS}>"
)

target_link_options(${TARGET_NAME} PRIVATE ${LLDFLAGS})
# Link OpenSSL to your target executable
target_link_libraries(${TARGET_NAME} PRIVATE 
    OpenSSL::SSL
    OpenSSL::Crypto
)

# Point Swift exclusively to src/ where server.h lives. 
# No FIO_HTTP macro is injected, insulating Swift from the C macros.
target_compile_options(${TARGET_NAME} PRIVATE 
    "$<$<COMPILE_LANGUAGE:Swift>:SHELL:-Xcc -I${CMAKE_CURRENT_SOURCE_DIR}/src>"
    "$<$<COMPILE_LANGUAGE:Swift>:SHELL:-Xcc -fmodule-map-file=${CMAKE_CURRENT_SOURCE_DIR}/module.modulemap>"
    "$<$<COMPILE_LANGUAGE:Swift>:-index-store-path;${CMAKE_CURRENT_SOURCE_DIR}/.index>"
)

set(SWIFT_SOURCES "$<FILTER:$<TARGET_PROPERTY:${TARGET_NAME},SOURCES>,INCLUDE,\\.swift$>")

# for autocomplete
set(LSP_FLAGS_LIST
    "-module-name"
    "${TARGET_NAME}"
    "-index-store-path"
    "${CMAKE_CURRENT_SOURCE_DIR}/.index"
    "-Xcc"
    "-I${CMAKE_CURRENT_SOURCE_DIR}/src"
    "-Xcc"
    "-fmodule-map-file=${CMAKE_CURRENT_SOURCE_DIR}/module.modulemap"
    "$<JOIN:${SWIFT_SOURCES},\n>"
)

string(JOIN "\n" LSP_FLAGS_CONTENT ${LSP_FLAGS_LIST})

file(GENERATE
    OUTPUT "${CMAKE_CURRENT_SOURCE_DIR}/compile_flags.txt"
    CONTENT "${LSP_FLAGS_CONTENT}\n"
)
