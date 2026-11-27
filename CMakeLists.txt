# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>

cmake_minimum_required(VERSION 3.29)
project(SelfAuth LANGUAGES Swift C)

set(TARGET_NAME "SelfAuth")
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(OpenSSL REQUIRED)
find_program(RUSTC_EXECUTABLE rustc REQUIRED)
find_program(MAKE_EXECUTABLE make REQUIRED)

# C Utilities library
add_subdirectory(lib/cutil EXCLUDE_FROM_ALL)
set(CUTIL_INCLUDE_DIR "${CMAKE_CURRENT_BINARY_DIR}/lib/cutil/include")

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/module.modulemap.in"
    "${CMAKE_CURRENT_BINARY_DIR}/module.modulemap"
    @ONLY
)

# Rust Web Asset Bundler (lib/web)
set(WEB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/lib/web")
set(BUNDLER_RS "${WEB_DIR}/bundler.rs")
set(BUILD_RS "${WEB_DIR}/build.rs")
set(BUILD_RS_BIN "${CMAKE_CURRENT_BINARY_DIR}/web_build_rs")
set(WEB_GEN_DIR "${CMAKE_CURRENT_BINARY_DIR}/web_gen")
set(BUNDLER_LIB "${CMAKE_CURRENT_BINARY_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}web_bundler${CMAKE_STATIC_LIBRARY_SUFFIX}")

add_custom_command(
    OUTPUT "${BUILD_RS_BIN}"
    COMMAND "${RUSTC_EXECUTABLE}" -O "${BUILD_RS}" -o "${BUILD_RS_BIN}"
    DEPENDS "${BUILD_RS}"
    COMMENT "Compiling Rust web asset generator (build.rs)"
    VERBATIM
)

# Add web source globs (e.g., "${WEB_DIR}/src/*") to DEPENDS so incremental
# builds only re-bundle when frontend or Rust bundler inputs actually change.
add_custom_command(
    OUTPUT "${BUNDLER_LIB}"
    COMMAND "${MAKE_EXECUTABLE}" -C "${WEB_DIR}" all
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${WEB_GEN_DIR}"
    COMMAND "${CMAKE_COMMAND}" -E env
        "CARGO_MANIFEST_DIR=${WEB_DIR}"
        "OUT_DIR=${WEB_GEN_DIR}"
        "BUNDLER_RS=${BUNDLER_RS}"
        "BUNDLER_LIB=${BUNDLER_LIB}"
        "RUSTC=${RUSTC_EXECUTABLE}"
        "${BUILD_RS_BIN}"
    DEPENDS
        "${BUILD_RS_BIN}"
        "${BUNDLER_RS}"
        "${WEB_DIR}/Makefile"
        "${WEB_DIR}/package.json"
    COMMENT "Building web assets and Rust bundler"
    VERBATIM
)

add_custom_target(web_bundler_build DEPENDS "${BUNDLER_LIB}")

add_library(web_bundler STATIC IMPORTED GLOBAL)
set_target_properties(web_bundler PROPERTIES
    IMPORTED_LOCATION "${BUNDLER_LIB}"
    INTERFACE_INCLUDE_DIRECTORIES "${WEB_DIR}"
)
add_dependencies(web_bundler web_bundler_build)

# Main Executable
file(GLOB_RECURSE JasonSources CONFIGURE_DEPENDS "lib/Jason/*.swift")
add_executable(${TARGET_NAME}
    src/main.swift
    src/server.c
    src/router.swift
    src/routes.swift
    src/parser.c
    src/shim.swift
    src/logger.swift
    src/handler/handler.swift
    src/handler/test/test.swift
    src/handler/auth/auth.swift
    src/handler/auth/signin.swift
    src/handler/auth/pow.swift
    src/handler/auth/otp.swift
    src/handler/web/web.swift
    src/util/json.swift
    ${JasonSources}
)

target_include_directories(${TARGET_NAME} SYSTEM PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/lib/fio"
)

target_include_directories(${TARGET_NAME} BEFORE PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
)

# Single source of truth for flags shared between swiftc and SourceKit-LSP
set(SWIFT_SHARED_FLAGS
    "-index-store-path" "${CMAKE_CURRENT_BINARY_DIR}/.index"
    "-Xcc" "-I${CMAKE_CURRENT_SOURCE_DIR}/src"
    "-Xcc" "-I${CUTIL_INCLUDE_DIR}"
    "-Xcc" "-fmodule-map-file=${CMAKE_CURRENT_BINARY_DIR}/module.modulemap"
)
string(JOIN " " SWIFT_SHARED_FLAGS_SHELL ${SWIFT_SHARED_FLAGS})

target_compile_options(${TARGET_NAME} PRIVATE
    "$<$<COMPILE_LANGUAGE:Swift>:-parse-as-library>"
    "$<$<AND:$<COMPILE_LANGUAGE:Swift>,$<CONFIG:Debug>>:-g>"
    "$<$<AND:$<COMPILE_LANGUAGE:Swift>,$<NOT:$<CONFIG:Debug>>>:-O;-gnone;-wmo>"
    "$<$<COMPILE_LANGUAGE:Swift>:SHELL:${SWIFT_SHARED_FLAGS_SHELL}>"
)

target_link_options(${TARGET_NAME} PRIVATE
    -static-stdlib
    -use-ld=lld
    "$<$<NOT:$<CONFIG:Debug>>:SHELL:-Xlinker --gc-sections>"
    "$<$<NOT:$<CONFIG:Debug>>:SHELL:-Xlinker -s>"
)

target_link_libraries(${TARGET_NAME} PRIVATE
    cutil
    OpenSSL::SSL
    OpenSSL::Crypto
    web_bundler
    # TODO: replace Foundation with cJSON in the next commit
    CoreFoundation
    _FoundationICU
    _FoundationCollections
    _FoundationCShims
    swift_RegexParser
    swiftSynchronization
    swiftObservation
)

# LSP Integration (SourceKit-LSP & clangd)
set(SWIFT_SOURCES "$<FILTER:$<TARGET_PROPERTY:${TARGET_NAME},SOURCES>,INCLUDE,\\.swift$>")
set(SWIFT_SOURCES_JOINED "$<JOIN:${SWIFT_SOURCES},\n>")

set(LSP_FLAGS_LIST
    "-working-directory"
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "-module-name"
    "${TARGET_NAME}"
    ${SWIFT_SHARED_FLAGS}
)
string(JOIN "\n" LSP_FLAGS_CONTENT ${LSP_FLAGS_LIST})

file(GENERATE
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/compile_flags.txt"
    CONTENT "${LSP_FLAGS_CONTENT}\n${SWIFT_SOURCES_JOINED}\n"
)

# clangd fails if it parses swiftc entries in compile_commands.json
find_program(JQ_BIN jq)
if(JQ_BIN)
    add_custom_target(SanitizeLSP ALL
        COMMAND "${JQ_BIN}" "map(select(.file | endswith(\".swift\") | not))" compile_commands.json > cc_clean.json
        COMMAND "${CMAKE_COMMAND}" -E rename cc_clean.json compile_commands.json
        WORKING_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}"
        COMMENT "Scrubbing Swift entries from compile_commands.json for clangd"
        VERBATIM
    )
    add_dependencies(${TARGET_NAME} SanitizeLSP)
else()
    message(WARNING "jq is required to sanitize compile_commands.json for clangd.")
endif()
