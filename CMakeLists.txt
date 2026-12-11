# SPDX-License-Identifier: AGPL-3.0-or-later
# Copyright (C) 2026 Jelius Basumatary <personal@jelius.dev>

cmake_minimum_required(VERSION 3.29)
project(SelfAuth VERSION 2.2.0 LANGUAGES Swift C)

set(TARGET_NAME "SelfAuth")
set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)
set(CMAKE_C_STANDARD 23)
set(CMAKE_C_STANDARD_REQUIRED ON)

find_package(OpenSSL REQUIRED)
find_package(Threads REQUIRED)
find_program(RUSTC_EXECUTABLE rustc REQUIRED)
find_program(MAKE_EXECUTABLE make REQUIRED)
find_program(GO_EXECUTABLE go REQUIRED)

if(CMAKE_BUILD_TYPE MATCHES "^(Release|RelWithDebInfo)$")
    set(SELFAUTH_IS_DEBUG 0)
else()
    set(SELFAUTH_IS_DEBUG 1)
endif()

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/app.h.in"
    "${CMAKE_CURRENT_BINARY_DIR}/include/app.h"
    @ONLY
)
file(MAKE_DIRECTORY "${CMAKE_CURRENT_BINARY_DIR}/runtime")

# C Utilities library
add_subdirectory(lib/cutil EXCLUDE_FROM_ALL)
set(CUTIL_INCLUDE_DIR "${CMAKE_CURRENT_BINARY_DIR}/lib/cutil/include")

configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/module.modulemap.in"
    "${CMAKE_CURRENT_BINARY_DIR}/module.modulemap"
    @ONLY
)

# Mailer Go C-FFI Library (delegated to lib/libmailer/Makefile)
set(MAILER_SRC_DIR "${CMAKE_CURRENT_SOURCE_DIR}/lib/libmailer")
set(MAILER_BUILD_DIR "${CMAKE_CURRENT_BINARY_DIR}/libmailer_build")
set(MAILER_LIB "${MAILER_BUILD_DIR}/libmailer.a")
set(MAILER_HDR_OUT "${CMAKE_CURRENT_BINARY_DIR}/include/libmailer.h")

add_custom_command(
    OUTPUT "${MAILER_LIB}" "${MAILER_HDR_OUT}"
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${MAILER_BUILD_DIR}"
    COMMAND "${CMAKE_COMMAND}" -E copy_directory "${MAILER_SRC_DIR}" "${MAILER_BUILD_DIR}"
    COMMAND "${MAKE_EXECUTABLE}" -C "${MAILER_BUILD_DIR}"
    COMMAND "${CMAKE_COMMAND}" -E copy_if_different "${MAILER_BUILD_DIR}/libmailer.h" "${MAILER_HDR_OUT}"
    COMMENT "Building libmailer (Go C-archive) and staging libmailer.h"
    VERBATIM
)

add_custom_target(libmailer_build DEPENDS "${MAILER_LIB}" "${MAILER_HDR_OUT}")
add_library(libmailer STATIC IMPORTED GLOBAL)
set_target_properties(libmailer PROPERTIES
    IMPORTED_LOCATION "${MAILER_LIB}"
    INTERFACE_INCLUDE_DIRECTORIES "${CMAKE_CURRENT_BINARY_DIR}/include"
)
add_dependencies(libmailer libmailer_build)

# Web Asset & Rust Bundler (delegated to lib/web/Makefile)
set(WEB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/lib/web")
set(WEB_GEN_DIR "${CMAKE_CURRENT_BINARY_DIR}/web_gen")
set(BUNDLER_LIB "${CMAKE_CURRENT_BINARY_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}web_bundler${CMAKE_STATIC_LIBRARY_SUFFIX}")

add_custom_target(web_bundler_build
    BYPRODUCTS "${BUNDLER_LIB}"
    COMMAND "${MAKE_EXECUTABLE}" -C "${WEB_DIR}" bundler
        "RUSTC=${RUSTC_EXECUTABLE}"
        "OUT_DIR=${WEB_GEN_DIR}"
        "BUNDLER_LIB=${BUNDLER_LIB}"
    COMMENT "Checking web assets and Rust bundler"
    VERBATIM
)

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
    src/database/migration.swift
    src/database/init.swift
    src/handler/handler.swift
    src/handler/auth/auth.swift
    src/handler/auth/cleanup.swift
    src/handler/auth/validate.swift
    src/handler/auth/logout.swift
    src/handler/auth/signin.swift
    src/handler/auth/pow.swift
    src/handler/auth/otp.swift
    src/handler/web/web.swift
    src/util/helpers.swift
    src/util/util.swift
    src/util/util.c
    src/util/json.swift
    ${JasonSources}
)

target_include_directories(${TARGET_NAME} SYSTEM PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/lib/fio"
)

target_include_directories(${TARGET_NAME} BEFORE PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/src"
    "${CMAKE_CURRENT_BINARY_DIR}/include"
)

file(REAL_PATH "${CMAKE_Swift_COMPILER}" SWIFT_REAL_COMPILER)
get_filename_component(SWIFT_BIN_DIR "${SWIFT_REAL_COMPILER}" DIRECTORY)
get_filename_component(SWIFT_PREFIX_DIR "${SWIFT_BIN_DIR}" DIRECTORY)

find_library(SWIFT_UNICODE_TABLES
    NAMES swiftUnicodeDataTables
    PATHS
        "${SWIFT_PREFIX_DIR}/lib/swift/embedded/${CMAKE_SYSTEM_PROCESSOR}-unknown-linux-gnu"
        "${SWIFT_PREFIX_DIR}/lib/swift/embedded/${CMAKE_SYSTEM_PROCESSOR}"
        "/usr/lib/swift/embedded/${CMAKE_SYSTEM_PROCESSOR}-unknown-linux-gnu"
        "/usr/lib/swift/embedded/${CMAKE_SYSTEM_PROCESSOR}"
    REQUIRED
)

# FIXME: Enable embedded mode when `Parameter packs (variadic generics)` is marked
#        "Yes" in `https://docs.swift.org/latest/documentation/embeddedswift/status/`

# Single source of truth for flags shared between swiftc and SourceKit-LSP
set(SWIFT_SHARED_FLAGS
    # "-enable-experimental-feature" "Embedded"         # FIXME refer to line number 137, uncomment this line
    "-index-store-path" "${CMAKE_CURRENT_BINARY_DIR}/.index"
    "-import-objc-header" "${CMAKE_CURRENT_BINARY_DIR}/include/app.h"
    "-Xcc" "-D_GNU_SOURCE"
    "-Xcc" "-I${CMAKE_CURRENT_SOURCE_DIR}/src"
    "-Xcc" "-I${CUTIL_INCLUDE_DIR}"
    "-Xcc" "-fmodule-map-file=${CMAKE_CURRENT_BINARY_DIR}/module.modulemap"
)
string(JOIN " " SWIFT_SHARED_FLAGS_SHELL ${SWIFT_SHARED_FLAGS})

target_compile_options(${TARGET_NAME} PRIVATE
    "$<$<COMPILE_LANGUAGE:Swift>:-parse-as-library>"
    "$<$<AND:$<COMPILE_LANGUAGE:Swift>,$<NOT:$<CONFIG:Release>>>:-g>"       # Debug or RelWithDebInfo build
    "$<$<AND:$<COMPILE_LANGUAGE:Swift>,$<NOT:$<CONFIG:Debug>>>:-O>"         # Release or RelWithDebInfo build
    # "$<$<COMPILE_LANGUAGE:Swift>:-wmo>"                                   # FIXME refer to line number 137, uncomment this line
    # "$<$<AND:$<COMPILE_LANGUAGE:Swift>,$<CONFIG:Release>>:-gnone>"        # Release build # FIXME refer to line number 137, uncomment this line 
    "$<$<AND:$<COMPILE_LANGUAGE:Swift>,$<CONFIG:Release>>:-gnone;-wmo>"     # FIXME refer to line number 137, delete this line 
    "$<$<COMPILE_LANGUAGE:Swift>:SHELL:${SWIFT_SHARED_FLAGS_SHELL}>"
)

target_link_options(${TARGET_NAME} PRIVATE
    # "SHELL:-enable-experimental-feature Embedded"     # FIXME refer to line number 137, uncomment this line 
    -static-stdlib                                      # FIXME refer to line number 137, delete this line 
    "SHELL:-Xlinker -lswift_RegexParser"
    -use-ld=lld
    "SHELL:$<$<CONFIG:Release>:-Xlinker --gc-sections>"
    "SHELL:$<$<CONFIG:Release>:-Xlinker -s>"
)

target_link_libraries(${TARGET_NAME} PRIVATE
    cutil
    OpenSSL::SSL
    OpenSSL::Crypto
    libmailer
    web_bundler
    Threads::Threads
    ${CMAKE_DL_LIBS}
    # ${SWIFT_UNICODE_TABLES}                           # FIXME refer to line number 137, uncomment this line 
    m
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
