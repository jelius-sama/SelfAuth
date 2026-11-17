cmake_minimum_required(VERSION 3.29)
project(SelfAuth LANGUAGES Swift C)

set(TARGET_NAME "SelfAuth")

set(CMAKE_POSITION_INDEPENDENT_CODE ON)
set(CMAKE_EXPORT_COMPILE_COMMANDS ON)

find_package(OpenSSL REQUIRED)
add_subdirectory(lib/cutil EXCLUDE_FROM_ALL)

get_target_property(CUTIL_SOURCES cutil SOURCES)
set(CUTIL_ABS_SOURCES "")
foreach(src IN LISTS CUTIL_SOURCES)
    list(APPEND CUTIL_ABS_SOURCES "${CMAKE_CURRENT_SOURCE_DIR}/lib/cutil/${src}")
endforeach()

# Resolve cutil's generated include directory and generate module.modulemap in the build folder
set(CUTIL_INCLUDE_DIR "${CMAKE_CURRENT_BINARY_DIR}/lib/cutil/include")
configure_file(
    "${CMAKE_CURRENT_SOURCE_DIR}/module.modulemap.in"
    "${CMAKE_CURRENT_BINARY_DIR}/module.modulemap"
    @ONLY
)

add_executable(${TARGET_NAME}
    src/main.swift
    src/server.c
    ${CUTIL_ABS_SOURCES}
)

# Ensure cutil generates cutil.h before SelfAuth compiles Swift modules
add_dependencies(${TARGET_NAME} cutil)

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
    "SHELL:-Xlinker -l_FoundationCollections"
    "SHELL:-Xlinker -lCoreFoundation"
    "SHELL:-Xlinker -lFoundationInternationalization"
    "SHELL:-Xlinker -l_FoundationICU"
    "SHELL:-Xlinker -l_FoundationCShims"
    "SHELL:-Xlinker -lswiftSynchronization"
    "SHELL:-Xlinker -lswift_RegexParser"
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

target_link_libraries(${TARGET_NAME} PRIVATE 
    OpenSSL::SSL
    OpenSSL::Crypto
)

# Point Swift exclusively to src/ and cutil's generated include dir,
# using the generated module.modulemap inside the build folder.
target_compile_options(${TARGET_NAME} PRIVATE
    "$<$<COMPILE_LANGUAGE:Swift>:SHELL:-Xcc -I${CMAKE_CURRENT_SOURCE_DIR}/src>"
    "$<$<COMPILE_LANGUAGE:Swift>:SHELL:-Xcc -I${CUTIL_INCLUDE_DIR}>"
    "$<$<COMPILE_LANGUAGE:Swift>:SHELL:-Xcc -fmodule-map-file=${CMAKE_CURRENT_BINARY_DIR}/module.modulemap>"
    "$<$<COMPILE_LANGUAGE:Swift>:-index-store-path;${CMAKE_CURRENT_BINARY_DIR}/.index>"
)

set(SWIFT_SOURCES "$<FILTER:$<TARGET_PROPERTY:${TARGET_NAME},SOURCES>,INCLUDE,\\.swift$>")

# for autocomplete and LSP service
set(LSP_FLAGS_LIST
    "-working-directory"
    "${CMAKE_CURRENT_SOURCE_DIR}"
    "-module-name"
    "${TARGET_NAME}"
    "-index-store-path"
    "${CMAKE_CURRENT_BINARY_DIR}/.index"
    "-Xcc"
    "-I${CMAKE_CURRENT_SOURCE_DIR}/src"
    "-Xcc"
    "-I${CUTIL_INCLUDE_DIR}"
    "-Xcc"
    "-fmodule-map-file=${CMAKE_CURRENT_BINARY_DIR}/module.modulemap"
    "${CMAKE_CURRENT_SOURCE_DIR}/src/main.swift"
)

string(JOIN "\n" LSP_FLAGS_CONTENT ${LSP_FLAGS_LIST})

file(GENERATE
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/compile_flags.txt"
    CONTENT "${LSP_FLAGS_CONTENT}\n"
)
