# NOTE: Stuff to note:
# 1.0:  LSP integration are enabled by default and cannot be user manipulated at the moment
# 2.0:  There are two LSP integrations, one is `{CMAKE_CURRENT_BINARY_DIR}/compile_flags.txt`
#       and another one is `{CMAKE_CURRENT_BINARY_DIR}/compile_commands.json`
# 2.5:  The former is for `swift` and the later is for `C`, the codebase is mostly a mix of
#       both language. Rust was also introduced later in `lib/web` to pack static assets to
#       `rodata` as it has native support for it.
# 3.0:  Always use `meson` (`-G Ninja` flag) as the build backend because CMAKE's `make`
#       backend does not yet support swift integration.
# 4.0:  `-DCMAKE_BUILD_TYPE` flag with value of "Debug", "RelWithDebInfo", or "Release" is
#       supported and is used to determine the optimization level and if the executable be
#       stripped.
# 5.0:  Everything under `lib/` is statically linked with the application and MUST be
#       statically linked as per project guidelines. Standard system libraries (ssl, crypto)
#       may be dynamically linked. Swift standard library is NOT consider "Standard System
#       library" and is thus statically linked.
# 5.1:  Usage of `Foundation` is not necessarily restricted, however it is maintained so
#       that it is only used only if it absolutely must be, so far there is not an absolute
#       need for it and therefore hasn't been used. C based light weight alternatives are used.
# 6.0:  CMAKE does NOT manage dependencies under `web/lib` so after configuring cmake, make
#       sure to run `npm ci --prefix ./lib/web` once to install npm dependencies required to
#       transpile web assets which are then packed to `rodata` by rust, `web/lib` uses `make`,
#       after installing deps, a simple `make all` transpiles the high level source code into
#       browser compatible JavaScript code under `web/lib/dist`.
# 6.1:  You needn't run `make all` manually `cmake --build build` does it anyways.
# 7.0:  LSP integration file must remain separate as using one for both and trip the LSP server.
# 7.1:  A `.clangd` file in project root, configures the LSP to use the `compile_commands.json`
#       file under `build/` directory, if you used a different directory when configuring `cmake`
#       make sure to update your local `.clangd` file as well. It is not yet migrated to be a
#       `.clangd.in` file to generate the `.clangd` file dynamically and kept simple.
# 7.2:  A symlink pointing at `build/compile_flags.txt` is present in the project root for swift's
#       LSP, same as `clangd`, if you used a different build directory during configuration of
#       CMAKE, make sure to delete the symlink and relink to the correct file under your local
#       environment.
# 8.0:  The rust code under `lib/web` includes a `build.rs` which is used to probe the files
#       that needs to be packed into `rodata` at compile time.
# 8.1:  `assets.rs` is generated with file index from the probed data.
# 8.2:  `web/lib/bundler.rs` finally does the actual packing of all the indexed files.
# 8.3:  A header file at `web/lib/bundler.h` provides the API to access the contents of the files
#       in C or Swift.
# 9.0:  `module.modulemap.in` in the project root is used to provide Swift access to C APIs
#       through simple import statements, it includes multiple modules with different headers.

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

find_program(RUSTC_EXECUTABLE rustc REQUIRED)
find_program(MAKE_EXECUTABLE make REQUIRED)

set(WEB_DIR "${CMAKE_CURRENT_SOURCE_DIR}/lib/web")
set(BUNDLER_RS "${WEB_DIR}/bundler.rs")
set(BUILD_RS "${WEB_DIR}/build.rs")
set(BUILD_RS_BIN "${CMAKE_CURRENT_BINARY_DIR}/web_build_rs")
set(WEB_GEN_DIR "${CMAKE_CURRENT_BINARY_DIR}/web_gen")
set(BUNDLER_LIB "${CMAKE_CURRENT_BINARY_DIR}/${CMAKE_STATIC_LIBRARY_PREFIX}web_bundler${CMAKE_STATIC_LIBRARY_SUFFIX}")

# Compile build.rs once
add_custom_command(
    OUTPUT "${BUILD_RS_BIN}"
    COMMAND "${RUSTC_EXECUTABLE}"
        -O
        "${BUILD_RS}"
        -o "${BUILD_RS_BIN}"
    DEPENDS "${BUILD_RS}"
    COMMENT "Compiling Rust web asset generator (build.rs)"
    VERBATIM
)

# Run make all, then let web_build_rs rebuild libweb_bundler.a only if needed
add_custom_target(web_bundler_build
    BYPRODUCTS "${BUNDLER_LIB}"
    COMMAND "${MAKE_EXECUTABLE}" -C "${WEB_DIR}" all
    COMMAND "${CMAKE_COMMAND}" -E make_directory "${WEB_GEN_DIR}"
    COMMAND "${CMAKE_COMMAND}" -E env
        "CARGO_MANIFEST_DIR=${WEB_DIR}"
        "OUT_DIR=${WEB_GEN_DIR}"
        "BUNDLER_RS=${BUNDLER_RS}"
        "BUNDLER_LIB=${BUNDLER_LIB}"
        "RUSTC=${RUSTC_EXECUTABLE}"
        "${BUILD_RS_BIN}"
    DEPENDS "${BUILD_RS_BIN}"
    COMMENT "Checking web assets and Rust bundler"
    VERBATIM
)

add_library(web_bundler STATIC IMPORTED GLOBAL)
set_target_properties(web_bundler PROPERTIES
    IMPORTED_LOCATION "${BUNDLER_LIB}"
    INTERFACE_INCLUDE_DIRECTORIES "${WEB_DIR}"
)
add_dependencies(web_bundler web_bundler_build)

add_executable(${TARGET_NAME}
    src/main.swift
    src/server.c
    src/router.swift
    src/routes.swift
    src/parser.c
    src/shim.swift
    src/logger.swift
    src/handler/test/test.swift
    src/handler/auth/signin.swift
    src/handler/auth/pow.swift
    src/handler/auth/otp.swift
    src/handler/auth/auth.swift
    src/handler/web/web.swift
    src/handler/handler.swift
    ${CUTIL_ABS_SOURCES}
)

# Ensure cutil generates cutil.h before SelfAuth compiles Swift modules
add_dependencies(${TARGET_NAME} cutil)

target_include_directories(${TARGET_NAME} SYSTEM PRIVATE
    ${CMAKE_CURRENT_SOURCE_DIR}/lib/fio
)

target_include_directories(${TARGET_NAME} BEFORE PRIVATE
    "$<$<COMPILE_LANGUAGE:C>:${CUTIL_INCLUDE_DIR}>"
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

target_link_libraries(${TARGET_NAME} PRIVATE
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

# Point Swift exclusively to src/ and cutil's generated include dir,
# using the generated module.modulemap inside the build folder.
target_compile_options(${TARGET_NAME} PRIVATE
    "$<$<COMPILE_LANGUAGE:Swift>:SHELL:-Xcc -I${CMAKE_CURRENT_SOURCE_DIR}/src>"
    "$<$<COMPILE_LANGUAGE:Swift>:SHELL:-Xcc -I${CUTIL_INCLUDE_DIR}>"
    "$<$<COMPILE_LANGUAGE:Swift>:SHELL:-Xcc -fmodule-map-file=${CMAKE_CURRENT_BINARY_DIR}/module.modulemap>"
    "$<$<COMPILE_LANGUAGE:Swift>:-index-store-path;${CMAKE_CURRENT_BINARY_DIR}/.index>"
)

# Filter all Swift sources from the target
set(SWIFT_SOURCES "$<FILTER:$<TARGET_PROPERTY:${TARGET_NAME},SOURCES>,INCLUDE,\\.swift$>")

# Join the list of Swift files with newlines so they format correctly in compile_flags.txt
set(SWIFT_SOURCES_JOINED "$<JOIN:${SWIFT_SOURCES},\n>")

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
)

string(JOIN "\n" LSP_FLAGS_CONTENT ${LSP_FLAGS_LIST})

file(GENERATE
    OUTPUT "${CMAKE_CURRENT_BINARY_DIR}/compile_flags.txt"
    CONTENT "${LSP_FLAGS_CONTENT}\n${SWIFT_SOURCES_JOINED}\n"
)

# clangd reports error if it parses swiftc flags. Since CMake doesn't let us disable
# JSON generation for specific files in a mixed target, we scrub them out via jq.
find_program(JQ_BIN jq)
if(JQ_BIN)
    add_custom_target(SanitizeLSP ALL
        COMMAND ${JQ_BIN} "map(select(.file | endswith(\".swift\") | not))" compile_commands.json > cc_clean.json
        COMMAND mv cc_clean.json compile_commands.json
        WORKING_DIRECTORY ${CMAKE_CURRENT_BINARY_DIR}
        COMMENT "Scrubbing Swift entries from compile_commands.json for clangd..."
        VERBATIM
    )
    add_dependencies(${TARGET_NAME} SanitizeLSP)
else()
    message(WARNING "jq is required to sanitize compile_commands.json for clangd.")
endif()
