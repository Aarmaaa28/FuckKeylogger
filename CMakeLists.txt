cmake_minimum_required(VERSION 3.21.0)
set(CMAKE_C_STANDARD 11)
set(CMAKE_C_STANDARD_REQUIRED ON)
set(CMAKE_CXX_STANDARD 20)
set(CMAKE_CXX_STANDARD_REQUIRED ON)
set(CMAKE_CXX_SCAN_FOR_MODULES 0)

project(FuckKeylogger VERSION 1.0.0)

# Keep size flags on dependencies and stricter warnings on FuckKeylogger itself.
add_compile_options(
    -ffunction-sections
    -fdata-sections
    -ffile-prefix-map=${CMAKE_SOURCE_DIR}=.
)

# select the inline-hook backend that matches the target abi.
set(FUCKKEYLOGGER_HOOK_BACKEND_SOURCES)
if(ANDROID_ABI STREQUAL "armeabi-v7a")
    list(APPEND FUCKKEYLOGGER_HOOK_BACKEND_SOURCES
        cpp/hook/backend32/inlineHook.c
        cpp/hook/backend32/relocate.c)
elseif(ANDROID_ABI STREQUAL "arm64-v8a")
    list(APPEND FUCKKEYLOGGER_HOOK_BACKEND_SOURCES
        cpp/hook/backend64/And64InlineHook.cpp)
else()
    message(FATAL_ERROR "FuckKeylogger supports only armeabi-v7a and arm64-v8a; got '${ANDROID_ABI}'.")
endif()

add_library(FuckKeylogger SHARED
    cpp/security/standalone/FuckKeyloggerCore.cpp
    cpp/security/standalone/FuckKeyloggerCAPI.cpp
    cpp/security/standalone/FuckKeyloggerConnection.cpp
    cpp/security/standalone/FuckKeyloggerHttp.cpp
    cpp/security/standalone/FuckKeyloggerHooks.cpp
    cpp/security/standalone/FuckKeyloggerMain.cpp
    cpp/security/standalone/SHA256.cpp
    ${FUCKKEYLOGGER_HOOK_BACKEND_SOURCES}
    cpp/hook/monethook.cpp
)

target_compile_options(FuckKeylogger PRIVATE
    -Wall
    -Wshadow
    -Wformat=2
    -Werror=format-security
    "$<$<COMPILE_LANGUAGE:CXX>:-fno-rtti>"
    "$<$<COMPILE_LANGUAGE:CXX>:-fexceptions>"
    "$<$<AND:$<COMPILE_LANGUAGE:CXX>,$<CXX_COMPILER_ID:Clang>>:-Wno-unused-private-field>"
)

target_link_options(FuckKeylogger PRIVATE
    -Wl,-z,relro
    -Wl,-z,now
    -Wl,-z,noexecstack
)

if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug")
    target_compile_options(FuckKeylogger PRIVATE
        -fstack-protector-strong
        -D_FORTIFY_SOURCE=2
    )
endif()

if(ANDROID_ABI STREQUAL "armeabi-v7a")
    target_compile_options(FuckKeylogger PRIVATE -mfloat-abi=softfp)
elseif(ANDROID_ABI STREQUAL "arm64-v8a")
    target_link_options(FuckKeylogger PRIVATE
        -Wl,-z,max-page-size=16384
        -Wl,-z,common-page-size=16384)
endif()

if(NOT CMAKE_BUILD_TYPE STREQUAL "Debug" AND NOT CMAKE_BUILD_TYPE STREQUAL "RelWithDebInfo")
    target_compile_options(FuckKeylogger PRIVATE -fvisibility=hidden
        "$<$<COMPILE_LANGUAGE:CXX>:-fvisibility-inlines-hidden>")
    target_link_options(FuckKeylogger PRIVATE -Wl,--gc-sections,--strip-all,--exclude-libs,ALL)
else()
    target_link_options(FuckKeylogger PRIVATE -Wl,--gc-sections)
endif()

target_include_directories(FuckKeylogger PRIVATE
    ${PROJECT_SOURCE_DIR}/cpp
    ${PROJECT_SOURCE_DIR}/lib
    ${PROJECT_SOURCE_DIR}/lib/lua
)
target_link_libraries(FuckKeylogger PRIVATE log dl)
target_compile_definitions(FuckKeylogger PRIVATE
    "PROJECT_VERSION=\"${PROJECT_VERSION}\"")
