cmake_minimum_required(VERSION 3.15)

project(AES_TOOLS LANGUAGES CXX)

set(CMAKE_CXX_STANDARD 17)
set(CMAKE_CXX_STANDARD_REQUIRED True)

add_executable(${PROJECT_NAME}
    AES_Cryptopp.cpp
    aes_kat.cpp
    aes_helpers.cpp
    aes_common.h
)

target_include_directories(${PROJECT_NAME} PRIVATE
    "${CMAKE_CURRENT_SOURCE_DIR}/include/cryptopp"
)

if(MSVC)
    # Kiểm tra 64-bit
    if(NOT CMAKE_SIZEOF_VOID_P EQUAL 8)
        message(FATAL_ERROR "This project requires 64-bit build. Use -A x64")
    endif()

    target_link_directories(${PROJECT_NAME} PRIVATE 
        "${CMAKE_CURRENT_SOURCE_DIR}/lib/cryptopp/msvc"
    )
    
    target_link_libraries(${PROJECT_NAME} PRIVATE cryptlib)

    set_property(TARGET ${PROJECT_NAME} PROPERTY
        MSVC_RUNTIME_LIBRARY "MultiThreaded$<$<CONFIG:Debug>:Debug>")

    target_compile_options(${PROJECT_NAME} PRIVATE /EHsc /W4)
    target_compile_definitions(${PROJECT_NAME} PRIVATE _WIN32_WINNT=0x0A00)

elseif(CMAKE_CXX_COMPILER_ID MATCHES "Clang")
    target_link_libraries(${PROJECT_NAME} PRIVATE 
        "${CMAKE_CURRENT_SOURCE_DIR}/lib/cryptopp/clang/libcryptopp.a"
        pthread
    )
    target_compile_options(${PROJECT_NAME} PRIVATE -Wall)
    target_compile_definitions(${PROJECT_NAME} PRIVATE _WIN32_WINNT=0x0A00)

elseif(CMAKE_CXX_COMPILER_ID MATCHES "GNU")
    target_link_libraries(${PROJECT_NAME} PRIVATE 
        "${CMAKE_CURRENT_SOURCE_DIR}/lib/cryptopp/gcc/libcryptopp.a"
    )
    target_compile_options(${PROJECT_NAME} PRIVATE -Wall)
    target_compile_definitions(${PROJECT_NAME} PRIVATE _WIN32_WINNT=0x0A00)
    
else()
    message(WARNING "Cannot find the current compiler (MSVC/GNU/Clang).")
    target_link_libraries(${PROJECT_NAME} PRIVATE cryptopp)
endif()

add_custom_command(TARGET ${PROJECT_NAME} POST_BUILD
    COMMAND ${CMAKE_COMMAND} -E echo "Build ${PROJECT_NAME} completely."
)