cmake_minimum_required(VERSION 3.13)

set(PICO_BOARD pico2_w)
include(pico_sdk_import.cmake)

project(rp2350_zerotrust C CXX ASM)
set(CMAKE_C_STANDARD 11)
set(CMAKE_CXX_STANDARD 17)

pico_sdk_init()

add_executable(rp2350_zerotrust
    main.c
)

pico_enable_stdio_usb(rp2350_zerotrust 1)
pico_enable_stdio_uart(rp2350_zerotrust 0)

target_link_libraries(rp2350_zerotrust
    pico_stdlib
    pico_sha256
    pico_rand
)

pico_add_extra_outputs(rp2350_zerotrust)
