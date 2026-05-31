cmake_minimum_required(VERSION 3.16)
project(buckler C)

set(CMAKE_C_STANDARD 11)

set(BPF_CLANG "clang" CACHE STRING "Clang compiler for BPF")
# === Settings === #
set(BPFTOOL "bpftool" CACHE STRING "Path to bpftool")
set(CONTROLLER_BIN "buckler" CACHE STRING "Output binary name")

# CI_SERVICE_NAME environment variable (as in Makefile)
if(DEFINED ENV{CI_SERVICE_NAME})
    set(CONTROLLER_BIN $ENV{CI_SERVICE_NAME})
endif()

# === Directory === #
set(BIN_DIR ${CMAKE_BINARY_DIR}/bin)
file(MAKE_DIRECTORY ${BIN_DIR})

# === BPF compile === #
set(BPF_SRC ${CMAKE_SOURCE_DIR}/src/bpf/firewall.c)
set(BPF_OBJ ${BIN_DIR}/firewall.o)
set(BPF_SKEL ${CMAKE_SOURCE_DIR}/include/firewall.skel.h)

add_custom_command(
    OUTPUT ${BPF_OBJ}
    COMMAND ${BPF_CLANG}
            -O2 -g -target bpf -D__BPF_TRACING__
            -I${CMAKE_SOURCE_DIR}/include
            -I/usr/include/x86_64-linux-gnu
            -c ${BPF_SRC} -o ${BPF_OBJ}
    DEPENDS ${BPF_SRC}
    COMMENT "Compiling BPF program: firewall.c"
)

# === Skeleton generation === #
add_custom_command(
    OUTPUT ${BPF_SKEL}
    COMMAND ${BPFTOOL} gen skeleton ${BPF_OBJ} > ${BPF_SKEL}
    DEPENDS ${BPF_OBJ}
    COMMENT "Generating BPF skeleton: firewall.skel.h"
)

# The goal is a wrapper for BPF steps
add_custom_target(bpf_build
    DEPENDS ${BPF_SKEL}
)

# === The main binary === #
set(SRCS
    src/cli.c
    src/csv.c
    src/config.c
    src/proto_parser.c
    src/toml.c
    src/map.c
    src/bpf_controller.c
)

add_executable(${CONTROLLER_BIN} ${SRCS})

# Dependency on BPF steps (skeleton must be ready before compilation)
add_dependencies(${CONTROLLER_BIN} bpf_build)

target_include_directories(${CONTROLLER_BIN} PRIVATE
    ${CMAKE_SOURCE_DIR}/include
)

target_compile_options(${CONTROLLER_BIN} PRIVATE
    -Wall -Wextra -O2 -g
)

# Linking with libbpf and libxdp
target_link_libraries(${CONTROLLER_BIN} PRIVATE
    -Wl,-Bstatic
    bpf
    xdp
    elf
    zstd
    z
    pcap
    -Wl,-Bdynamic
)
# Put the binary in bin/
set_target_properties(${CONTROLLER_BIN} PROPERTIES
    RUNTIME_OUTPUT_DIRECTORY ${BIN_DIR}
)