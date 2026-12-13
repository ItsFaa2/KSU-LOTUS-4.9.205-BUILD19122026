#!/usr/bin/env bash
# SETUP
export TMPDIR=/tmp

# BUILD
make -j1 \
    O=out \
    ARCH=arm64 \
    CC=clang-13 \
    LD=ld.lld-13 \
    AR=llvm-ar-13 \
    NM=llvm-nm-13 \
    OBJCOPY=llvm-objcopy-13 \
    OBJDUMP=llvm-objdump-13 \
    STRIP=llvm-strip-13 \
    LLVM=1 \
    LLVM_IAS=1 \
    CROSS_COMPILE=aarch64-linux-gnu- \
    CROSS_COMPILE_ARM32=arm-linux-gnueabihf- \
    Image > ~/kernel-source/build.log 2>&1
