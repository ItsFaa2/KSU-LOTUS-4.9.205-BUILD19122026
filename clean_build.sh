#!/usr/bin/env bash

cd ~/kernel-source/cactus || exit 1

test -f out/.config || exit 1

LOG="$HOME/kernel-source/build-clean.log"
EXIT_FILE="$HOME/kernel-source/build-clean.exit"

echo "===== CONFIG SNAPSHOT ====="
sha256sum out/.config

echo
echo "===== DTC ====="
/usr/bin/dtc --version

echo
echo "===== BUILD START ====="

make -j1 O=out ARCH=arm64 \
    CC=clang-13 \
    LD=ld.lld-13 \
    AR=llvm-ar-13 \
    NM=llvm-nm-13 \
    OBJCOPY=llvm-objcopy-13 \
    OBJDUMP=llvm-objdump-13 \
    STRIP=llvm-strip-13 \
    DTC=/usr/bin/dtc \
    LLVM=1 LLVM_IAS=1 \
    CROSS_COMPILE=aarch64-linux-gnu- \
    CROSS_COMPILE_ARM32=arm-linux-gnueabihf- \
    Image dtbs > "$LOG" 2>&1

BUILD_STATUS=$?

printf '%s\n' "$BUILD_STATUS" > "$EXIT_FILE"

echo
echo "===== BUILD RESULT ====="
echo "Exit code: $BUILD_STATUS"
tail -60 "$LOG"

exit "$BUILD_STATUS"

