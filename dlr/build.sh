#!/bin/bash

# DLR Builder Script
# Build downloader binaries for all architectures

CC="gcc"
CFLAGS="-static -O2 -s"
DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
OUTDIR="$DIR/release"

mkdir -p "$OUTDIR"

# Build for x86
$CC $CFLAGS -o "$OUTDIR/dlr.x86" -DARCH="x86" -m32 main.c 2>/dev/null || echo "x86 build failed (no 32-bit support)"

# Build for x86_64
$CC $CFLAGS -o "$OUTDIR/dlr.x86_64" -DARCH="x86_64" main.c 2>/dev/null || echo "x86_64 build failed"

# Build for ARM (requires cross compiler)
# arm-linux-gnueabihf-gcc $CFLAGS -o "$OUTDIR/dlr.arm" -DARCH="arm" main.c 2>/dev/null || echo "arm build failed (no cross compiler)"

# Build for MIPS (requires cross compiler)
# mips-linux-gnu-gcc $CFLAGS -o "$OUTDIR/dlr.mips" -DARCH="mips" main.c 2>/dev/null || echo "mips build failed (no cross compiler)"

# Check results
echo "=== DLR BUILDS ==="
ls -la "$OUTDIR/" 2>/dev/null || echo "No builds"
