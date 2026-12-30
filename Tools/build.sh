#!/bin/bash
# Copyright 2026 Alex Garcia
# SPDX-License-Identifier: Apache-2.0
# build.sh:       build/PitayaSecrets.kext, for a kernel collection with Apple's IONVMeFamily, and build/without-nvme/PitayaSecrets.kext, for one without
# build.sh test:  the tests, on this Mac
# Needs Xcode or the Command Line Tools
set -euo pipefail; cd "$(dirname "$0")/.."
sdk=$(xcrun --sdk macosx --show-sdk-path) || { echo "no SDK: install Xcode, or the Command Line Tools with xcode-select --install"; exit 1; }
mkdir -p build/obj

if [ "${1:-}" = test ]; then
    xcrun clang++ -std=gnu++17 -g -O1 -Wall -Wextra -Wno-unused-parameter -Wno-inconsistent-missing-override -isysroot "$sdk" -fsanitize=address,undefined -fno-sanitize-recover=all \
        -ITests/Kernel Tests/PitayaSecretsTests.cpp -framework CoreFoundation -o build/PitayaSecretsTests
    exec build/PitayaSecretsTests
fi
[ $# = 0 ] || { sed -n 4,5p Tools/build.sh; exit 2; }

headers="$sdk/System/Library/Frameworks/Kernel.framework/Headers"; [ -d "$headers" ] || { echo "no headers for kernel extensions in $sdk"; exit 1; }
target=(-arch arm64e -mmacosx-version-min=26.0 -isysroot "$sdk")
# The kernel's own code: no floating point registers, no C library
flags=("${target[@]}" -mcpu=apple-a12 -mgeneral-regs-only -mkernel -nostdinc -I"$headers" -DKERNEL -DKERNEL_PRIVATE -DDRIVER_PRIVATE -DAPPLE -DNeXT
    -fno-builtin -fno-common -O2 -Wall -Wno-inconsistent-missing-override -Wno-deprecated-declarations)
xcrun clang "${flags[@]}" -c PitayaSecrets/Module.c -o build/obj/Module.o
xcrun clang++ "${flags[@]}" -std=gnu++17 -fapple-kext -fno-exceptions -fno-rtti -c PitayaSecrets/PitayaSecrets.cpp -o build/obj/PitayaSecrets.o
# The SDK's libkmod.a is made for the SDK's own version of macOS, and the linker says so
xcrun clang++ "${target[@]}" -nostdlib -Xlinker -kext -Xlinker -export_dynamic -lkmodc++ -lkmod -lcc_kext build/obj/PitayaSecrets.o build/obj/Module.o -o build/obj/PitayaSecrets \
    2>&1 | { grep -v 'libkmod.*was built for newer' || true; }

bundle() {      # bundle <folder> [key of Info.plist to leave out]
    local said kext="$1/PitayaSecrets.kext"; rm -rf "$kext"; mkdir -p "$kext/Contents/MacOS"
    cp build/obj/PitayaSecrets "$kext/Contents/MacOS/"; plutil -convert xml1 -o "$kext/Contents/Info.plist" PitayaSecrets/Info.plist
    [ $# = 1 ] || /usr/libexec/PlistBuddy -c "Delete $2" "$kext/Contents/Info.plist"
    said=$(codesign --force --sign - "$kext" 2>&1) || { echo "$said"; exit 1; }
    codesign --verify "$kext"; echo "$kext"
}
bundle build
bundle build/without-nvme :OSBundleLibraries:com.apple.iokit.IONVMeFamily
