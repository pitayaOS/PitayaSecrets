/* Copyright 2026 Alex Garcia
 * SPDX-License-Identifier: Apache-2.0
 * Module.c: the extension's name and version for the kernel, the same as in Info.plist, and what libkmod asks for. libkmod has _start and _stop. */
#include <mach/mach_types.h>

extern kern_return_t _start(kmod_info_t *, void *);
extern kern_return_t _stop(kmod_info_t *, void *);
__attribute__((visibility("default"))) KMOD_EXPLICIT_DECL(com.apple.iokit.AppleVirtIOStorage, "1.0.3", _start, _stop)
__private_extern__ kmod_start_func_t *_realmain = 0;
__private_extern__ kmod_stop_func_t *_antimain = 0;
__private_extern__ int _kext_apple_cc = __APPLE_CC__;
