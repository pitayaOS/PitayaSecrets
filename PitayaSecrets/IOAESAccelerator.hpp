/* Copyright 2026 Alex Garcia
 * SPDX-License-Identifier: Apache-2.0
 * IOAESAccelerator.hpp: the class IOAESAccelerator of Apple's IOCryptoAcceleratorFamily, as a declaration. The extension links to it by the
 * methods' names, their order and the size of an object. What the methods return, and the names of parameters and fields, are ours. */
#pragma once
#include <IOKit/IOService.h>

enum IOAESOperation : int { kPitayaAESEncrypt = 0, kPitayaAESDecrypt = 1 };
struct IOAESIV { uint8_t bytes[16]; };
struct IOAESKeyData { uint32_t bits; uint8_t key[32]; uint32_t number; };       /* number 0: the key is in `key`; else one of the machine's own */
struct IOAESAcceleratorCommand;

class IOAESAccelerator : public IOService
{
	OSDeclareDefaultStructors(IOAESAccelerator)
public:
	uint8_t _fields[0x120 - sizeof(IOService)];
	virtual bool start(IOService *) APPLE_KEXT_OVERRIDE;
	virtual IOWorkLoop *getWorkLoop() const APPLE_KEXT_OVERRIDE;
	virtual IOReturn callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *) APPLE_KEXT_OVERRIDE;
	using IOService::callPlatformFunction;
	virtual uint64_t getAlgorithmName();
	virtual uint64_t performAES(void *, void *, task_t, unsigned long long, IOAESIV *, IOAESOperation, IOAESKeyData *, void (*)(void *, int), void *);
	virtual uint64_t performAES(IOMemoryDescriptor *, IOMemoryDescriptor *, unsigned long long, IOAESIV *, IOAESOperation, IOAESKeyData *, unsigned long long, unsigned long long, void (*)(void *, int), void *);
	virtual uint64_t isKeySupported(unsigned int);
	virtual uint64_t getSupportedOptions();
	virtual uint64_t performAESQuantum(IOAESAcceleratorCommand *);
	virtual uint64_t completeAESQuantum(IOAESAcceleratorCommand *);
	virtual uint64_t performImmediateAES(IOAESAcceleratorCommand *);
	virtual uint64_t disableHardwareKey(unsigned int);
	virtual uint64_t createSpecialKeys();
	virtual uint64_t _queueLocked(IOAESAcceleratorCommand *);
	virtual uint64_t _startCommand();
	virtual uint64_t _completeAES(IOAESAcceleratorCommand *);
};
