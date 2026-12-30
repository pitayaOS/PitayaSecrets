/* Copyright 2026 Alex Garcia
 * SPDX-License-Identifier: Apache-2.0
 * PitayaSecrets.cpp: what Apple's key store for virtual Macs (AppleVPKeyStore, and xART in AppleVirtualPlatform) asks of the machine:
 *  - AppleNVMeEAN: a few small records by number, which survive a restart. In a virtual Mac AppleVirtIOStorage has that class, over a device
 *    of the host; this extension has its bundle id and the functions that AppleVirtualPlatform links to.
 *  - an IOAESAccelerator: AES with a key built into the machine, known by a number. Here it is done in software, with a key from the store.
 * Apple's drivers ask before any volume is mounted, so the records show themselves only when the files are read, or cannot be used in this start.
 * The AES shows itself at once, because AppleImage4 waits for an IOAESAccelerator, and macOS mounts the volume only after that; work with a key by
 * number waits for the volume.
 * Nothing here protects anything from somebody who has the machine or its drive. */
#include <IOKit/IOLib.h>
#include <IOKit/IOMemoryDescriptor.h>
#include <IOKit/IOService.h>
#include "IOAESAccelerator.hpp"
#include "Store.hpp"

/* The records show themselves when the files are read, or when it is certain that they cannot be used in this start. */
static void
showWhenReady(void *service, wait_result_t)
{
	IOService *s = (IOService *)service;
	gStore.ready();
	s->setProperty("Kept", gStore.keeps());
	s->registerService();
	s->release();
	thread_terminate(current_thread());
}

/* The AES is there at once, and reads the key when the volume is there. */
static void
readWhenThere(void *service, wait_result_t)
{
	IOService *s = (IOService *)service;
	gStore.ready();
	s->setProperty("Kept", gStore.keeps());
	s->release();
	thread_terminate(current_thread());
}

static bool
showLater(IOService *s, thread_continue_t job = showWhenReady)
{
	thread_t t = nullptr;
	if (storeLock() == nullptr) {
		return false;
	}
	s->retain();
	if (kernel_thread_start(job, s, &t) != KERN_SUCCESS) {
		s->release();
		return false;
	}
	thread_deallocate(t);
	return true;
}

/* AppleVirtualPlatform looks for a service of the class with the NAME AppleNVMeEAN, and links to the SYMBOLS of AppleNVMeEAN, which it takes
 * from this bundle id. IONVMeFamily has a class of that name too, for a part of Apple's own drives, and two classes of one name cannot be
 * in one kernel. So the class of our service is called PitayaSecretsRecords and hangs below the class called AppleNVMeEAN: IONVMeFamily's where
 * there is one, else the empty one here. A search by name finds it both ways. Where IONVMeFamily is in the kernel collection, OSBundleLibraries
 * must name it, so that its class is there first. */
static const OSMetaClass *
eanClass(void)
{
	const OSSymbol *name = OSSymbol::withCString("AppleNVMeEAN");
	const OSMetaClass *there = name ? OSMetaClass::getMetaClassWithName(name) : nullptr;
	OSSafeReleaseNULL(name);
	return there;
}

class PitayaSecretsNoDrive : public IOService
{
	OSDeclareAbstractStructors(PitayaSecretsNoDrive)
};
OSDefineMetaClassWithInit(PitayaSecretsNoDrive, IOService, )
OSDefineAbstractStructors(PitayaSecretsNoDrive, IOService)
OSDefineOperatorMethods(PitayaSecretsNoDrive)
PitayaSecretsNoDrive::MetaClass::MetaClass() : OSMetaClass(eanClass() ? "PitayaSecretsNoDrive" : "AppleNVMeEAN", PitayaSecretsNoDrive::superClass, sizeof(PitayaSecretsNoDrive))
{
}

class AppleNVMeEAN : public IOService
{
	OSDeclareDefaultStructors(AppleNVMeEAN)
public:
	bool start(IOService *) APPLE_KEXT_OVERRIDE;
	uint32_t eanGetSize(unsigned int number);
	IOReturn eanRead(unsigned int number, void *to, unsigned int size);
	IOReturn eanWrite(unsigned int number, void *from, unsigned int size);
	IOReturn eanSwap(unsigned int a, unsigned int b);
};
OSDefineMetaClassWithInit(AppleNVMeEAN, IOService, )
OSDefineDefaultStructors(AppleNVMeEAN, IOService)
AppleNVMeEAN::MetaClass::MetaClass() : OSMetaClass("PitayaSecretsRecords", eanClass() ? eanClass() : &PitayaSecretsNoDrive::gMetaClass, sizeof(AppleNVMeEAN))
{
}

bool
AppleNVMeEAN::start(IOService *provider)
{
	const OSMetaClass *parent = getMetaClass()->getSuperClass();
	IOLog("PitayaSecrets: the records hang below %s %s\n", parent == &PitayaSecretsNoDrive::gMetaClass ? "our own" : "the drive family's", parent->getClassName());
	return IOService::start(provider) && showLater(this);
}

uint32_t
AppleNVMeEAN::eanGetSize(unsigned int number)
{
	IOLockLock(gStore.lock);
	Record *r = gStore.find(number, false);
	uint32_t size = r ? r->size : 0;
	IOLockUnlock(gStore.lock);
	IOLog("PitayaSecrets: size of %08x: %u\n", number, size);
	return size;
}

IOReturn
AppleNVMeEAN::eanRead(unsigned int number, void *to, unsigned int size)
{
	IOLockLock(gStore.lock);
	Record *r = gStore.find(number, false);
	bool good = r != nullptr && size <= r->size;
	if (good) {
		memcpy(to, r->data, size);
	}
	IOLockUnlock(gStore.lock);
	IOLog("PitayaSecrets: read %08x, %u bytes: %s\n", number, size, good ? "good" : "not there");
	return good ? kIOReturnSuccess : kIOReturnNotFound;
}

IOReturn
AppleNVMeEAN::eanWrite(unsigned int number, void *from, unsigned int size)
{
	void *data = size != 0 && size <= kRecordMax ? IOMallocData(size) : nullptr;
	if (data == nullptr) {
		return kIOReturnBadArgument;
	}
	memcpy(data, from, size);
	IOLockLock(gStore.lock);
	Record *r = gStore.find(number, true), old = {};
	bool kept = false;
	if (r != nullptr) {
		old = *r;
		r->data = data;
		r->size = size;
		if (!(kept = gStore.save())) {
			*r = old;                                       /* as in the files */
			old.data = data;
			old.size = size;
		}
		if (old.data != nullptr) {
			memset_s(old.data, old.size, 0, old.size);
			IOFreeData(old.data, old.size);
		}
	}
	IOLockUnlock(gStore.lock);
	if (r == nullptr) {
		IOFreeData(data, size);
	}
	IOLog("PitayaSecrets: write %08x, %u bytes: %s\n", number, size, r == nullptr ? "no room" : kept ? "good" : "NOT KEPT");
	return r == nullptr ? kIOReturnNoSpace : kept ? kIOReturnSuccess : kIOReturnIOError;
}

IOReturn
AppleNVMeEAN::eanSwap(unsigned int a, unsigned int b)
{
	IOLockLock(gStore.lock);
	Record *x = gStore.find(a, false), *y = gStore.find(b, false);
	bool good = x != nullptr && y != nullptr;
	if (x != nullptr) {
		x->number = b;
	}
	if (y != nullptr) {
		y->number = a;
	}
	bool kept = gStore.save() || gStore.save();             /* AppleVirtualPlatform does not repeat a swap that has failed */
	if (!kept) {
		if (x != nullptr) { x->number = a; }
		if (y != nullptr) { y->number = b; }
	}
	IOLockUnlock(gStore.lock);
	IOLog("PitayaSecrets: swap %08x and %08x: %s\n", a, b, !kept ? "NOT KEPT" : good ? "both there" : "one was missing");
	return kept ? kIOReturnSuccess : kIOReturnIOError;
}

class PitayaAES : public IOAESAccelerator
{
	OSDeclareDefaultStructors(PitayaAES)
	IOReturn crypt(uint8_t *data, uint64_t size, IOAESIV *iv, IOAESOperation operation, const IOAESKeyData *key);
public:
	bool start(IOService *) APPLE_KEXT_OVERRIDE;
	uint64_t getAlgorithmName() APPLE_KEXT_OVERRIDE { return (uint64_t)"software"; }
	uint64_t isKeySupported(unsigned int) APPLE_KEXT_OVERRIDE { return true; }
	uint64_t performAES(void *, void *, task_t, unsigned long long, IOAESIV *, IOAESOperation, IOAESKeyData *, void (*)(void *, int), void *) APPLE_KEXT_OVERRIDE;
	uint64_t performAES(IOMemoryDescriptor *, IOMemoryDescriptor *, unsigned long long, IOAESIV *, IOAESOperation, IOAESKeyData *, unsigned long long, unsigned long long, void (*)(void *, int), void *) APPLE_KEXT_OVERRIDE;
};
OSDefineMetaClassAndStructors(PitayaAES, IOAESAccelerator)

bool
PitayaAES::start(IOService *provider)
{
	if (!IOService::start(provider)) {                      /* not IOAESAccelerator's, which makes keys and device nodes */
		return false;
	}
	if (!showLater(this, readWhenThere)) {
		return false;
	}
	registerService();
	return true;
}

/* CBC in place. A key with a number is the machine's own: there is one for each number, made from the key in the store. */
IOReturn
PitayaAES::crypt(uint8_t *data, uint64_t size, IOAESIV *iv, IOAESOperation operation, const IOAESKeyData *key)
{
	const struct ccmode_cbc *enc = ccaes_cbc_encrypt_mode(), *mode = operation == 0 ? enc : ccaes_cbc_decrypt_mode();
	uint8_t k[32], chain[16] = {}, seed[32] = {};
	size_t bytes = key->bits / 8;
	if ((bytes != 16 && bytes != 24 && bytes != 32) || (size & 15) || size > 1024 * 1024) {
		return kIOReturnBadArgument;
	}
	if (key->number != 0) {
		if (!__atomic_load_n(&gStore.read, __ATOMIC_ACQUIRE)) {
			gStore.ready();                         /* the key is on the volume */
		}
		memcpy(seed, &key->number, 4);
		memcpy(seed + 16, &key->number, 4);
		seed[4] = 1; seed[20] = 2;
		if (cccbc_one_shot(enc, 32, gStore.key, chain, 2, seed, k) != 0) {
			memset_s(k, sizeof(k), 0, sizeof(k));
			return kIOReturnError;
		}
	} else {
		memcpy(k, key->key, bytes);
	}
	if (iv != nullptr) {
		memcpy(chain, iv->bytes, 16);
	}
	int r = cccbc_one_shot(mode, bytes, k, chain, size / 16, data, data);
	memset_s(k, sizeof(k), 0, sizeof(k));
	return r == 0 ? kIOReturnSuccess : kIOReturnError;
}

uint64_t
PitayaAES::performAES(IOMemoryDescriptor *from, IOMemoryDescriptor *to, unsigned long long size, IOAESIV *iv, IOAESOperation operation,
    IOAESKeyData *key, unsigned long long fromAt, unsigned long long toAt, void (*done)(void *, int), void *argument)
{
	/* The two are clear text and cipher text, not source and destination: AppleVPKeyStore hands them over in this order for decrypting too. */
	if (operation != 0) {
		IOMemoryDescriptor *clear = from;
		unsigned long long clearAt = fromAt;
		from = to; fromAt = toAt;
		to = clear; toAt = clearAt;
	}
	uint8_t *buffer = size != 0 && size <= 1024 * 1024 ? (uint8_t *)IOMallocData((vm_size_t)size) : nullptr;
	IOReturn r = buffer == nullptr ? kIOReturnBadArgument : kIOReturnSuccess;
	if (r == kIOReturnSuccess && (r = from->prepare()) == kIOReturnSuccess) {       /* its callers do not wire it */
		if (from->readBytes(fromAt, buffer, size) != size) {
			r = kIOReturnVMError;
		}
		from->complete();
	}
	if (r == kIOReturnSuccess) {
		r = crypt(buffer, size, iv, operation, key);
	}
	if (r == kIOReturnSuccess && (r = to->prepare()) == kIOReturnSuccess) {
		if (to->writeBytes(toAt, buffer, size) != size) {
			r = kIOReturnVMError;
		}
		to->complete();
	}
	if (buffer != nullptr) {
		memset_s(buffer, (size_t)size, 0, (size_t)size);
		IOFreeData(buffer, (vm_size_t)size);
	}
	if (r != kIOReturnSuccess) {                            /* no line for a good one: they come all the time */
		IOLog("PitayaSecrets: AES, %llu bytes, key %u of %u bits: %x\n", size, key->number, key->bits, r);
	}
	if (done != nullptr) {
		done(argument, r);
	}
	return (uint32_t)r;
}

uint64_t
PitayaAES::performAES(void *from, void *to, task_t task, unsigned long long size, IOAESIV *iv, IOAESOperation operation, IOAESKeyData *key,
    void (*done)(void *, int), void *argument)
{
	IOMemoryDescriptor *a = IOMemoryDescriptor::withAddressRange((mach_vm_address_t)from, size, kIODirectionOutIn, task);
	IOMemoryDescriptor *b = IOMemoryDescriptor::withAddressRange((mach_vm_address_t)to, size, kIODirectionOutIn, task);
	uint64_t r = (uint32_t)kIOReturnVMError;
	if (a != nullptr && b != nullptr) {
		r = performAES(a, b, size, iv, operation, key, 0, 0, done, argument);
	}
	OSSafeReleaseNULL(a);
	OSSafeReleaseNULL(b);
	return r;
}
