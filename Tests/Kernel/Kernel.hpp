/* Copyright 2026 Alex Garcia
 * SPDX-License-Identifier: Apache-2.0
 * Kernel.hpp: as much of the kernel as PitayaSecrets.cpp needs to run in a program on the Mac: memory, locks, threads, classes, and a volume that
 * is a map of files. A mistake that would stop the kernel ends the program. Sleeping takes no time. */
#pragma once
#define __STDC_WANT_LIB_EXT1__ 1
#include <CommonCrypto/CommonCrypto.h>
#include <IOKit/IOReturn.h>
#include <algorithm>
#include <atomic>
#include <condition_variable>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <mach/mach_types.h>
#include <map>
#include <mutex>
#include <string>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/mount.h>
#include <sys/ucred.h>
#include <sys/uio.h>
#include <thread>
#include <vector>
#include "../../PitayaSecrets/KernelCrypto.h"

using Bytes = std::vector<uint8_t>;

[[noreturn]] inline void stop(const char *why)
{
	printf("the kernel would stop: %s\n", why);
	exit(1);
}

/* Memory. It must be given back with the size it was asked for with. */
struct Memory {
	std::mutex lock;
	std::map<void *, size_t> held;
	int failAt = 0;                                 /* 1: the next request gets nothing, 2: the one after it, ... */
	bool stays = false;                             /* and all that come after that one */
};
inline Memory memory;

inline void *IOMallocData(size_t size)
{
	std::lock_guard<std::mutex> g(memory.lock);
	if (memory.failAt > 0 && --memory.failAt == 0) {
		memory.failAt = memory.stays;
		return nullptr;
	}
	void *p = malloc(size);
	memset(p, 0xa5, size);
	memory.held[p] = size;
	return p;
}

inline void IOFreeData(void *p, size_t size)
{
	std::lock_guard<std::mutex> g(memory.lock);
	auto at = memory.held.find(p);
	if (at == memory.held.end() || at->second != size) {
		stop("memory given back that is not held, or with another size");
	}
	memory.held.erase(at);
	free(p);
}

/* Locks and threads */
struct IOLock { std::mutex mutex; std::condition_variable woken; std::atomic<std::thread::id> owner{}; };
typedef int wait_result_t;
typedef void (*thread_continue_t)(void *, wait_result_t);
struct Thread { };
enum { THREAD_UNINT };
inline std::atomic<int> running;
#define thread_t Thread *
#define current_thread() nullptr
#define thread_terminate(t) ((void)(t))                 /* always the last thing that a thread does here */
#define thread_deallocate(t) ((void)(t))

inline IOLock *IOLockAlloc() { return new IOLock; }
inline void IOLockFree(IOLock *l) { delete l; }
inline void IOLockLock(IOLock *l)
{
	if (l->owner == std::this_thread::get_id()) {
		stop("a lock taken twice");
	}
	l->mutex.lock();
	l->owner = std::this_thread::get_id();
}
inline void IOLockUnlock(IOLock *l)
{
	if (l->owner != std::this_thread::get_id()) {
		stop("a lock given back that is not held");
	}
	l->owner = std::thread::id();
	l->mutex.unlock();
}
inline int IOLockSleep(IOLock *l, void *, int)
{
	std::unique_lock<std::mutex> u(l->mutex, std::adopt_lock);
	l->owner = std::thread::id();
	l->woken.wait(u);
	l->owner = std::this_thread::get_id();
	u.release();
	return 0;
}
inline void IOLockWakeup(IOLock *l, void *, bool) { l->woken.notify_all(); }

inline kern_return_t kernel_thread_start(thread_continue_t job, void *argument, Thread **t)
{
	static Thread any;
	*t = &any;
	running++;
	std::thread([=] { job(argument, 0); running--; }).detach();
	return KERN_SUCCESS;
}
inline void allThreadsEnd()
{
	while (running != 0) {
		std::this_thread::yield();
	}
}

template <typename T> bool OSCompareAndSwapPtr(std::nullptr_t, T *to, T **at)
{
	T *none = nullptr;
	return __atomic_compare_exchange_n(at, &none, to, false, __ATOMIC_SEQ_CST, __ATOMIC_SEQ_CST);
}

/* The volume */
struct Volume {
	bool root = true, folder = true, mounted = true, readOnly = false;
	unsigned comesAfter = 0;                        /* if not mounted: after so many milliseconds of sleep it is */
	std::map<std::string, Bytes> files;
	enum Fault { kNone, kOpen, kSize, kEmpty, kWrite, kShort, kSync, kClose } fault = kNone;        /* what goes wrong with the next write */
	int times = -1;                                 /* how often the fault comes; -1: always */
	struct Rights { uint32_t uid = 0, gid = 0, mode = 0600; bool operator==(const Rights &r) const { return uid == r.uid && gid == r.gid && mode == r.mode; } };
	std::map<std::string, Rights> rights;           /* of the files that somebody else has put there; else root's alone */
	std::map<std::string, bool> pipes;              /* what is no file; true: a pipe */
	bool rightsStay = false, rightsHidden = false;  /* they cannot be changed; they cannot be read */
	int rightsSet = 0;
	std::string written;                            /* the file that was changed and is not on the drive yet */
	unsigned rootFrom = 0, rootTo = 0, rootBack = 0;        /* if rootTo is not 0: after so many milliseconds the root volume is there, gone, and there again (0: never) */
	int noFullSync = 0;                             /* the drive's answer to F_FULLFSYNC, if it does not know that */
	int steps = 0, goes = 0, comes = 0;             /* the volume is away from the lookup or opening `goes` until the one `comes` */
	struct Reads { int good, bad; };
	std::map<std::string, Reads> unread;            /* files that can be read so many times, and then so many times not */
	int error = 0;                                  /* with this error, when they are opened, or after that */
	bool opens = false;
	unsigned slept = 0;
	std::mutex gate;                                /* who holds it holds up every sleep */
};
inline Volume volume;

inline void IOSleep(unsigned milliseconds)
{
	std::lock_guard<std::mutex> g(volume.gate);
	volume.slept += milliseconds;
	if (volume.rootTo != 0) {
		volume.root = volume.slept >= volume.rootFrom && (volume.slept < volume.rootTo || (volume.rootBack != 0 && volume.slept >= volume.rootBack));
	}
	if (volume.comesAfter != 0 && volume.slept >= volume.comesAfter) {
		volume.mounted = true;
	}
}

inline bool away() { return !volume.mounted || (volume.steps >= volume.goes && volume.steps < volume.comes); }
inline void changes(const std::string &path)
{
	if (!volume.written.empty() && volume.written != path) {
		stop("a file changed before the other one is on the drive");
	}
	volume.written = path;
}

inline bool cannotRead(const std::string &path, bool opened)
{
	auto at = volume.unread.find(path);
	if (at == volume.unread.end() || volume.opens != opened) {
		return false;
	}
	Volume::Reads &r = at->second;
	if (r.good > 0) {
		r.good--;
		return false;
	}
	return r.bad > 0 && r.bad--;
}

struct vnode { std::string path; bool write; };
struct Context { };
typedef struct vnode *vnode_t;
typedef Context *vfs_context_t;
typedef struct Process *proc_t;
enum { UIO_SYSSPACE = 2, IO_SYNC = 4, IO_NOAUTH = 8 };
inline std::atomic<int> open_;                          /* vnodes and contexts not yet given back */

inline vfs_context_t vfs_context_create(vfs_context_t) { open_++; return new Context; }
inline int vfs_context_rele(vfs_context_t c) { open_--; delete c; return 0; }
inline kauth_cred_t vfs_context_ucred(vfs_context_t) { return nullptr; }
inline proc_t vfs_context_proc(vfs_context_t) { return nullptr; }
inline vnode_t vnodeOf(const char *path, bool write) { open_++; return new vnode{ path, write }; }
inline vnode_t vfs_rootvnode() { return volume.root ? vnodeOf("/", false) : nullptr; }
inline int vnode_put(vnode_t v) { open_--; delete v; return 0; }
inline int vnode_lookup(const char *path, int, vnode_t *v, vfs_context_t)
{
	if (!volume.root) {
		stop("a path looked up without a root volume");
	}
	if (!volume.folder) {
		return ENOENT;
	}
	volume.steps++;
	*v = vnodeOf(path, false);
	return 0;
}
inline bool vnode_isvroot(vnode_t) { return !away(); }
inline bool vnode_vfsisrdonly(vnode_t) { return volume.readOnly; }
inline int vnode_open(const char *path, int how, int mode, int, vnode_t *v, vfs_context_t)
{
	if ((how & O_NOFOLLOW) == 0) {
		stop("a file opened through a link");
	}
	volume.steps++;
	if (how & FWRITE) {
		if (volume.readOnly || away()) {
			stop("a write without the volume");
		}
		if ((how & O_CREAT) && mode != 0600) {
			stop("a file that is not for root alone");
		}
		if (volume.fault == Volume::kOpen) {
			return EIO;
		}
	} else if (away()) {
		return ENOENT;                          /* it is looked for in the empty folder */
	} else if (cannotRead(path, false)) {
		return volume.error;
	}
	if (volume.pipes.count(path) != 0) {
		if (volume.pipes[path] && (how & O_NONBLOCK) == 0) {
			stop("waits for ever for the other end of a pipe");
		}
		*v = vnodeOf(path, how & FWRITE);
		return 0;
	}
	if (volume.files.count(path) == 0) {
		if ((how & O_CREAT) == 0) {
			return ENOENT;
		}
		volume.files[path] = {};
	}
	*v = vnodeOf(path, how & FWRITE);                /* O_TRUNC empties nothing: in the kernel open(2) does that, not vnode_open() */
	return 0;
}
inline bool vnode_isreg(vnode_t v) { return volume.pipes.count(v->path) == 0; }
inline int vn_rdwr(enum uio_rw rw, vnode_t v, caddr_t data, int size, off_t at, int, int how, kauth_cred_t, int *left, proc_t)
{
	if (!vnode_isreg(v)) {
		stop("read or written, and no file");
	}
	Bytes &file = volume.files[v->path];
	if (at != 0) {
		stop("not from the beginning of the file");
	}
	if (rw == UIO_READ) {
		if (cannotRead(v->path, true)) {
			*left = size;
			return volume.error;
		}
		int n = (int)file.size() < size ? (int)file.size() : size;
		memcpy(data, file.data(), (size_t)n);
		*left = size - n;
		return 0;
	}
	if (!v->write) {
		stop("a write to a file that is open for reading");
	}
	if ((how & IO_SYNC) == 0) {
		stop("a write that is not waited for");
	}
	if (!(volume.rights[v->path] == Volume::Rights())) {
		stop("the key goes into a file that is not root's alone");
	}
	changes(v->path);
	int n = volume.fault == Volume::kWrite || volume.fault == Volume::kShort ? size / 2 : size;
	if (file.size() < (size_t)n) {
		file.resize((size_t)n);
	}
	std::copy(data, data + n, file.begin());                /* what was behind it stays */
	*left = size - n;
	return volume.fault == Volume::kWrite ? EIO : 0;
}
struct vnode_attr { uint64_t va_data_size; uint32_t va_uid, va_gid, va_mode; bool supported, has_va_data_size, has_va_uid, has_va_gid, has_va_mode; };
#define VATTR_INIT(a) (*(a) = vnode_attr{ 0xaaaa, 0xaaaa, 0xaaaa, 0xaaaa, false, false, false, false, false })          /* what is not asked for says nothing */
#define VATTR_SET(a, field, x) ((a)->has_##field = true, (a)->field = (x))
#define VATTR_WANTED(a, field) ((a)->has_##field = true)
#define VATTR_IS_SUPPORTED(a, field) ((a)->supported && (a)->has_##field)
inline int vnode_setattr(vnode_t v, vnode_attr *a, vfs_context_t)
{
	if (a->has_va_uid || a->has_va_gid || a->has_va_mode) {
		if (volume.rightsStay) {
			return EPERM;
		}
		Volume::Rights &r = volume.rights[v->path];
		r.uid = a->has_va_uid ? a->va_uid : r.uid;
		r.gid = a->has_va_gid ? a->va_gid : r.gid;
		r.mode = a->has_va_mode ? a->va_mode : r.mode;
		volume.rightsSet++;
		return 0;
	}
	if (volume.fault == Volume::kEmpty) {
		return EIO;
	}
	if (a->has_va_data_size) {
		changes(v->path);
		volume.files[v->path].resize(a->va_data_size);
	}
	return 0;
}
inline int vnode_getattr(vnode_t v, vnode_attr *a, vfs_context_t)
{
	const Volume::Rights r = volume.rights[v->path];
	const bool asksForRights = a->has_va_uid || a->has_va_gid || a->has_va_mode;
	if (asksForRights ? volume.rightsHidden : volume.fault == Volume::kSize) {
		return EIO;
	}
	a->supported = true;
	a->va_data_size = a->has_va_data_size ? volume.files[v->path].size() : a->va_data_size;
	a->va_uid = a->has_va_uid ? r.uid : a->va_uid;
	a->va_gid = a->has_va_gid ? r.gid : a->va_gid;
	a->va_mode = a->has_va_mode ? 0100000 | r.mode : a->va_mode;          /* with the kind of file in it, as in the kernel */
	return 0;
}
inline int synced(bool onDrive)
{
	if (volume.fault == Volume::kSync && volume.times != 0) {
		volume.times -= volume.times > 0;
		return EIO;
	}
	if (onDrive) {
		volume.written.clear();
	}
	return 0;
}
inline int VNOP_IOCTL(vnode_t, u_long command, caddr_t, int, vfs_context_t)
{
	return command != F_FULLFSYNC ? ENOTTY : volume.noFullSync != 0 ? volume.noFullSync : synced(true);
}
inline int VNOP_FSYNC(vnode_t, int, vfs_context_t) { return synced(volume.noFullSync != 0); }     /* where there is more, this is not enough */
inline int vnode_close(vnode_t v, int, vfs_context_t)
{
	int e = v->write && volume.fault == Volume::kClose ? EIO : 0;
	vnode_put(v);
	return e;
}

/* The log, line by line. The tests look for a key in it. */
inline std::mutex logLock;
inline std::string log_;
__attribute__((format(printf, 1, 2))) inline void IOLog(const char *format, ...)
{
	char line[512];
	va_list a;
	va_start(a, format);
	vsnprintf(line, sizeof(line), format, a);
	va_end(a);
	std::lock_guard<std::mutex> g(logLock);
	log_ += line;
}

/* Random numbers, the same in every run */
inline void read_random(void *to, unsigned size)
{
	static uint32_t x = 1;
	for (unsigned i = 0; i < size; i++) {
		x = x * 1664525 + 1013904223;
		((uint8_t *)to)[i] = (uint8_t)(x >> 24);
	}
}

/* Classes. Each has a MetaClass, which knows its name and the class above it. */
#define APPLE_KEXT_OVERRIDE override
#define OSSafeReleaseNULL(x) do { if (x) { (x)->release(); (x) = nullptr; } } while (0)

struct OSSymbol {
	std::string text;
	static const OSSymbol *withCString(const char *s) { return new OSSymbol{ s }; }
	void release() const { delete this; }
};
struct OSDictionary { void release() { delete this; } };
struct IOService;

struct OSMetaClass {
	const char *name;
	const OSMetaClass *above;
	OSMetaClass(const char *n, const OSMetaClass *a, size_t) : name(n), above(a)
	{
		if (getMetaClassWithName(n) != nullptr) {
			stop("two classes of one name");
		}
		all().push_back(this);
	}
	~OSMetaClass() { all().erase(std::find(all().begin(), all().end(), this)); }
	static std::vector<const OSMetaClass *> &all() { static auto *v = new std::vector<const OSMetaClass *>; return *v; }
	static const OSMetaClass *getMetaClassWithName(const OSSymbol *s) { return getMetaClassWithName(s->text.c_str()); }
	static const OSMetaClass *getMetaClassWithName(const char *s)
	{
		for (const OSMetaClass *c : all()) {
			if (strcmp(c->name, s) == 0) {
				return c;
			}
		}
		return nullptr;
	}
	const OSMetaClass *getSuperClass() const { return above; }
	const char *getClassName() const { return name; }
};

#define OSDeclareAbstractStructors(c) public: struct MetaClass : OSMetaClass { MetaClass(); }; static MetaClass gMetaClass; static const OSMetaClass *const superClass; const OSMetaClass *getMetaClass() const override { return &gMetaClass; } private:
#define OSDeclareDefaultStructors(c) OSDeclareAbstractStructors(c)
#define OSDefineMetaClassWithInit(c, a, init) const OSMetaClass *const c::superClass = &a::gMetaClass; c::MetaClass c::gMetaClass;
#define OSDefineAbstractStructors(c, a)
#define OSDefineDefaultStructors(c, a)
#define OSDefineOperatorMethods(c)
#define OSDefineMetaClassAndStructors(c, a) OSDefineMetaClassWithInit(c, a, ) c::MetaClass::MetaClass() : OSMetaClass(#c, c::superClass, sizeof(c)) { }

struct IOWorkLoop;
struct IOService {
	struct MetaClass : OSMetaClass { MetaClass() : OSMetaClass("IOService", nullptr, 0) { } };
	static MetaClass gMetaClass;
	std::atomic<int> held{ 1 };
	std::atomic<int> registered{ 0 };
	std::map<std::string, bool> properties;
	virtual ~IOService() { }
	virtual const OSMetaClass *getMetaClass() const { return &gMetaClass; }
	virtual bool start(IOService *) { return true; }
	virtual IOWorkLoop *getWorkLoop() const { return nullptr; }
	virtual IOReturn callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *) { return kIOReturnUnsupported; }
	void retain() { held++; }
	void release() { if (--held == 0) { delete this; } }
	void setProperty(const char *name, bool value) { properties[name] = value; }
	void registerService() { registered++; }
	static OSDictionary *resourceMatching(const char *) { return new OSDictionary; }
	static IOService *waitForMatchingService(OSDictionary *) { return new IOService; }
};
inline IOService::MetaClass IOService::gMetaClass;

/* Memory of the callers. It must be wired while it is read or written. */
enum { kIODirectionOutIn = 3 };
struct IOMemoryDescriptor {
	uint8_t *data;
	uint64_t size;
	bool fails = false, wired = false;
	static IOMemoryDescriptor *withAddressRange(mach_vm_address_t at, uint64_t size, int, task_t) { return new IOMemoryDescriptor{ (uint8_t *)at, size }; }
	void release() { if (wired) { stop("memory left wired"); } delete this; }
	IOReturn prepare() { if (fails) { return kIOReturnVMError; } wired = true; return kIOReturnSuccess; }
	IOReturn complete() { wired = false; return kIOReturnSuccess; }
	uint64_t part(uint64_t at, uint64_t n) const { if (!wired) { stop("memory used that is not wired"); } return at >= size ? 0 : n < size - at ? n : size - at; }
	uint64_t readBytes(uint64_t at, void *to, uint64_t n) { n = part(at, n); memcpy(to, data + at, n); return n; }
	uint64_t writeBytes(uint64_t at, const void *from, uint64_t n) { n = part(at, n); memcpy(data + at, from, n); return n; }
};

/* The kernel's SHA-256 and AES, by CommonCrypto */
struct ccmode_cbc { CCOperation operation; };
static_assert(sizeof(CC_SHA256_CTX) <= sizeof(SHA256_CTX));
extern "C" {
inline void SHA256_Init(SHA256_CTX *c) { CC_SHA256_Init((CC_SHA256_CTX *)c); }
inline void SHA256_Update(SHA256_CTX *c, const void *data, size_t size) { CC_SHA256_Update((CC_SHA256_CTX *)c, data, (CC_LONG)size); }
inline void SHA256_Final(void *digest, SHA256_CTX *c) { CC_SHA256_Final((unsigned char *)digest, (CC_SHA256_CTX *)c); }
inline const ccmode_cbc *ccaes_cbc_encrypt_mode() { static const ccmode_cbc m{ kCCEncrypt }; return &m; }
inline const ccmode_cbc *ccaes_cbc_decrypt_mode() { static const ccmode_cbc m{ kCCDecrypt }; return &m; }
inline struct { bool on; const void *key; bool wiped; } noKey;                 /* the next key made from the machine's comes with an error: where it lies, and whether it was wiped */
inline errno_t wipe(void *at, rsize_t most, int with, rsize_t n) { noKey.wiped = noKey.wiped || (at == noKey.key && with == 0 && n >= 32); return memset_s(at, most, with, n); }
#define memset_s wipe
inline int cccbc_one_shot(const ccmode_cbc *m, size_t keySize, const void *key, const void *iv, size_t blocks, const void *from, void *to)
{
	size_t moved = 0;
	if (noKey.on && blocks == 2 && from != to) {
		memset(to, 0x5a, 32);
		noKey = { false, to, false };
		return -1;
	}
	return CCCrypt(m->operation, kCCAlgorithmAES, 0, key, keySize, iv, from, blocks * 16, to, blocks * 16, &moved) == kCCSuccess && moved == blocks * 16 ? 0 : -1;
}
}
