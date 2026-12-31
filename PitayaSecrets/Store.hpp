/* Copyright 2026 Alex Garcia
 * SPDX-License-Identifier: Apache-2.0
 * Store.hpp: the key and the records, and the two files that hold them on the volume xART, which macOS has for such records. The files are
 * written in turn, each one only when the other one is on the drive. A file that was cut short is not taken, and the other one is still there.
 * The key and the records are never logged. */
#pragma once
#include <IOKit/IOLib.h>
#include <IOKit/IOService.h>
#include <sys/errno.h>
#include <sys/fcntl.h>
#include <sys/kauth.h>
#include <sys/mount.h>
#include <sys/proc.h>
#include <sys/random.h>
#include <sys/uio.h>
#include <sys/vnode.h>
#include "KernelCrypto.h"

enum { kRecords = 16, kRecordMax = 0x23000, kFileMax = 2400 * 1024, kWaitSeconds = 300, kTries = 10, kGoneTries = 20 };         /* AppleVirtualPlatform makes no larger record */
static constexpr uint64_t kGenerationMax = 1ull << 63;          /* no machine writes so often: a larger one is no file of ours, and the next one would soon be 0 again */
struct Record { uint32_t number, size; void *data; };

/* What is kept: one for the machine. */
static struct Store {
	enum How : uint32_t { kNotYet, kKept, kNew, kOneFile, kMemoryOnly };
	IOLock *lock;
	How how;
	bool read;                                              /* set last of all: the key and the records can be used */
	uint64_t generation;                                    /* of the newest good file, which is file generation & 1 and has what is held here */
	bool none[2];                                           /* file i was not there or empty, and nothing was written to it since */
	uint8_t key[32];
	Record records[kRecords];
	void ready();
	bool save();
	bool keeps() const { return how == kKept || how == kNew; }      /* else the files stay as they are, and changes are only in memory */
	Record *find(uint32_t number, bool make);
private:
	int load(int i);
	bool mounted(int *why);
	static void put(void *job, wait_result_t);
} gStore;

static const char *const kFolder = "/System/Volumes/xarts";
static const char *const kFiles[2] = { "/System/Volumes/xarts/.PiSecrets.0", "/System/Volumes/xarts/.PiSecrets.1" };

/* The names of the files and `magic` are part of the format and never change: with other ones, a drive's key would not be found.
 * A file, all numbers little-endian: the head, then for each record its number and size and the data, and at the end the SHA-256 of
 * everything before it. `bytes` is the size of all that; what a file has behind it does not count. The generation grows by one with every
 * write; an even one is in file 0, an odd one in file 1. */
struct FileHead { char magic[8]; uint32_t version, bytes; uint64_t generation; uint8_t key[32]; uint32_t records, zero; };
struct FileRecord { uint32_t number, size; };
static_assert(sizeof(FileHead) + kRecords * (sizeof(FileRecord) + kRecordMax) + 32 <= kFileMax);
static const char kMagic[9] = "PiSecret";

static void
digest(const uint8_t *data, size_t n, uint8_t *out)
{
	SHA256_CTX c;
	SHA256_Init(&c);
	SHA256_Update(&c, data, n);
	SHA256_Final(out, &c);
}

/* What mounted() finds, beside the numbers of errno: no root volume; only the empty folder on the system volume; nothing can be written */
enum { kNoRoot = 1000, kNotMounted = 1001, kReadOnly = 1002 };

/* Whether the volume itself is there and can be written to. */
bool
Store::mounted(int *why)
{
	vnode_t v = vfs_rootvnode();
	if (v == nullptr) {                                     /* no root volume yet: no path may be looked up */
		*why = kNoRoot;
		return false;
	}
	vnode_put(v);
	v = nullptr;
	vfs_context_t context = vfs_context_create(nullptr);
	bool good = false;
	if ((*why = vnode_lookup(kFolder, 0, &v, context)) == 0) {
		*why = !vnode_isvroot(v) ? kNotMounted : vnode_vfsisrdonly(v) ? kReadOnly : 0;
		good = *why == 0;
		vnode_put(v);
	}
	vfs_context_rele(context);
	return good;
}

/* What load() finds, beside the numbers of errno */
enum { kEmpty = 1003, kWrong = 1004 };                          /* read whole: nothing is in it; cut short, damaged or not ours */
static bool nothing(int e) { return e == ENOENT || e == kEmpty; }
static bool certain(int e) { return e == 0 || e == kWrong || nothing(e); }      /* anything else may be different at the next try */

/* Reads file i. If it is good, its key and records are taken, unless those of a newer file are held already. 0: it is good; ENOENT: there is
 * none; kEmpty, kWrong: there is one that cannot be used; another number: it could not be read, and what is held stays. */
int
Store::load(int i)
{
	vfs_context_t context = vfs_context_create(nullptr);
	vnode_t v = nullptr;
	uint8_t *b = nullptr, sum[32];
	Record got[kRecords] = {};
	bool good = false, take = false;
	int left = 0, e = vnode_open(kFiles[i], FREAD | O_NOFOLLOW | O_NONBLOCK, 0, 0, &v, context);      /* the last: a pipe would wait for somebody who writes */
	if (e == 0) {
		FileHead h = {};
		if (!vnode_isreg(v)) {
			e = kWrong;
		} else if ((b = (uint8_t *)IOMallocData(kFileMax)) == nullptr) {
			e = ENOMEM;
		} else if ((e = vn_rdwr(UIO_READ, v, (caddr_t)b, kFileMax, 0, UIO_SYSSPACE, IO_NOAUTH, vfs_context_ucred(context), &left, vfs_context_proc(context))) == ENOENT) {
			e = EIO;                                        /* it is there */
		} else if (e == 0) {
			size_t n = (size_t)(kFileMax - left), at = sizeof(h);
			e = n == 0 ? kEmpty : kWrong;
			if (n >= sizeof(h) + 32) {
				memcpy(&h, b, sizeof(h));
				if (memcmp(h.magic, kMagic, 8) == 0 && h.version == 1 && h.bytes >= sizeof(h) + 32 && h.bytes <= n && h.records <= kRecords && h.generation <= kGenerationMax && (h.generation & 1) == (uint64_t)i) {
					n = h.bytes;
					digest(b, n - 32, sum);
					good = memcmp(sum, b + n - 32, 32) == 0;
					take = h.generation >= generation;
				}
			}
			for (uint32_t j = 0; good && j < h.records; j++) {              /* also with the right sum nothing past the end is read */
				FileRecord r;
				if (n - 32 - at < sizeof(r)) { good = false; break; }
				memcpy(&r, b + at, sizeof(r));
				at += sizeof(r);
				if (r.size == 0 || r.size > kRecordMax || r.size > n - 32 - at) { good = false; break; }
				if (take && (got[j].data = IOMallocData(r.size)) == nullptr) { good = false; e = ENOMEM; break; }
				if (take) {
					got[j].number = r.number;
					got[j].size = r.size;
					memcpy(got[j].data, b + at, r.size);
				}
				at += r.size;
			}
			good = good && at == n - 32;
			if (good) {
				e = 0;
			}
			if (good && take) {
				memcpy(key, h.key, sizeof(key));
				generation = h.generation;
				for (uint32_t j = 0; j < kRecords; j++) {
					Record old = records[j];
					records[j] = got[j];
					got[j] = old;
				}
			}
		}
		if (b != nullptr) {
			memset_s(b, kFileMax, 0, kFileMax);
			IOFreeData(b, kFileMax);
		}
		memset_s(&h, sizeof(h), 0, sizeof(h));
		vnode_close(v, FREAD, context);
	}
	for (Record &r : got) {                                 /* those of the older file, or of one that is not good */
		if (r.data != nullptr) {
			memset_s(r.data, r.size, 0, r.size);
			IOFreeData(r.data, r.size);
		}
	}
	vfs_context_rele(context);
	return e;
}

/* Until it is on the drive itself. A file system or a drive that does not know this says so, and gets the plain one. */
static int
flush(vnode_t v, vfs_context_t context)
{
	int e = VNOP_IOCTL(v, F_FULLFSYNC, nullptr, 0, context);
	return e == ENOTTY || e == ENOTSUP ? VNOP_FSYNC(v, MNT_WAIT, context) : e;
}

/* By its size: vnode_open() leaves O_TRUNC to its caller */
static int
empty(vnode_t v, vfs_context_t context)
{
	struct vnode_attr a;
	VATTR_INIT(&a);
	VATTR_SET(&a, va_data_size, 0);
	return vnode_setattr(v, &a, context);
}

/* 0: there is really nothing in it */
static int
isEmpty(vnode_t v, vfs_context_t context)
{
	struct vnode_attr a;
	VATTR_INIT(&a);
	VATTR_WANTED(&a, va_data_size);
	int e = vnode_getattr(v, &a, context);
	return e != 0 ? e : VATTR_IS_SUPPORTED(&a, va_data_size) && a.va_data_size == 0 ? 0 : EEXIST;
}

/* The key goes only into a file that is root's alone, also if somebody has put it there by hand, from a backup for example */
static int
forRootAlone(vnode_t v, vfs_context_t context)
{
	struct vnode_attr a;
	if (!vnode_isreg(v)) {
		return EFTYPE;
	}
	VATTR_INIT(&a);
	VATTR_WANTED(&a, va_uid);
	VATTR_WANTED(&a, va_gid);
	VATTR_WANTED(&a, va_mode);
	int e = vnode_getattr(v, &a, context);
	if (e != 0 || (a.va_uid == 0 && a.va_gid == 0 && (a.va_mode & 07777) == 0600)) {
		return e;
	}
	VATTR_INIT(&a);
	VATTR_SET(&a, va_uid, 0);
	VATTR_SET(&a, va_gid, 0);
	VATTR_SET(&a, va_mode, 0600);
	return vnode_setattr(v, &a, context);
}

/* One write, on a thread of the kernel's own. A request comes on the thread of the program that asked the key store for something,
 * and that program may not be allowed to open files here. */
struct Job { Store *store; int file; uint8_t *data; size_t size; int error; bool done; IOLock *lock; };

void
Store::put(void *job, wait_result_t)
{
	Job *j = (Job *)job;
	bool *none = &j->store->none[j->file];
	vfs_context_t context = vfs_context_create(nullptr);
	vnode_t v = nullptr;
	int left = 0, why = 0, e = j->store->mounted(&why) ? 0 : ENXIO;
	if (e == 0 && (e = vnode_open(kFiles[j->file], O_CREAT | FREAD | FWRITE | O_NOFOLLOW | O_NONBLOCK, 0600, 0, &v, context)) == 0) {
		if ((e = forRootAlone(v, context)) == 0 && *none) {     /* if there is something in it after all, it stays: it may have the only good key */
			e = isEmpty(v, context);
		}
		if (e == 0 && (e = empty(v, context)) == 0) {
			*none = false;
			e = vn_rdwr(UIO_WRITE, v, (caddr_t)j->data, (int)j->size, 0, UIO_SYSSPACE, IO_NOAUTH | IO_SYNC, vfs_context_ucred(context), &left, vfs_context_proc(context));
			if (e == 0 && left != 0) {
				e = ENOSPC;
			}
			if (e == 0) {
				e = flush(v, context);
			}
			if (e != 0 && empty(v, context) == 0) { /* it may be whole all the same, and the next start would take what has failed */
				flush(v, context);
			}
		}
		vnode_close(v, FWRITE | FREAD, context);        /* what counts is on the drive already */
	}
	vfs_context_rele(context);
	IOLock *l = j->lock;
	IOLockLock(l);
	j->error = e;
	j->done = true;
	IOLockWakeup(l, &j->done, true);
	IOLockUnlock(l);                                        /* j is gone from here on; the lock stays */
	thread_terminate(current_thread());
}

/* Writes the file that is not the newest one; with the lock held. false: the file that was the newest is as it was. */
bool
Store::save()
{
	if (!keeps()) {                                         /* good all the same: macOS writes a record even to try a password */
		return true;
	}
	size_t n = sizeof(FileHead) + 32;
	uint32_t count = 0;
	for (Record &r : records) {
		if (r.data != nullptr) {
			n += sizeof(FileRecord) + r.size;
			count++;
		}
	}
	uint8_t *b = n <= kFileMax ? (uint8_t *)IOMallocData(n) : nullptr;
	if (b == nullptr) {
		return false;
	}
	FileHead h = {};
	memcpy(h.magic, kMagic, 8);
	h.version = 1;
	h.bytes = (uint32_t)n;
	h.generation = generation + 1;
	h.records = count;
	memcpy(h.key, key, sizeof(key));
	size_t at = sizeof(h);
	memcpy(b, &h, sizeof(h));
	memset_s(&h, sizeof(h), 0, sizeof(h));
	for (Record &r : records) {
		if (r.data != nullptr) {
			FileRecord f = { r.number, r.size };
			memcpy(b + at, &f, sizeof(f));
			memcpy(b + at + sizeof(f), r.data, r.size);
			at += sizeof(f) + r.size;
		}
	}
	digest(b, at, b + at);

	static IOLock *waiting;                                 /* made and used with the store's lock held */
	if (waiting == nullptr) {
		waiting = IOLockAlloc();
	}
	Job j = { this, (int)((generation + 1) & 1), b, n, ENOMEM, false, waiting };
	thread_t t = nullptr;
	if (waiting != nullptr && kernel_thread_start(put, &j, &t) == KERN_SUCCESS) {
		thread_deallocate(t);
		IOLockLock(waiting);
		while (!j.done) {
			IOLockSleep(waiting, &j.done, THREAD_UNINT);
		}
		IOLockUnlock(waiting);
	}
	int e = j.error;
	memset_s(b, n, 0, n);
	IOFreeData(b, n);
	if (e == 0) {
		generation++;
	}
	IOLog("PitayaSecrets: %u records kept, generation %llu: %s (%d)\n", count, generation, e == 0 ? "good" : "FAILED", e);
	return e == 0;
}

/* Waits for the volume, then reads what is there. Every thread that needs the key or the records calls it; the first one does it.
 * If the root volume was there and stays away for two seconds, the machine goes down, and there is nothing left to wait for: Apple's key store
 * waits behind this one, and the kernel ends with a panic if that takes 30 s. It goes on as after a wait in vain, with a key in memory alone and
 * without a write. An error in place of the key would not do: Apple's xART answers one with a panic. */
void
Store::ready()
{
	IOLockLock(lock);
	if (how == kNotYet) {
		int waited = 0, tries = 0, why = 0, said = 0, e[2] = { ENXIO, ENXIO };
		bool known = false, hadRoot = false;
		int gone = 0;                                   /* tries, one behind the other, without the root volume that was there */
		OSDictionary *match = IOService::resourceMatching("IOBSD");     /* before that the file system's own locks are not made */
		IOService *bsd = match != nullptr ? IOService::waitForMatchingService(match) : nullptr;
		OSSafeReleaseNULL(match);
		OSSafeReleaseNULL(bsd);
		/* A file that could not be read may be the newer one, and nothing in the other one tells. So it is tried again. */
		while (!known && tries < kTries && waited < kWaitSeconds * 10) {
			if (mounted(&why)) {
				hadRoot = true;
				gone = 0;
				for (int i = 0; i < 2; i++) {
					if (e[i] != 0) {                /* what was good once is held */
						e[i] = load(i);
					}
				}
				if ((nothing(e[0]) || nothing(e[1])) && !mounted(&why)) {
					for (int &x : e) {              /* without the volume no file is found, and that says nothing */
						x = nothing(x) ? ENXIO : x;
					}
					waited++;
				} else {
					tries++;
				}
				known = certain(e[0]) && certain(e[1]);
			} else {
				if (why != said) {                      /* each reason once */
					IOLog("PitayaSecrets: waiting for the volume: %d\n", said = why);
				}
				waited++;
				hadRoot = hadRoot || why != kNoRoot;
				gone = hadRoot && why == kNoRoot ? gone + 1 : 0;
				if (gone >= kGoneTries) {
					IOLog("PitayaSecrets: the machine goes down, and the volume was not there\n");
					break;
				}
			}
			if (!known) {
				IOSleep(100);
			}
		}
		none[0] = nothing(e[0]);
		none[1] = nothing(e[1]);
		if (e[0] == 0 || e[1] == 0) {
			/* Both have the same key, so one is enough. If the other one stays unreadable, neither is written over: it may be the newer one, and
			 * this one is the only good one. */
			how = known ? kKept : kOneFile;
		} else {
			read_random(key, sizeof(key));
			/* If something is there and cannot be used, it is not written over: everything that was sealed with its key would be lost. */
			how = known && none[0] && none[1] ? kNew : kMemoryOnly;
			if (how == kNew && !save()) {
				how = kMemoryOnly;
			}
		}
		IOLog("PitayaSecrets: %s%s, generation %llu, volume after %d.%d s, files %d and %d\n",
		    how == kKept ? "read" : how == kNew ? "made new" :
		    how == kOneFile ? "ONE FILE ONLY, changes are lost at the next start, cannot read " : "IN MEMORY ONLY, lost at the next start",
		    how == kOneFile ? kFiles[e[0] == 0] : "", generation, waited / 10, waited % 10, e[0], e[1]);
		__atomic_store_n(&read, true, __ATOMIC_RELEASE);
	}
	IOLockUnlock(lock);
}

Record *
Store::find(uint32_t number, bool make)
{
	for (Record &r : records) {
		if (r.data != nullptr && r.number == number) {
			return &r;
		}
	}
	for (Record &r : records) {
		if (make && r.data == nullptr) {
			r.number = number;
			return &r;
		}
	}
	return nullptr;
}

static IOLock *
storeLock()
{
	if (gStore.lock == nullptr) {                           /* both services may come at once */
		IOLock *l = IOLockAlloc();
		if (l != nullptr && !OSCompareAndSwapPtr(nullptr, l, &gStore.lock)) {
			IOLockFree(l);
		}
	}
	return gStore.lock;
}
