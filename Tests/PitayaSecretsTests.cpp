/* Copyright 2026 Alex Garcia
 * SPDX-License-Identifier: Apache-2.0
 * PitayaSecretsTests.cpp: runs PitayaSecrets.cpp in a program on the Mac, over the stand-in for the kernel in Kernel/.
 * Tools/build.sh test, or in Xcode the scheme PitayaSecretsTests (XcodeTests.mm) */
#include "../PitayaSecrets/PitayaSecrets.cpp"

static bool wrong;
static void
check(bool good, const char *what, int line)
{
	if (!good) {
		printf("wrong, line %d: %s\n", line, what);
		wrong = true;
	}
}
#define CHECK(x) check((x), #x, __LINE__)

/* The methods that IOCryptoAcceleratorFamily has. PitayaSecrets calls none of them. */
OSDefineMetaClassAndStructors(IOAESAccelerator, IOService)
bool IOAESAccelerator::start(IOService *) { stop("IOAESAccelerator::start"); }
IOWorkLoop *IOAESAccelerator::getWorkLoop() const { return nullptr; }
IOReturn IOAESAccelerator::callPlatformFunction(const OSSymbol *, bool, void *, void *, void *, void *) { return kIOReturnUnsupported; }
uint64_t IOAESAccelerator::getAlgorithmName() { return 0; }
uint64_t IOAESAccelerator::performAES(void *, void *, task_t, unsigned long long, IOAESIV *, IOAESOperation, IOAESKeyData *, void (*)(void *, int), void *) { return 0; }
uint64_t IOAESAccelerator::performAES(IOMemoryDescriptor *, IOMemoryDescriptor *, unsigned long long, IOAESIV *, IOAESOperation, IOAESKeyData *, unsigned long long, unsigned long long, void (*)(void *, int), void *) { return 0; }
uint64_t IOAESAccelerator::isKeySupported(unsigned) { return 0; }
uint64_t IOAESAccelerator::getSupportedOptions() { return 0; }
uint64_t IOAESAccelerator::performAESQuantum(IOAESAcceleratorCommand *) { return 0; }
uint64_t IOAESAccelerator::completeAESQuantum(IOAESAcceleratorCommand *) { return 0; }
uint64_t IOAESAccelerator::performImmediateAES(IOAESAcceleratorCommand *) { return 0; }
uint64_t IOAESAccelerator::disableHardwareKey(unsigned) { return 0; }
uint64_t IOAESAccelerator::createSpecialKeys() { return 0; }
uint64_t IOAESAccelerator::_queueLocked(IOAESAcceleratorCommand *) { return 0; }
uint64_t IOAESAccelerator::_startCommand() { return 0; }
uint64_t IOAESAccelerator::_completeAES(IOAESAcceleratorCommand *) { return 0; }

using Records = std::vector<std::pair<uint32_t, Bytes>>;
static Bytes &file(int i) { return volume.files[kFiles[i]]; }
static bool there(int i) { return volume.files.count(kFiles[i]) != 0; }

/* From one start of the machine to the next */
struct Machine {
	AppleNVMeEAN *records = new AppleNVMeEAN;
	PitayaAES *aes = new PitayaAES;
	explicit Machine(bool wait = true)
	{
		CHECK(records->start(nullptr) && aes->start(nullptr));
		if (wait) {
			allThreadsEnd();
			CHECK(records->registered == 1 && aes->registered == 1 && records->properties.at("Kept") == aes->properties.at("Kept") && kept() == (gStore.how == Store::kKept || gStore.how == Store::kNew));
		}
	}
	~Machine()
	{
		allThreadsEnd();
		CHECK(records->held == 1 && aes->held == 1);
		records->release();
		aes->release();
		for (Record &r : gStore.records) {
			if (r.data != nullptr) { IOFreeData(r.data, r.size); }
		}
		CHECK(memory.held.empty() && open_ == 0);
		IOLockFree(gStore.lock);
		gStore = {};
		volume.fault = Volume::kNone;
		volume.slept = 0;
		volume.steps = 0;
		volume.written.clear();
	}
	bool kept() const { return records->properties.at("Kept"); }
	Bytes key() const { return Bytes(gStore.key, gStore.key + 32); }
	IOReturn write(uint32_t number, Bytes data) { return records->eanWrite(number, data.data(), (unsigned)data.size()); }
	Bytes read(uint32_t number)
	{
		Bytes b(records->eanGetSize(number));
		CHECK(records->eanRead(number, b.data(), (unsigned)b.size()) == (b.empty() ? kIOReturnNotFound : kIOReturnSuccess));
		return b;
	}
	bool holds(const Records &all)
	{
		unsigned n = 0;
		for (Record &r : gStore.records) { n += r.data != nullptr; }
		bool good = n == all.size();
		for (auto &[number, data] : all) { good = good && read(number) == data; }
		return good;
	}
};

static Bytes
pattern(size_t size, uint8_t first)
{
	Bytes b(size);
	for (uint8_t &x : b) { x = first; first = (uint8_t)(first * 5 + 7); }
	return b;
}

/* A file as Store.hpp describes it, made without its code */
static Bytes
made(uint64_t generation, const Bytes &key, const Records &records, uint32_t version = 1, int64_t count = -1)
{
	Bytes b;
	auto number = [&b](uint64_t x, int bytes) { for (int i = 0; i < bytes; i++) { b.push_back((uint8_t)(x >> 8 * i)); } };
	auto add = [&b](const Bytes &x) { b.insert(b.end(), x.begin(), x.end()); };
	size_t size = 64 + 32;
	for (auto &r : records) { size += 8 + r.second.size(); }
	add({ 'P', 'i', 'S', 'e', 'c', 'r', 'e', 't' });
	number(version, 4); number(size, 4); number(generation, 8);
	add(key);
	number(count < 0 ? records.size() : (uint64_t)count, 4); number(0, 4);
	for (auto &r : records) { number(r.first, 4); number(r.second.size(), 4); add(r.second); }
	Bytes sum(32);
	CC_SHA256(b.data(), (CC_LONG)b.size(), sum.data());
	add(sum);
	return b;
}
static void sumAgain(Bytes &b) { CC_SHA256(b.data(), (CC_LONG)b.size() - 32, b.data() + b.size() - 32); }

static const Bytes kKey = pattern(32, 3);
static const Records kOld = { { 0xe0000001, pattern(20, 1) }, { 7, pattern(3, 9) } };
static const Records kNewer = { { 0xe0000001, pattern(41, 5) }, { 7, pattern(3, 9) }, { 8, pattern(1, 2) } };

/* Files of two generations, the newer one in file 0 or 1 */
static uint64_t
twoFiles(int newest)
{
	uint64_t g = 40 + (uint64_t)newest;
	file(newest) = made(g, kKey, kNewer);
	file(1 - newest) = made(g - 1, kKey, kOld);
	return g;
}

static void
firstStart()
{
	volume.files.clear();
	volume.mounted = false;
	volume.comesAfter = 5000;
	Bytes key;
	{
		Machine m;
		key = m.key();
		CHECK(m.kept() && volume.mounted && volume.slept == 5000);
		CHECK(!there(0) && file(1) == made(1, key, {}));
	}
	volume.comesAfter = 0;
	Machine m;
	CHECK(m.kept() && m.key() == key && key != Bytes(32) && m.holds({}));
}

/* Each write goes into the other file, and into no more than that one */
static void
inTurn()
{
	volume.files.clear();
	Records all;
	for (uint64_t g = 2; g < 12; g++) {
		Machine m;
		int slot = (int)(g & 1);
		Bytes other = file(1 - slot), data = pattern(g * 11, (uint8_t)g);
		all.push_back({ (uint32_t)g, data });
		CHECK(m.write((uint32_t)g, data) == kIOReturnSuccess);
		CHECK(file(slot) == made(g, m.key(), all) && file(1 - slot) == other);
	}
	Machine m;
	CHECK(m.holds(all));
	CHECK(m.write(5, pattern(9, 1)) == kIOReturnSuccess && m.read(5) == pattern(9, 1));
}

/* The newest file is damaged: the other one is taken, and the next write mends the damaged one */
static void
olderIsTaken(int newest, const Bytes &damaged)
{
	uint64_t g = twoFiles(newest);
	Bytes older = file(1 - newest);
	file(newest) = damaged;
	{
		Machine m;
		CHECK(m.kept() && m.key() == kKey && gStore.generation == g - 1 && m.holds(kOld));
		CHECK(file(newest) == damaged && file(1 - newest) == older);
		CHECK(m.write(8, kNewer[2].second) == kIOReturnSuccess);
	}
	CHECK(file(newest) == made(g, kKey, { kOld[0], kOld[1], kNewer[2] }) && file(1 - newest) == older);
}

static void
damaged()
{
	for (int newest : { 0, 1 }) {
		uint64_t g = twoFiles(newest);
		const Bytes good = file(newest);
		{
			Machine m;
			CHECK(m.kept() && m.key() == kKey && gStore.generation == g && m.holds(kNewer));
		}
		for (size_t n = 0; n < good.size(); n++) {      /* cut short at every length */
			olderIsTaken(newest, Bytes(good.begin(), good.begin() + (long)n));
		}
		for (size_t i = 0; i < good.size(); i++) {      /* one byte wrong, the sum's own too */
			Bytes b = good;
			b[i] ^= 0x10;
			olderIsTaken(newest, b);
		}
		for (size_t behind : { 1, 100, 4096, 3000000 }) {       /* what a longer one has left behind it does not count */
			twoFiles(newest);
			file(newest).resize(good.size() + behind, 0x5a);
			file(1 - newest).resize(file(1 - newest).size() + behind, 0x5a);
			auto files = volume.files;
			{
				Machine m;
				CHECK(m.kept() && m.key() == kKey && gStore.generation == g && m.holds(kNewer) && volume.files == files);
				CHECK(m.write(8, kNewer[2].second) == kIOReturnSuccess && m.write(8, kNewer[2].second) == kIOReturnSuccess);
			}
			CHECK(file(newest) == made(g + 2, kKey, kNewer) && file(1 - newest) == made(g + 1, kKey, kNewer));
		}

		/* The sum is right, and what it is the sum of is not */
		olderIsTaken(newest, made(g, kKey, kNewer, 2));
		olderIsTaken(newest, made(g, kKey, kNewer, 1, 2));
		olderIsTaken(newest, made(g, kKey, kNewer, 1, 4));
		olderIsTaken(newest, made(g, kKey, kNewer, 1, 0xffffffff));
		olderIsTaken(newest, made(g, kKey, Records(17, { 1, { 1 } })));
		olderIsTaken(newest, made(g + 1, kKey, kNewer));        /* the generation belongs in the other file */
		olderIsTaken(newest, made(g, kKey, { { 1, {} } }));
		Bytes sized = good;
		sized[12]++;                                    /* the file's own size */
		sumAgain(sized);
		olderIsTaken(newest, sized);
		for (uint32_t size : { 0u, 31u, 64u, 95u, 96u, (uint32_t)good.size() - 1, (uint32_t)good.size() + 1, 0xffffffffu }) {
			Bytes b = good;
			memcpy(&b[12], &size, 4);
			if (size >= 64 && size < b.size()) { CC_SHA256(b.data(), size - 32, &b[size - 32]); }
			olderIsTaken(newest, b);
		}
		for (uint32_t size : { 0u, 40u, 42u, 60u, kRecordMax + 1u, 0x7fffffffu, 0xffffffffu }) {
			Bytes b = good;
			memcpy(&b[64 + 4], &size, 4);
			sumAgain(b);
			olderIsTaken(newest, b);
		}
	}
}

/* If files are there and none can be used, they stay as they are, and nothing is kept */
static void
bothDamaged()
{
	for (int only : { 0, 1, 2 }) {                          /* 2: both are there */
		volume.files.clear();
		for (int i : { 0, 1 }) {
			if (only == i || only == 2) {
				file(i) = made(40 + (uint64_t)i, kKey, kOld);
				file(i).pop_back();
			}
		}
		auto files = volume.files;
		{
			Machine m;
			CHECK(!m.kept() && m.key() != kKey && m.holds({}));
			CHECK(m.write(1, pattern(5, 1)) == kIOReturnSuccess && m.read(1) == pattern(5, 1));
			CHECK(volume.files == files);
		}
		Machine m;
		CHECK(!m.kept() && m.holds({}) && volume.files == files);
	}
}

/* Files that somebody has put back by hand, which others may read: from the next write on they are root's alone, and nothing is written before */
static void
rights()
{
	const Volume::Rights mine, others[] = { { 0, 0, 0644 }, { 501, 0, 0600 }, { 0, 20, 0600 }, { 501, 20, 0666 }, { 0, 0, 04600 }, { 0, 0, 0400 } };
	for (const Volume::Rights &r : others) {
		volume.files.clear();
		twoFiles(1);
		volume.rights = { { kFiles[0], r }, { kFiles[1], r } };
		volume.rightsSet = 0;
		{
			Machine m;
			CHECK(m.kept() && m.key() == kKey && volume.rightsSet == 0);
			CHECK(m.write(1, pattern(5, 1)) == kIOReturnSuccess && volume.rights[kFiles[0]] == mine && volume.rights[kFiles[1]] == r);
			CHECK(m.write(1, pattern(6, 1)) == kIOReturnSuccess && volume.rights[kFiles[1]] == mine && volume.rightsSet == 2);
			CHECK(m.write(1, pattern(7, 1)) == kIOReturnSuccess && volume.rightsSet == 2);          /* once is enough */
			for (bool *fault : { &volume.rightsStay, &volume.rightsHidden }) {
				const auto files = volume.files;
				volume.rights[kFiles[0]] = volume.rights[kFiles[1]] = r;
				*fault = true;
				CHECK(m.write(1, pattern(9, 1)) == kIOReturnIOError && volume.files == files && m.read(1) == pattern(7, 1));
				*fault = false;
			}
			CHECK(m.write(1, pattern(9, 1)) == kIOReturnSuccess);
		}
		Machine m;
		CHECK(m.kept() && m.read(1) == pattern(9, 1));
	}
	volume.rights.clear();
}

/* Something that is no file, in the place of one: nobody waits for a pipe's other end, and nothing is read or written there */
static void
noFiles()
{
	for (bool pipe : { false, true }) {
		for (int which : { 0, 1 }) {
			volume.files.clear();
			file(1 - which) = made(40 + (uint64_t)(1 - which), kKey, kOld);
			volume.pipes = { { kFiles[which], pipe } };
			const auto files = volume.files;
			Machine m;
			CHECK(m.key() == kKey && m.holds(kOld) && m.write(1, pattern(5, 1)) == kIOReturnIOError && volume.files == files);
			volume.pipes.clear();
			CHECK(m.write(1, pattern(5, 1)) == kIOReturnSuccess && there(which));
		}
		volume.files.clear();
		volume.pipes = { { kFiles[0], pipe }, { kFiles[1], pipe } };
		{
			Machine m;
			CHECK(!m.kept() && m.holds({}) && volume.files.empty());
		}
		volume.pipes.clear();
	}
}

/* A number of writes that no machine reaches: the one after the largest would be 0, and older than all */
static void
generations()
{
	for (uint64_t g : { UINT64_MAX, UINT64_MAX - 1, (1ull << 63) + 1, (1ull << 63) + 2 }) {
		const int i = (int)(g & 1);
		volume.files.clear();
		file(i) = made(g, pattern(32, 77), kNewer);
		file(1 - i) = made(40 + (uint64_t)(1 - i), kKey, kOld);
		{
			Machine m;
			CHECK(m.kept() && m.key() == kKey && m.holds(kOld) && m.write(1, pattern(5, 1)) == kIOReturnSuccess);
		}
		{
			Machine m;
			CHECK(m.kept() && m.key() == kKey && m.read(1) == pattern(5, 1));
		}
		volume.files.clear();
		file(i) = made(g, kKey, kNewer);
		const auto files = volume.files;
		Machine m;
		CHECK(!m.kept() && m.holds({}) && volume.files == files);
	}
	volume.files.clear();
	file(0) = made(1ull << 63, kKey, kOld);
	Machine m;
	CHECK(m.kept() && m.key() == kKey);
}

/* Two starts: the first one cannot read `which`, the second one can read all files. The log of the first one must name the file `named` as
 * unreadable; kFine: none, and changes are kept; kLost: no file can be used, and there is another key. The first one must have the records
 * `now`, and the second one the records `after`, or the changes if they were kept */
enum { kFine = -1, kLost = 2 };
static void
twoStarts(const std::map<std::string, Volume::Reads> &which, int named, const Records &now, const Records &after)
{
	const bool key = named != kLost, kept = named == kFine;
	const auto files = volume.files;
	const size_t since = log_.size();
	auto said = [since](const std::string &what) { return log_.find(what, since) != std::string::npos; };
	const Records changed = { { 0xe0000001, pattern(6, 2) }, { 7, pattern(70, 4) } };
	volume.unread = which;
	{
		Machine m;
		CHECK((m.key() == kKey) == key && m.holds(now) && m.kept() == kept && volume.files == files);
		for (int i : { 0, 1 }) {
			CHECK(said(std::string("PitayaSecrets: ONE FILE ONLY, changes are lost at the next start, cannot read ") + kFiles[i] + ",") == (named == i));
		}
		CHECK(said("PitayaSecrets: IN MEMORY ONLY") == !key && said("PitayaSecrets: read, ") == kept);
		volume.unread.clear();                          /* from now on all could be read, and nothing is written all the same */
		CHECK(m.write(7, changed[0].second) == kIOReturnSuccess && m.write(0xe0000001, changed[1].second) == kIOReturnSuccess);
		CHECK(m.records->eanSwap(7, 0xe0000001) == kIOReturnSuccess && m.read(7) == changed[1].second && m.read(0xe0000001) == changed[0].second);
		CHECK((volume.files == files) == !kept);
	}
	Machine m;
	CHECK(m.kept() && m.key() == kKey);
	if (kept) {
		CHECK(m.read(7) == changed[1].second && m.read(0xe0000001) == changed[0].second);
	} else {
		CHECK(m.holds(after) && volume.files == files);
	}
}

/* A file that cannot be read may be the newer one. If that passes, nothing is lost. If it stays so, the other one is used, and neither is
 * written to. Another key comes only if none can be used */
static void
unreadable()
{
	const int never = 1000, tries = kTries;
	for (int newest : { 0, 1 }) {
		for (int which : { 0, 1 }) {
			const char *bad = kFiles[which], *other = kFiles[1 - which];
			const Records &rest = which == newest ? kOld : kNewer;
			for (int error : { EIO, ENOMEM, EINVAL, EACCES, ENOENT }) {
				for (bool opens : { false, true }) {
					if (error == ENOENT && !opens) { continue; }            /* then there is no file */
					volume.error = error;
					volume.opens = opens;
					for (int times : { 1, tries - 1, tries, never }) {
						twoFiles(newest);
						twoStarts({ { bad, { 0, times } } }, times < tries ? kFine : which, times < tries ? kNewer : rest, kNewer);
					}
					twoFiles(newest);
					twoStarts({ { bad, { 0, never } }, { other, { 0, 3 } } }, which, rest, kNewer);
					twoFiles(newest);
					twoStarts({ { bad, { 0, never } }, { other, { 1, never } } }, which, rest, kNewer);
					twoFiles(newest);
					twoStarts({ { bad, { 0, 5 } }, { other, { 0, 2 } } }, kFine, kNewer, kNewer);
					twoFiles(newest);
					twoStarts({ { bad, { 0, never } }, { other, { 0, never } } }, kLost, {}, kNewer);
				}
			}
			/* The other one is not there, empty or damaged */
			volume.error = EIO;
			for (int how = 0; how < 3; how++) {
				twoFiles(newest);
				if (how == 0) { volume.files.erase(other); } else { file(1 - which).resize(how == 1 ? 0 : 50); }
				twoStarts({ { bad, { 0, never } } }, kLost, {}, which == newest ? kNewer : kOld);
			}
		}
	}
}

/* The first write of all fails: nothing is kept, and the next start begins anew. An error after the file is on the drive is none */
static void
firstWriteFails()
{
	for (int fault = Volume::kOpen; fault <= Volume::kClose; fault++) {
		const bool good = fault == Volume::kClose;
		volume.files.clear();
		volume.fault = (Volume::Fault)fault;
		Bytes key;
		{
			Machine m;
			volume.fault = Volume::kNone;
			auto files = volume.files;
			key = m.key();
			CHECK(m.kept() == good && !there(0) && (good || !there(1) || file(1).empty()) && m.write(1, pattern(5, 1)) == kIOReturnSuccess && (volume.files == files) == !good);
		}
		{
			Machine m;
			CHECK(m.kept() && m.holds(good ? Records{ { 1, pattern(5, 1) } } : Records{}) && (m.key() == key) == good && (good || file(1) == made(1, m.key(), {})));
			key = m.key();
			CHECK(m.write(1, pattern(6, 1)) == kIOReturnSuccess);
		}
		Machine m;
		CHECK(m.kept() && m.key() == key && m.holds({ { 1, pattern(6, 1) } }));
	}
}

/* Empty files are as good as none, but not beside one that has something in it */
static void
empty()
{
	for (int only : { 0, 1, 2 }) {                          /* 2: both are there */
		volume.files.clear();
		for (int i : { 0, 1 }) {
			if (only == i || only == 2) { file(i) = {}; }
		}
		{
			Machine m;
			CHECK(m.kept() && m.holds({}) && file(1) == made(1, m.key(), {}));
		}
		volume.files.clear();
		file(only & 1) = {};
		file(1 - (only & 1)) = Bytes(1);
		auto files = volume.files;
		Machine m;
		CHECK(!m.kept() && volume.files == files);
	}
}

static void
noVolume()
{
	twoFiles(1);
	auto files = volume.files;
	for (int why = 0; why < 4; why++) {
		volume.root = why != 0;
		volume.folder = why != 1;
		volume.mounted = why != 2;
		volume.readOnly = why == 3;
		Machine m;
		CHECK(!m.kept() && volume.slept == 300000 && m.holds({}) && m.write(1, pattern(5, 1)) == kIOReturnSuccess && volume.files == files);
	}
	volume.root = volume.folder = volume.mounted = true;
	volume.readOnly = false;
}

/* The volume goes away while the files are looked for, and comes back. That a file is not found then says nothing. If the volume is away for just
 * that moment, a file goes unseen: whatever is made of that in this start, the file stays, and the next start has everything */
static void
volumeGoes()
{
	for (int newest : { 0, 1 }) {
		for (int only : { 0, 1, 2 }) {                  /* 2: both files are there */
			for (int goes = 1; goes < 8; goes++) {
				for (int comes = goes + 1; comes < 14; comes++) {
					twoFiles(newest);
					if (only != 2) { volume.files.erase(kFiles[1 - only]); }
					const Records &all = only == 2 || only == newest ? kNewer : kOld;
					auto files = volume.files;
					bool unseen[2];
					for (int i : { 0, 1 }) {        /* step 1 looks for the volume, 2 and 3 for the files, and 4 for the volume again */
						unseen[i] = there(i) && goes > 1 && comes <= 4 && goes <= 2 + i && comes > 2 + i;
					}
					volume.goes = goes;
					volume.comes = comes;
					{
						Machine m;
						volume.goes = volume.comes = 0;
						if (unseen[0] || unseen[1]) {
							m.write(7, pattern(50, 1));
							m.write(7, pattern(51, 1));
							CHECK((!unseen[0] || file(0) == files[kFiles[0]]) && (!unseen[1] || file(1) == files[kFiles[1]]));
						} else {
							CHECK(m.kept() && m.key() == kKey && m.holds(all) && volume.files == files);
						}
					}
					Machine m;
					CHECK(m.kept() && m.key() == kKey && m.holds(all));
				}
			}
		}
	}
	/* And that costs none of the tries for a file that cannot be read */
	volume.error = EIO;
	volume.opens = false;
	for (int goes = 4; goes <= 4 * kTries; goes += 4) {
		twoFiles(1);
		volume.files.erase(kFiles[0]);
		volume.unread = { { kFiles[1], { 0, kTries - 1 } } };
		volume.goes = goes;
		volume.comes = goes + 1;
		Machine m;
		volume.goes = volume.comes = 0;
		CHECK(m.kept() && m.key() == kKey && m.holds(kNewer));
	}
	volume.unread.clear();
}

/* A write that fails is reported, and the record is as before: now, and after the next start */
static void
failedWrites()
{
	for (int newest : { 0, 1 }) {
		for (Volume::Fault fault : { Volume::kOpen, Volume::kEmpty, Volume::kWrite, Volume::kShort, Volume::kSync }) {
			for (bool again : { false, true }) {
				uint64_t g = twoFiles(newest);
				Bytes good = file(newest), older = file(1 - newest);
				{
					Machine m;
					volume.fault = fault;
					CHECK(m.write(7, pattern(50, 1)) == kIOReturnIOError && m.write(99, pattern(50, 1)) == kIOReturnIOError && m.records->eanSwap(7, 8) == kIOReturnIOError);
					CHECK(m.holds(kNewer) && file(newest) == good && file(1 - newest) == (fault <= Volume::kEmpty ? older : Bytes{}));
					CHECK(volume.written.empty() == (fault != Volume::kSync));
					volume.fault = Volume::kNone;
					CHECK(!again || (m.write(7, pattern(51, 1)) == kIOReturnSuccess && file(newest) == good));
				}
				Machine m;
				CHECK(m.kept() && m.key() == kKey && gStore.generation == g + again && (again ? m.read(7) == pattern(51, 1) : m.holds(kNewer)));
			}
		}
	}
}

/* Before a file is changed, the other one must be on the drive; the stand-in ends the program if it is not. A drive that does not know this gets
 * what it knows, and an error of that is one all the same */
static void
onTheDrive()
{
	for (int answer : { 0, ENOTTY, ENOTSUP }) {
		volume.files.clear();
		volume.noFullSync = answer;
		{
			Machine m;
			CHECK(m.kept() && volume.written.empty());
			for (uint8_t i = 1; i < 6; i++) { CHECK(m.write(i, pattern(50, i)) == kIOReturnSuccess && volume.written.empty()); }
			volume.fault = Volume::kSync;
			CHECK(m.write(1, pattern(9, 9)) == kIOReturnIOError);
		}
		Machine m;
		CHECK(m.kept() && gStore.generation == 6 && m.read(1) == pattern(50, 1));
	}
	for (int answer : { ENXIO, EINVAL }) {                  /* no answers of that kind */
		twoFiles(0);
		volume.noFullSync = answer;
		Machine m;
		CHECK(m.write(7, pattern(50, 1)) == kIOReturnIOError);
	}
	volume.noFullSync = 0;
}

/* A swap whose first save fails is saved at once again */
static void
swapAgain()
{
	volume.files.clear();
	{
		Machine m;
		CHECK(m.write(7, pattern(50, 1)) == kIOReturnSuccess && m.write(8, pattern(60, 2)) == kIOReturnSuccess);
		volume.fault = Volume::kSync;
		volume.times = 1;
		CHECK(m.records->eanSwap(7, 8) == kIOReturnSuccess && volume.times == 0);
		volume.fault = Volume::kNone;
		volume.times = -1;
	}
	Machine m;
	CHECK(m.kept() && m.read(7) == pattern(60, 2) && m.read(8) == pattern(50, 1));
}

/* What Apple's xART does with every change of its table: it writes it under one number and swaps that with the other. The table grows and shrinks */
static void
appleTable()
{
	const uint32_t next = 0x78727450, now = 0x78727443;
	volume.files.clear();
	Bytes key, table;
	for (size_t pages : { 1, 3, 1, 2, 35, 1, 1 }) {
		{
			Machine m;
			if (key.empty()) { key = m.key(); }
			CHECK(m.kept() && m.key() == key && m.read(now) == table);
			table = pattern(pages * 4096, (uint8_t)pages);
			CHECK(m.write(next, table) == kIOReturnSuccess && m.records->eanSwap(next, now) == kIOReturnSuccess);
			CHECK(m.read(now) == table);
		}
		Machine m;
		CHECK(m.kept() && m.key() == key && m.read(now) == table);
	}
}

static void
limits()
{
	volume.files.clear();
	Records all;
	{
		Machine m;
		CHECK(m.write(1, {}) == kIOReturnBadArgument && m.write(1, Bytes(0x23001)) == kIOReturnBadArgument);
		for (uint32_t i = 0; i < 16; i++) {
			all.push_back({ 100 + i, pattern(0x23000, (uint8_t)i) });
			CHECK(m.write(all[i].first, all[i].second) == kIOReturnSuccess);
		}
		CHECK(m.write(1, pattern(1, 1)) == kIOReturnNoSpace && m.holds(all));
		uint8_t few[4], many[0x23001];
		CHECK(m.records->eanRead(100, few, 4) == kIOReturnSuccess && memcmp(few, all[0].second.data(), 4) == 0);
		CHECK(m.records->eanRead(100, many, 0x23001) == kIOReturnNotFound && m.records->eanRead(1, few, 4) == kIOReturnNotFound);
	}
	Machine m;
	CHECK(m.kept() && m.holds(all));
}

static void
swaps()
{
	twoFiles(0);
	Bytes a = kNewer[0].second, b = kNewer[1].second;
	{
		Machine m;
		CHECK(m.records->eanSwap(0xe0000001, 7) == kIOReturnSuccess && m.read(7) == a && m.read(0xe0000001) == b);
		CHECK(m.records->eanSwap(7, 50) == kIOReturnSuccess && m.read(50) == a && m.read(7).empty());
	}
	Machine m;
	CHECK(m.holds({ { 50, a }, { 0xe0000001, b }, kNewer[2] }));
}

/* No memory at one place after the other, while the files are read and while one is written: they stay as they are. Reading is tried again */
static void
noMemory()
{
	for (int newest : { 0, 1 }) {
		/* One for each file, and one for each record of file 0, and of file 1 if that is the newer one */
		const int first = newest == 0 ? 4 : 3, both = newest == 0 ? 5 : 7;
		for (int at = 1; at <= 8; at++) {
			twoFiles(newest);
			auto files = volume.files;
			for (bool stays : { false, true }) {
				memory.failAt = at;
				memory.stays = stays;
				Machine m;
				memory.failAt = 0;
				memory.stays = false;
				bool kept = !stays || at > both, one = kept || at > first;
				CHECK(volume.files == files && m.kept() == kept && (m.key() == kKey) == one && m.holds(kept ? kNewer : !one ? Records{} : newest == 0 ? kNewer : kOld));
			}
			Machine m;
			CHECK(m.kept() && m.holds(kNewer));
			for (int i : { 1, 2 }) {
				memory.failAt = i;
				CHECK(m.write(7, pattern(50, 1)) != kIOReturnSuccess);
				memory.failAt = 0;
				CHECK(m.holds(kNewer) && volume.files == files);
			}
		}
	}
}

/* AES, the way CommonCrypto does it */
static Bytes
aes(CCOperation operation, const Bytes &key, const Bytes &iv, const Bytes &data)
{
	Bytes out(data.size());
	size_t moved = 0;
	CHECK(CCCrypt(operation, kCCAlgorithmAES, 0, key.data(), key.size(), iv.data(), data.data(), data.size(), out.data(), out.size(), &moved) == kCCSuccess && moved == data.size());
	return out;
}
static Bytes
hex(const char *s)
{
	Bytes b;
	for (unsigned x; sscanf(s, "%2x", &x) == 1; s += 2) { b.push_back((uint8_t)x); }
	return b;
}
static IOAESKeyData
keyOf(const Bytes &key, uint32_t number = 0)
{
	IOAESKeyData k = {};
	k.bits = (uint32_t)key.size() * 8;
	memcpy(k.key, key.data(), key.size());
	k.number = number;
	return k;
}
static Bytes
machineKey(const Bytes &key, uint32_t number, size_t size)
{
	Bytes seed(32), k;
	memcpy(&seed[0], &number, 4);
	memcpy(&seed[16], &number, 4);
	seed[4] = 1;
	seed[20] = 2;
	k = aes(kCCEncrypt, key, Bytes(16), seed);
	k.resize(size);
	return k;
}
static int answer;
static void answered(void *to, int r) { *(int *)to = r; }

/* Clear text at one place, cipher text at another; `encrypt` says which one is read. What is around the places must stay */
static bool
crypts(PitayaAES *a, bool encrypt, IOAESKeyData key, const Bytes *iv, const Bytes &clear, const Bytes &cipher)
{
	const size_t clearAt = 24, cipherAt = 5, n = clear.size();
	Bytes x(n + 64, 0xc1), y(n + 64, 0xc2);
	Bytes &source = encrypt ? x : y;
	std::copy(encrypt ? clear.begin() : cipher.begin(), encrypt ? clear.end() : cipher.end(), source.begin() + (encrypt ? clearAt : cipherAt));
	Bytes wantX(n + 64, 0xc1), wantY(n + 64, 0xc2);
	std::copy(clear.begin(), clear.end(), wantX.begin() + clearAt);
	std::copy(cipher.begin(), cipher.end(), wantY.begin() + cipherAt);
	IOAESIV v = {};
	if (iv != nullptr) { memcpy(v.bytes, iv->data(), 16); }
	IOAESIV before = v;
	IOMemoryDescriptor p{ x.data(), x.size() }, c{ y.data(), y.size() };
	answer = 1;
	uint64_t r = a->performAES(&p, &c, n, iv ? &v : nullptr, encrypt ? kPitayaAESEncrypt : kPitayaAESDecrypt, &key, clearAt, cipherAt, answered, &answer);
	return r == kIOReturnSuccess && answer == kIOReturnSuccess && x == wantX && y == wantY && !p.wired && !c.wired && memcmp(&v, &before, 16) == 0;
}

static bool
bothWays(PitayaAES *a, IOAESKeyData key, const Bytes *iv, const Bytes &clear, const Bytes &cipher)
{
	return crypts(a, true, key, iv, clear, cipher) && crypts(a, false, key, iv, clear, cipher);
}

static void
crypto()
{
	twoFiles(1);
	Machine m;
	/* NIST SP 800-38A, F.2 */
	Bytes iv = hex("000102030405060708090a0b0c0d0e0f"), clear = hex("6bc1bee22e409f96e93d7e117393172a");
	CHECK(bothWays(m.aes, keyOf(hex("2b7e151628aed2a6abf7158809cf4f3c")), &iv, clear, hex("7649abac8119b246cee98e9b12e9197d")));
	CHECK(bothWays(m.aes, keyOf(hex("603deb1015ca71be2b73aef0857d77811f352c073b6108d72d9810a30914dff4")), &iv, clear, hex("f58c4c04d6e5f1ba779eabfb5f7bfbd6")));

	const Bytes zero(16);
	for (size_t keySize : { 16u, 24u, 32u }) {
		for (size_t n : { 16u, 48u, 4096u, 1048576u }) {
			Bytes key = pattern(keySize, (uint8_t)n), data = pattern(n, (uint8_t)keySize), own = machineKey(kKey, 0x3e8, keySize);
			CHECK(bothWays(m.aes, keyOf(key), &iv, data, aes(kCCEncrypt, key, iv, data)));
			CHECK(bothWays(m.aes, keyOf(key), nullptr, data, aes(kCCEncrypt, key, zero, data)));
			CHECK(bothWays(m.aes, keyOf(key, 0x3e8), &iv, data, aes(kCCEncrypt, own, iv, data)));   /* by number: what is in `key` does not count */
		}
	}

	/* From one address to another, and in place */
	Bytes data = pattern(64, 1), key = pattern(32, 2), x = data, y(64), sealed = aes(kCCEncrypt, key, iv, data);
	IOAESKeyData k = keyOf(key);
	IOAESIV v;
	memcpy(v.bytes, iv.data(), 16);
	CHECK(m.aes->performAES(x.data(), y.data(), 0, 64, &v, kPitayaAESEncrypt, &k, answered, &answer) == 0 && x == data && y == sealed);
	x.assign(64, 0);
	CHECK(m.aes->performAES(x.data(), y.data(), 0, 64, &v, kPitayaAESDecrypt, &k, answered, &answer) == 0 && x == data && y == sealed);
	CHECK(m.aes->performAES(x.data(), x.data(), 0, 64, &v, kPitayaAESEncrypt, &k, nullptr, nullptr) == 0 && x == sealed);
	CHECK(m.aes->performAES(x.data(), x.data(), 0, 64, &v, kPitayaAESDecrypt, &k, nullptr, nullptr) == 0 && x == data);
}

/* A key that was not made to its end is not left behind either */
static void
noKeyLeft()
{
	twoFiles(1);
	Machine m;
	Bytes data = pattern(64, 1), before = data;
	IOAESKeyData k = keyOf(pattern(32, 2), 0x3e8);
	noKey.on = true;
	CHECK(m.aes->performAES(data.data(), data.data(), 0, 64, nullptr, kPitayaAESEncrypt, &k, answered, &answer) == (uint32_t)kIOReturnError && data == before);
	CHECK(!noKey.on && noKey.key != nullptr && noKey.wiped);
}

/* What cannot be done is refused, and nothing is written */
static void
refusals()
{
	twoFiles(1);
	Machine m;
	Bytes x = pattern(64, 1), y = pattern(64, 2);
	const Bytes x0 = x, y0 = y;
	IOAESKeyData k = keyOf(pattern(16, 1)), odd = k;
	auto refused = [&](uint64_t size, IOAESKeyData *key, uint64_t at, bool xFails, bool yFails) {
		bool good = true;
		for (IOAESOperation o : { kPitayaAESEncrypt, kPitayaAESDecrypt }) {
			IOMemoryDescriptor p{ x.data(), x.size(), xFails }, c{ y.data(), y.size(), yFails };
			answer = 0;
			uint64_t r = m.aes->performAES(&p, &c, size, nullptr, o, key, at, at, answered, &answer);
			good = good && r != kIOReturnSuccess && (uint32_t)answer == r && !p.wired && !c.wired && x == x0 && y == y0;
		}
		return good;
	};
	for (uint64_t size : { 0ull, 1ull, 15ull, 17ull, 1048592ull, ~0ull }) { CHECK(refused(size, &k, 0, false, false)); }
	for (uint32_t bits : { 0u, 8u, 64u, 136u, 264u, 512u, 0xffffffffu }) {
		odd.bits = bits;
		CHECK(refused(16, &odd, 0, false, false));
	}
	CHECK(refused(16, &k, 0, true, false) && refused(16, &k, 0, false, true) && refused(32, &k, 64, false, false));
	/* Half of it is there, of what is read or of the place it goes to */
	for (IOAESOperation o : { kPitayaAESEncrypt, kPitayaAESDecrypt }) {
		for (bool sourceIsShort : { true, false }) {
			bool clearIsShort = sourceIsShort == (o == kPitayaAESEncrypt);
			IOMemoryDescriptor p{ x.data(), x.size() }, c{ y.data(), y.size() };
			answer = 0;
			uint64_t r = m.aes->performAES(&p, &c, 32, nullptr, o, &k, clearIsShort ? 48 : 0, clearIsShort ? 0 : 48, answered, &answer);
			CHECK(r != kIOReturnSuccess && (uint32_t)answer == r && !p.wired && !c.wired);
			CHECK(sourceIsShort ? x == x0 && y == y0 : o == kPitayaAESEncrypt ? x == x0 : y == y0);
			x = x0;
			y = y0;
		}
	}
	memory.failAt = 1;
	IOMemoryDescriptor p{ x.data(), x.size() }, c{ y.data(), y.size() };
	CHECK(m.aes->performAES(&p, &c, 16, nullptr, kPitayaAESEncrypt, &k, 0, 0, nullptr, nullptr) != kIOReturnSuccess && y == y0);
}

/* The key of a number belongs to what is sealed with it, and comes from files with these names: none of that may ever change */
static void
sameKeys()
{
	Bytes key(32);
	for (int i = 0; i < 32; i++) { key[(size_t)i] = (uint8_t)i; }
	for (uint64_t g : { 2, 3 }) {
		volume.files.clear();
		volume.files[g == 2 ? "/System/Volumes/xarts/.PiSecrets.0" : "/System/Volumes/xarts/.PiSecrets.1"] = made(g, key, {});
		Machine m;
		Bytes clear = pattern(32, 1), iv(16), own = hex("1ca1a3bbc85343c45debb7d35aa3f074aab33c39a67508efa7c8161e7c185e26");
		CHECK(own == machineKey(key, 0x3e8, 32));
		CHECK(bothWays(m.aes, keyOf(Bytes(32), 0x3e8), nullptr, clear, aes(kCCEncrypt, own, iv, clear)));
		CHECK(!crypts(m.aes, true, keyOf(Bytes(32), 0x3e9), nullptr, clear, aes(kCCEncrypt, own, iv, clear)));
	}
}

/* The machine goes down while the volume is still waited for, as at the end of the installer's second stage, which has no such volume: the wait
 * ends in time for the kernel, the key store gets an AES that works and no error, and neither file is made or changed. As long as the root volume
 * may still come, or comes back at once, nobody is given a new key */
static void
goesDown()
{
	Bytes clear = pattern(32, 1), zero(16);
	auto numbered = [&](Machine &m, const Bytes &key) { return bothWays(m.aes, keyOf(Bytes(32), 5), nullptr, clear, aes(kCCEncrypt, machineKey(key, 5, 32), zero, clear)); };
	for (bool files : { true, false }) {
		for (unsigned from : { 0u, 5000u }) {
			volume.files.clear();
			if (files) { twoFiles(1); }
			const auto before = volume.files;
			volume.mounted = false;
			volume.root = from == 0;
			volume.rootFrom = from;
			volume.rootTo = 60000;
			{
				Machine m;
				CHECK(!m.kept() && gStore.how == Store::kMemoryOnly && volume.slept >= 60000 && volume.slept <= 62100);
				CHECK(m.records->registered && m.key() != kKey && numbered(m, m.key()) && m.holds({}));
				CHECK(m.write(1, pattern(5, 1)) == kIOReturnSuccess && m.read(1) == pattern(5, 1) && volume.files == before);
			}
			volume.rootTo = 0;
			volume.root = volume.mounted = true;
			Machine m;
			CHECK(m.kept() && (files ? m.key() == kKey && m.holds(kNewer) && volume.files == before : m.holds({})));
		}
	}

	/* The root volume comes late, or is away for a moment: the old key, and not one more */
	for (int late : { 1, 0 }) {
		twoFiles(1);
		const auto before = volume.files;
		volume.mounted = false;
		volume.root = !late;
		volume.rootFrom = late ? 200000 : 0;
		volume.rootTo = late ? 1000000 : 60000;
		volume.rootBack = late ? 0 : 61900;
		volume.comesAfter = 250000;
		{
			Machine m;
			CHECK(m.kept() && m.key() == kKey && m.holds(kNewer) && volume.slept == 250000 && volume.files == before && numbered(m, kKey));
		}
		volume.rootFrom = volume.rootTo = volume.rootBack = volume.comesAfter = 0;
		volume.root = volume.mounted = true;
	}

	/* A write when the volume is gone already: refused, and the next start has everything as it was before */
	twoFiles(1);
	const auto before = volume.files;
	{
		Machine m;
		volume.root = false;
		CHECK(m.write(7, pattern(9, 4)) == kIOReturnIOError && m.holds(kNewer) && volume.files == before);
		volume.root = true;
	}
	Machine m;
	CHECK(m.kept() && m.key() == kKey && m.holds(kNewer) && volume.files == before);
}

/* Before the volume is there: the AES shows itself and works with a key that it is given; a key by number and the records wait */
static void
beforeTheVolume()
{
	twoFiles(0);
	volume.mounted = false;
	volume.comesAfter = 2000;
	Bytes clear = pattern(32, 1), key = pattern(32, 2), zero(16);
	std::unique_lock<std::mutex> hold(volume.gate);
	{
		Machine m(false);
		CHECK(m.aes->registered && !m.records->registered);
		CHECK(bothWays(m.aes, keyOf(key), nullptr, clear, aes(kCCEncrypt, key, zero, clear)));
		std::atomic<bool> done{ false }, good{ false };
		std::thread t([&] {
			good = bothWays(m.aes, keyOf(Bytes(32), 5), nullptr, clear, aes(kCCEncrypt, machineKey(kKey, 5, 32), zero, clear));
			done = true;
		});
		std::this_thread::sleep_for(std::chrono::milliseconds(50));
		CHECK(!done && !m.records->registered);
		hold.unlock();
		t.join();
		allThreadsEnd();
		CHECK(good && m.records->registered && m.kept() && m.holds(kNewer));
	}
	volume.comesAfter = 0;
}

/* One class called AppleNVMeEAN, with the drive family's and without it, and ours below it */
static void
classes()
{
	const OSMetaClass *ours = AppleNVMeEAN::gMetaClass.getSuperClass();
	CHECK(ours == &PitayaSecretsNoDrive::gMetaClass && ours == OSMetaClass::getMetaClassWithName("AppleNVMeEAN") && strcmp(AppleNVMeEAN::gMetaClass.getClassName(), "PitayaSecretsRecords") == 0);
	PitayaSecretsNoDrive::gMetaClass.name = "-";                /* as if ours were not there yet */
	AppleNVMeEAN::gMetaClass.name = "--";
	{
		OSMetaClass family("AppleNVMeEAN", nullptr, 0);
		PitayaSecretsNoDrive::MetaClass empty;
		AppleNVMeEAN::MetaClass records;
		CHECK(strcmp(empty.getClassName(), "PitayaSecretsNoDrive") == 0 && records.getSuperClass() == &family && strcmp(records.getClassName(), "PitayaSecretsRecords") == 0);
	}
	PitayaSecretsNoDrive::gMetaClass.name = "AppleNVMeEAN";
	AppleNVMeEAN::gMetaClass.name = "PitayaSecretsRecords";
}

/* No part of a key or a record is in the log */
static void
quiet()
{
	for (const Bytes &secret : { kKey, kNewer[0].second, kOld[0].second }) {
		for (const char *form : { "%02x", "%02X" }) {
			char s[9];
			for (int i = 0; i < 4; i++) { snprintf(s + 2 * i, 3, form, secret[(size_t)i]); }
			CHECK(log_.find(s) == std::string::npos);
		}
		CHECK(log_.find(std::string(secret.begin(), secret.begin() + 4)) == std::string::npos);
	}
	CHECK(!log_.empty());
}

int
allTests()
{
	firstStart();
	inTurn();
	damaged();
	bothDamaged();
	rights();
	noFiles();
	generations();
	unreadable();
	firstWriteFails();
	empty();
	noVolume();
	volumeGoes();
	failedWrites();
	onTheDrive();
	swapAgain();
	appleTable();
	limits();
	swaps();
	noMemory();
	crypto();
	noKeyLeft();
	refusals();
	sameKeys();
	beforeTheVolume();
	goesDown();
	classes();
	quiet();
	puts(wrong ? "WRONG" : "good");
	return wrong;
}

int
main()
{
	return allTests();
}
