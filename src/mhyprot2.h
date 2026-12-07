#pragma once
//
// mhyprot2 / mhyprot3 driver protocol definitions.
// Reconstructed from khang06/mhynot2 (GPL-style reference) and byte-verified
// against the actual mhyprot2.Sys / mhyprot3.Sys shipped with this game build.
//
// Both drivers create the same device object:  \DosDevices\mhyprot2
// i.e. user-mode opens  \\.\mhyprot2  and talks over DeviceIoControl.
//
#include <cstdint>
#include <cstring>
#include <vector>

// ---------------------------------------------------------------------------
// IOCTL codes (CTL_CODE(...) values)
// ---------------------------------------------------------------------------
enum class MhyProt2Ioctl : uint32_t {
    DrvInit           = 0x80034000,
    MDL               = 0x81004000,
    HeartBeat         = 0x81014000,
    HeartBeat2        = 0x80024000, // "ProcessHips" in 1.5
    RWMemory          = 0x81074000,
    EnumProcessList   = 0x83014000,
    ListProcessModule = 0x81054000,
    FreeSharedMemory  = 0x82004000,
    EnumDrivers       = 0x82024000,
    KillProcess       = 0x81034000,
    GetDriverStatus   = 0x82114000,
    GetDriverVersion  = 0x81084000,
    GetProcessHandles = 0x82034000,
};

// ---------------------------------------------------------------------------
// Packet structures (exact binary layout matters; sizes are asserted below)
// ---------------------------------------------------------------------------
struct ListProcessModuleRequest {
    uint32_t pid;
    uint32_t max_count;
};
struct ListProcessModuleResponse {
    void*    base;
    uint32_t size;
    wchar_t  name[128];
    wchar_t  path[260]; // MAX_PATH
};

struct EnumProcessListRequest {
    uint32_t struct_size; // 0x88
    uint32_t max_count;
    uint8_t  pad[0x88 - 0x8];
};
struct EnumProcessListResponse {
    int32_t  pid;
    wchar_t  path[260];
    void*    eprocess;      // kernel-mode address
    uint64_t create_time;
    int32_t  is_64bit;
    uint8_t  gap224[0x84];
};

struct RWMemoryRequest {
    uint64_t mode;          // 1 = this->target, 0 = target->this
    uint32_t target_pid;
    uint32_t pad;
    void*    to_addr;
    void*    from_addr;
    uint32_t size;
};

struct MDLRequest {
    void* process_event;
    void* image_event;
    void* thread_event;
    void* heartbeat_event;
};
struct MDLResponse {
    void* process_shared_mem;
    void* image_shared_mem;
    void* thread_shared_mem;
    void* dummy;            // always 0
};

struct GetProcessHandlesRequest {
    uint32_t unknown;
    uint32_t pid;
};
struct GetProcessHandlesEntry {
    uint8_t  gap0[4];
    int32_t  handle;
    void*    obj_body;
    wchar_t  path[259];
    uint8_t  gap216[6];
    wchar_t  type[259];
};
struct GetProcessHandlesResponse {
    uint32_t status;
    uint32_t count;
    GetProcessHandlesEntry* shared_mem;
    void*    pmdl;
    void*    kernel_mem;
};

struct EnumDriversRequest {
    uint32_t unk1;
    uint32_t unk2;
};
struct EnumDriversEntry {
    uint8_t  gap0[8];
    void*    base;
    uint32_t size;
    uint8_t  gap14[256];
    wchar_t  path[259];
    uint8_t  gap31A[262];
};
struct EnumDriversResponse {
    uint32_t status;
    uint32_t count;
    EnumDriversEntry* shared_mem;
    void*    pmdl;
    void*    kernel_mem;
};

struct FreeSharedMemoryRequest {
    void* shared_mem;
    void* pmdl;
    void* kernel_mem;
};

static_assert(sizeof(ListProcessModuleRequest)  == 8,     "ListProcessModuleRequest size");
static_assert(sizeof(ListProcessModuleResponse)  == 0x318, "ListProcessModuleResponse size");
static_assert(sizeof(EnumProcessListRequest)     == 0x88,  "EnumProcessListRequest size");
static_assert(sizeof(EnumProcessListResponse)    == 0x2A8, "EnumProcessListResponse size");
static_assert(sizeof(RWMemoryRequest)            == 0x28,  "RWMemoryRequest size");
static_assert(sizeof(MDLRequest)                 == 0x20,  "MDLRequest size");
static_assert(sizeof(MDLResponse)                == 0x20,  "MDLResponse size");
static_assert(sizeof(GetProcessHandlesRequest)   == 0x8,   "GetProcessHandlesRequest size");
static_assert(sizeof(GetProcessHandlesEntry)     == 0x428, "GetProcessHandlesEntry size");
static_assert(sizeof(GetProcessHandlesResponse)  == 0x20,  "GetProcessHandlesResponse size");
static_assert(sizeof(EnumDriversRequest)         == 0x8,   "EnumDriversRequest size");
static_assert(sizeof(EnumDriversEntry)           == 0x420, "EnumDriversEntry size");
static_assert(sizeof(EnumDriversResponse)        == 0x20,  "EnumDriversResponse size");
static_assert(sizeof(FreeSharedMemoryRequest)    == 0x18,  "FreeSharedMemoryRequest size");

// ---------------------------------------------------------------------------
// miHoYo's MT19937-64 variant (modified temper). This MUST match the driver
// bit-for-bit or packet crypto will not round-trip.
//   mag01     = 0xB5026F5AA96619E9   (standard)
//   init mult = 0x5851F42D4C957F2D   (standard)
//   temper    = 0x555555555, 0x38EB3FFFF6D3, 0xFFFFFFFFFFFFBF77  (miHoYo)
// ---------------------------------------------------------------------------
struct Mt64 {
    uint64_t mt[312];
    int      mti;
    int      initialized;
};

inline uint32_t LOWD32(uint64_t x) { return (uint32_t)(x & 0xFFFFFFFFull); }

inline void mt64_init(Mt64* m, uint64_t seed) {
    m->mti = 0;
    m->initialized = 0;
    std::memset(m->mt, 0, sizeof(m->mt));
    m->mt[0] = seed;
    m->initialized = 1;
    m->mti = 1;
    do {
        m->mt[m->mti] = (uint64_t)m->mti
                      + 0x5851F42D4C957F2DULL * (m->mt[m->mti - 1] ^ (m->mt[m->mti - 1] >> 62));
        ++m->mti;
    } while (m->mti < 312);
}

inline uint64_t mt64_update(Mt64* m) {
    static const uint64_t mag01[2] = { 0ULL, 0xB5026F5AA96619E9ULL };
    if (!m || !m->initialized)
        return 0;

    int mti = m->mti;
    if (mti >= 312) {
        int i = 0;
        // first loop: i in [0, 156)
        for (i = 0; i < 156; i++) {
            uint64_t x = (m->mt[i] ^ (uint64_t)((LOWD32(m->mt[i]) ^ LOWD32(m->mt[i + 1])) & 0x7FFFFFFFull)) >> 1;
            m->mt[i] = x ^ m->mt[i + 156] ^ mag01[m->mt[i + 1] & 1];
        }
        // second loop: i in [156, 311)
        for (; i < 311; i++) {
            uint64_t x = (m->mt[i] ^ (uint64_t)((LOWD32(m->mt[i]) ^ LOWD32(m->mt[i + 1])) & 0x7FFFFFFFull)) >> 1;
            m->mt[i] = x ^ m->mt[i - 156] ^ mag01[m->mt[i + 1] & 1];
        }
        // final element: wraps mt[311] with mt[0]
        {
            uint64_t x = (m->mt[311] ^ (uint64_t)((LOWD32(m->mt[311]) ^ LOWD32(m->mt[0])) & 0x7FFFFFFFull)) >> 1;
            m->mt[311] = x ^ m->mt[155] ^ mag01[m->mt[0] & 1];
        }
        m->mti = 0;
        mti = 0;
    }

    uint64_t v4 = m->mt[mti];
    m->mti = mti + 1;

    uint64_t a = (v4 >> 29) & 0x555555555ULL;
    uint64_t v5 = (((a ^ v4) & 0x38EB3FFFF6D3ULL) << 17) ^ a ^ v4;
    uint64_t t = (v5 & 0xFFFFFFFFFFFFBF77ULL) << 37;
    return t ^ v5 ^ ((t ^ v5) >> 43);
}

// ---------------------------------------------------------------------------
// Packet encryption. Every IOCTL (except DrvInit) is wrapped:
//   [8-byte key][encrypted payload]
// Decrypt: skip first 8 bytes -> key, decrypt rest with that key.
// Encrypt: key = 0xDEADBEEFDEADBEEF, encrypt payload, prepend key.
// Stream: block[i] ^= (key + i*16) ^ mt64_update()  (mti reset to 0 first)
// ---------------------------------------------------------------------------
class PacketCrypt {
public:
    static uint64_t Init(uint64_t seed) {
        mt64_init(&mt_, seed);
        uint64_t ret = 0;
        for (int i = 0; i < 7; i++)
            ret = mt64_update(&mt_);
        inited_ = true;
        return ret;
    }

    static std::vector<uint8_t> Decrypt(const void* data, size_t size) {
        return Crypt((const uint8_t*)data + 8, size - 8, *(const uint64_t*)data);
    }

    static std::vector<uint8_t> Encrypt(const void* data, size_t size) {
        const uint64_t key = 0xDEADBEEFDEADBEEFULL;
        std::vector<uint8_t> out(size + 8);
        *(uint64_t*)out.data() = key;
        std::vector<uint8_t> body = Crypt(data, size, key);
        std::memcpy(out.data() + 8, body.data(), size);
        return out;
    }

private:
    static std::vector<uint8_t> Crypt(const void* data, size_t size, uint64_t key) {
        std::vector<uint8_t> out(size);
        if (!inited_)
            return out;

        mt_.mti = 0; // reuse the state, reset the counter
        const uint8_t* src = (const uint8_t*)data;
        size_t full = size / 8;
        for (size_t i = 0; i < full; i++) {
            uint64_t blk;
            std::memcpy(&blk, src + i * 8, 8);
            uint64_t offset_key = key + (uint64_t)i * 16;
            uint64_t enc = offset_key ^ mt64_update(&mt_) ^ blk;
            std::memcpy(out.data() + i * 8, &enc, 8);
            mt_.mti %= 312;
        }
        // remainder is copied as-is
        if (size % 8)
            std::memcpy(out.data() + full * 8, src + full * 8, size % 8);
        return out;
    }

    inline static Mt64 mt_{};
    inline static bool inited_ = false;
};
