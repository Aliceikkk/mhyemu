// mhyemu - user-mode emulator for the mhyprot2.sys / mhyprot3.sys driver.
//
// The game's anti-cheat (mhypbase.dll) tries to install + open \\.\mhyprot2 and
// talk to it via DeviceIoControl. On Windows 11 the real kernel driver refuses
// to load (revoked signing certificate / HVCI), so the game aborts with
// "Driver installation failed".
//
// This DLL is injected into the game process and emulates the whole driver in
// user mode by hooking:
//   - service APIs (OpenSCManager/Create/Open/Start/Query/Control/Delete/Close)
//     -> fake a successfully installed + running "mhyprot2" service
//   - CreateFileW/CreateFileA        -> fake opening \\.\mhyprot2
//   - DeviceIoControl                -> emulate the IOCTLs + packet crypto
//   - TerminateProcess               -> stop the game from killing the debugger
//
// Reference: https://github.com/khang06/mhynot2 (protocol verified against the
// shipped mhyprot2.Sys / mhyprot3.Sys bytes).
//
#define NOMINMAX
#include <windows.h>
#include <psapi.h>
#include <tlhelp32.h>
#include <shlwapi.h>
#include <winternl.h>
#include <cstdio>
#include <cstdint>
#include <cstring>
#include <mutex>
#include <vector>
#include <string>

#include <MinHook.h>
#include "mhyprot2.h"
#include "redirect.h"
#include "logging.h"

#pragma comment(lib, "psapi.lib")
#pragma comment(lib, "shlwapi.lib")
#pragma comment(lib, "advapi32.lib")

// ---------------------------------------------------------------------------
// globals
// ---------------------------------------------------------------------------
static const SC_HANDLE DUMMY_HANDLE         = (SC_HANDLE)(ULONG_PTR)0x0B00B135;
static const SC_HANDLE MANAGER_DUMMY_HANDLE  = (SC_HANDLE)(ULONG_PTR)0xD0D0CACA;

static HANDLE      g_driver_pipe  = INVALID_HANDLE_VALUE;
static bool        g_service_created = false;
static std::mutex  g_ioctl_mtx;

static HMODULE     g_self_module = nullptr;
static uintptr_t   g_self_base = 0;
static size_t      g_self_size = 0;
static std::wstring g_self_name = L"mhyemu.dll";

static const char* IoctlName(uint32_t code) {
    switch (code) {
        case (uint32_t)MhyProt2Ioctl::DrvInit:           return "DrvInit";
        case (uint32_t)MhyProt2Ioctl::MDL:               return "MDL";
        case (uint32_t)MhyProt2Ioctl::HeartBeat:         return "HeartBeat";
        case (uint32_t)MhyProt2Ioctl::HeartBeat2:        return "HeartBeat2";
        case (uint32_t)MhyProt2Ioctl::RWMemory:          return "RWMemory";
        case (uint32_t)MhyProt2Ioctl::EnumProcessList:   return "EnumProcessList";
        case (uint32_t)MhyProt2Ioctl::ListProcessModule: return "ListProcessModule";
        case (uint32_t)MhyProt2Ioctl::FreeSharedMemory:  return "FreeSharedMemory";
        case (uint32_t)MhyProt2Ioctl::EnumDrivers:       return "EnumDrivers";
        case (uint32_t)MhyProt2Ioctl::KillProcess:       return "KillProcess";
        case (uint32_t)MhyProt2Ioctl::GetDriverStatus:   return "GetDriverStatus";
        case (uint32_t)MhyProt2Ioctl::GetDriverVersion:  return "GetDriverVersion";
        case (uint32_t)MhyProt2Ioctl::GetProcessHandles: return "GetProcessHandles";
        default: return "???";
    }
}

static std::wstring PidToName(DWORD pid) {
    HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
    if (snap == INVALID_HANDLE_VALUE)
        return L"???";
    PROCESSENTRY32W pe;
    pe.dwSize = sizeof(pe);
    std::wstring ret = L"???";
    if (Process32FirstW(snap, &pe)) {
        do {
            if (pe.th32ProcessID == pid) { ret = pe.szExeFile; break; }
        } while (Process32NextW(snap, &pe));
    }
    CloseHandle(snap);
    return ret;
}

// ---------------------------------------------------------------------------
// heartbeat thread (signals the heartbeat event periodically, like the driver)
// ---------------------------------------------------------------------------
static DWORD WINAPI HeartbeatThread(LPVOID param) {
    Log("EMU", "HeartbeatThread started");
    uint64_t iters = 0;
    for (;;) {
        Sleep(100);
        iters++;
        if (iters % 30 == 11)
            SetEvent((HANDLE)param); // KeSetEvent(heartbeat_event, 0, 0)
    }
    return 0;
}

// ---------------------------------------------------------------------------
// emulation backend
// ---------------------------------------------------------------------------
static std::vector<uint8_t> EmuDriverInit(const uint8_t* input, size_t input_size) {
    // input is 16 bytes: [key?][seed]; the real client XORs the seed first
    uint64_t seed = ((const uint64_t*)input)[1] ^ 0xEBBAAEF4FFF89042ULL;
    uint64_t val = PacketCrypt::Init(seed);
    std::vector<uint8_t> out(8);
    std::memcpy(out.data(), &val, 8);
    Log("IOCTL", "DrvInit: seed=0x%016llx -> 0x%016llx", (unsigned long long)seed, (unsigned long long)val);
    return out;
}

static std::vector<uint8_t> EmuHandleIoctl(uint32_t code, const std::vector<uint8_t>& in) {
    switch (code) {
        case (uint32_t)MhyProt2Ioctl::HeartBeat: {
            std::vector<uint8_t> out(8);
            *(uint64_t*)out.data() = 0xc8;
            return out;
        }
        case (uint32_t)MhyProt2Ioctl::HeartBeat2: {
            std::vector<uint8_t> out(8);
            *(uint64_t*)out.data() = 2;
            return out;
        }
        case (uint32_t)MhyProt2Ioctl::GetDriverStatus:
        case (uint32_t)MhyProt2Ioctl::GetDriverVersion: {
            std::vector<uint8_t> out(4);
            *(uint32_t*)out.data() = 0;
            return out;
        }
        case (uint32_t)MhyProt2Ioctl::ListProcessModule: {
            if (in.size() < sizeof(ListProcessModuleRequest)) return {};
            const auto* req = (const ListProcessModuleRequest*)in.data();
            Log("IOCTL", "ListProcessModule: pid=%u (%ls), max=%u", req->pid, PidToName(req->pid).c_str(), req->max_count);

            std::vector<ListProcessModuleResponse> mods;
            HMODULE hmods[512];
            DWORD   needed = 0;
            if (EnumProcessModules(GetCurrentProcess(), hmods, sizeof(hmods), &needed)) {
                int count = needed / sizeof(HMODULE);
                for (int i = 0; i < count; i++) {
                    MODULEINFO mi{};
                    GetModuleInformation(GetCurrentProcess(), hmods[i], &mi, sizeof(mi));
                    ListProcessModuleResponse r{};
                    r.base = hmods[i];
                    r.size = (uint32_t)mi.SizeOfImage;
                    GetModuleFileNameW(hmods[i], r.path, MAX_PATH);
                    wcsncpy(r.name, PathFindFileNameW(r.path), 127);
                    r.name[127] = 0;

                    if (_wcsicmp(r.name, g_self_name.c_str()) == 0) {
                        Log("IOCTL", "ListProcessModule: hidden self (%ls)", r.name);
                        continue;
                    }
                    mods.push_back(r);
                }
            }

            std::vector<uint8_t> out(mods.size() * sizeof(ListProcessModuleResponse) + 4);
            *(uint32_t*)out.data() = (uint32_t)mods.size();
            if (mods.size() <= req->max_count && !mods.empty())
                std::memcpy(out.data() + 4, mods.data(), mods.size() * sizeof(ListProcessModuleResponse));
            return out;
        }
        case (uint32_t)MhyProt2Ioctl::EnumProcessList: {
            if (in.size() < sizeof(EnumProcessListRequest)) return {};
            const auto* req = (const EnumProcessListRequest*)in.data();
            Log("IOCTL", "EnumProcessList: struct_size=0x%x, max=%u", req->struct_size, req->max_count);

            EnumProcessListResponse r{};
            FILETIME ct{}, et{}, kt{}, ut{};
            GetProcessTimes(GetCurrentProcess(), &ct, &et, &kt, &ut);
            std::memcpy(&r.create_time, &ct, sizeof(r.create_time));
            r.eprocess = (void*)0xFFFF8002B86962E0ull; // fake kernel pointer
            r.pid = (int32_t)GetCurrentProcessId();
            r.is_64bit = 1;
            GetModuleFileNameW(nullptr, r.path, MAX_PATH);

            std::vector<uint8_t> out(sizeof(r) + 4);
            *(uint32_t*)out.data() = 1;
            std::memcpy(out.data() + 4, &r, sizeof(r));
            return out;
        }
        case (uint32_t)MhyProt2Ioctl::RWMemory: {
            if (in.size() < sizeof(RWMemoryRequest)) return {};
            const auto* req = (const RWMemoryRequest*)in.data();
            Log("IOCTL", "RWMemory: mode=%llu pid=%u to=%p from=%p size=0x%x",
                (unsigned long long)req->mode, req->target_pid, req->to_addr, req->from_addr, req->size);

            std::vector<uint8_t> out(4);
            *(uint32_t*)out.data() = 0;
            if (req->target_pid == GetCurrentProcessId()) {
                MEMORY_BASIC_INFORMATION mbi{};
                if (VirtualQuery(req->to_addr, &mbi, 0x1000)) {
                    if (mbi.Protect == PAGE_READWRITE || mbi.Protect == PAGE_EXECUTE_READWRITE) {
                        // hide our own image if the game tries to read it
                        uintptr_t from = (uintptr_t)req->from_addr;
                        if (from >= g_self_base && from < g_self_base + g_self_size) {
                            std::memset(req->to_addr, 0, req->size);
                        } else {
                            std::memcpy(req->to_addr, req->from_addr, req->size);
                        }
                        *(uint32_t*)out.data() = req->size;
                    }
                }
            }
            return out;
        }
        case (uint32_t)MhyProt2Ioctl::MDL: {
            if (in.size() < sizeof(MDLRequest)) return {};
            const auto* req = (const MDLRequest*)in.data();
            Log("IOCTL", "MDL: process=%p image=%p thread=%p heartbeat=%p",
                req->process_event, req->image_event, req->thread_event, req->heartbeat_event);

            CreateThread(nullptr, 0, HeartbeatThread, req->heartbeat_event, 0, nullptr);

            MDLResponse r{};
            r.image_shared_mem    = (void*)0xCAFEBEBECAFEBEBEull;
            r.process_shared_mem  = (void*)0xCAFEB0BACAFEB0BAull;
            r.thread_shared_mem   = (void*)0xCAFED00DCAFED00Dull;
            r.dummy = nullptr;
            std::vector<uint8_t> out(sizeof(r));
            std::memcpy(out.data(), &r, sizeof(r));
            return out;
        }
        case (uint32_t)MhyProt2Ioctl::FreeSharedMemory: {
            if (in.size() < sizeof(FreeSharedMemoryRequest)) return {};
            const auto* req = (const FreeSharedMemoryRequest*)in.data();
            Log("IOCTL", "FreeSharedMemory: shared=%p pmdl=%p kmem=%p", req->shared_mem, req->pmdl, req->kernel_mem);
            if (req->shared_mem) free(req->shared_mem);
            std::vector<uint8_t> out(4);
            *(uint32_t*)out.data() = 0;
            return out;
        }
        case (uint32_t)MhyProt2Ioctl::GetProcessHandles: {
            if (in.size() < sizeof(GetProcessHandlesRequest)) return {};
            const auto* req = (const GetProcessHandlesRequest*)in.data();
            Log("IOCTL", "GetProcessHandles: pid=%u", req->pid);
            GetProcessHandlesResponse r{};
            r.status = 0xFFFFFFFF; // "no handles"
            std::vector<uint8_t> out(sizeof(r));
            std::memcpy(out.data(), &r, sizeof(r));
            return out;
        }
        case (uint32_t)MhyProt2Ioctl::EnumDrivers: {
            if (in.size() < sizeof(EnumDriversRequest)) return {};
            const auto* req = (const EnumDriversRequest*)in.data();
            Log("IOCTL", "EnumDrivers: unk1=%u unk2=%u", req->unk1, req->unk2);

            std::vector<EnumDriversEntry> drvs;
            LPVOID drivers[512];
            DWORD  needed = 0;
            if (EnumDeviceDrivers(drivers, sizeof(drivers), &needed)) {
                int count = needed / sizeof(LPVOID);
                for (int i = 0; i < count; i++) {
                    EnumDriversEntry r{};
                    r.base = drivers[i];
                    GetDeviceDriverFileNameW(drivers[i], r.path, 259);
                    r.size = 0x420000;
                    drvs.push_back(r);
                }
            }

            EnumDriversResponse r{};
            r.status = 0;
            r.count  = (uint32_t)drvs.size();
            r.kernel_mem = (void*)0xDEAD2BADDEAD2BADull;
            r.pmdl       = (void*)0xDEADD00DDEADD00Dull;
            r.shared_mem = (EnumDriversEntry*)malloc(drvs.size() * sizeof(EnumDriversEntry));
            if (r.shared_mem)
                std::memcpy(r.shared_mem, drvs.data(), drvs.size() * sizeof(EnumDriversEntry));

            std::vector<uint8_t> out(sizeof(r));
            std::memcpy(out.data(), &r, sizeof(r));
            return out;
        }
        default:
            Log("IOCTL", "Unhandled ioctl 0x%08x (%s), input_bytes=%zu", code, IoctlName(code), in.size());
            return {};
    }
}

// ---------------------------------------------------------------------------
// hooked function originals
// ---------------------------------------------------------------------------
static BOOL(WINAPI* orig_DeviceIoControl)(HANDLE, DWORD, LPVOID, DWORD, LPVOID, DWORD, LPDWORD, LPOVERLAPPED) = nullptr;
static HANDLE(WINAPI* orig_CreateFileW)(LPCWSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE) = nullptr;
static HANDLE(WINAPI* orig_CreateFileA)(LPCSTR, DWORD, DWORD, LPSECURITY_ATTRIBUTES, DWORD, DWORD, HANDLE) = nullptr;
static BOOL(WINAPI* orig_TerminateProcess)(HANDLE, UINT) = nullptr;

static SC_HANDLE(WINAPI* orig_OpenSCManagerW)(LPCWSTR, LPCWSTR, DWORD) = nullptr;
static SC_HANDLE(WINAPI* orig_CreateServiceW)(SC_HANDLE, LPCWSTR, LPCWSTR, DWORD, DWORD, DWORD, DWORD, LPCWSTR, LPCWSTR, LPDWORD, LPCWSTR, LPCWSTR, LPCWSTR) = nullptr;
static SC_HANDLE(WINAPI* orig_OpenServiceW)(SC_HANDLE, LPCWSTR, DWORD) = nullptr;
static BOOL(WINAPI* orig_StartServiceW)(SC_HANDLE, DWORD, LPCWSTR*) = nullptr;
static BOOL(WINAPI* orig_QueryServiceStatus)(SC_HANDLE, LPSERVICE_STATUS) = nullptr;
static BOOL(WINAPI* orig_ControlService)(SC_HANDLE, DWORD, LPSERVICE_STATUS) = nullptr;
static BOOL(WINAPI* orig_DeleteService)(SC_HANDLE) = nullptr;
static BOOL(WINAPI* orig_CloseServiceHandle)(SC_HANDLE) = nullptr;

// ---------------------------------------------------------------------------
// hook implementations
// ---------------------------------------------------------------------------
static BOOL WINAPI hook_DeviceIoControl(HANDLE hDevice, DWORD code, LPVOID inBuf, DWORD inSize,
                                        LPVOID outBuf, DWORD outSize, LPDWORD bytesReturned,
                                        LPOVERLAPPED overlapped) {
    std::lock_guard<std::mutex> lock(g_ioctl_mtx);

    bool is_driver = (hDevice == g_driver_pipe);
    bool handled = false;
    BOOL ret = FALSE;
    std::vector<uint8_t> custom_out;

    if (is_driver) {
        Log("IOCTL", "code=0x%08x (%s) in=%u out=%u",
            code, IoctlName(code), inSize, outSize);

        if (code == (uint32_t)MhyProt2Ioctl::DrvInit) {
            if (inBuf && inSize >= 16) {
                custom_out = EmuDriverInit((const uint8_t*)inBuf, inSize);
                handled = true;
                ret = TRUE;
            }
        } else if (inBuf && inSize >= 8) {
            std::vector<uint8_t> plain = PacketCrypt::Decrypt(inBuf, inSize);
            custom_out = EmuHandleIoctl(code, plain);
            if (!custom_out.empty()) {
                custom_out = PacketCrypt::Encrypt(custom_out.data(), custom_out.size());
                handled = true;
                ret = TRUE;
            }
        }
    }

    if (!handled)
        ret = orig_DeviceIoControl(hDevice, code, inBuf, inSize, outBuf, outSize, bytesReturned, overlapped);

    if (handled) {
        DWORD n = (DWORD)(custom_out.size() < outSize ? custom_out.size() : outSize);
        if (outBuf && n) std::memcpy(outBuf, custom_out.data(), n);
        if (bytesReturned) *bytesReturned = n;
    }
    return ret;
}

static bool IsMhyDeviceW(LPCWSTR name) {
    if (!name) return false;
    // accept \\.\mhyprot2 (also tolerate mhyprot3 / case differences)
    const wchar_t* base = name;
    if (!wcsncmp(base, L"\\\\.\\", 4)) base += 4;
    else if (!wcsncmp(base, L"\\\\?\\", 4)) base += 4;
    return (_wcsicmp(base, L"mhyprot2") == 0 || _wcsicmp(base, L"mhyprot3") == 0);
}
static bool IsMhyDeviceA(LPCSTR name) {
    if (!name) return false;
    const char* base = name;
    if (!strncmp(base, "\\\\.\\", 4)) base += 4;
    else if (!strncmp(base, "\\\\?\\", 4)) base += 4;
    return (_stricmp(base, "mhyprot2") == 0 || _stricmp(base, "mhyprot3") == 0);
}

static bool IsMhyServiceName(LPCWSTR name) {
    if (!name) return false;
    // accept any miHoYo anti-cheat driver service (mhyprot2 / mhyprot3 / mhyprot...)
    wchar_t buf[64];
    size_t n = wcsnlen(name, 63);
    for (size_t i = 0; i < n; i++) buf[i] = (wchar_t)towlower(name[i]);
    buf[n] = 0;
    return wcsstr(buf, L"mhyprot") != nullptr;
}

static HANDLE WINAPI hook_CreateFileW(LPCWSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                                      DWORD disp, DWORD flags, HANDLE tmpl) {
    if (IsMhyDeviceW(name)) {
        Log("EMU", "CreateFileW(\\\\.\\mhyprot2) -> dummy handle");
        g_driver_pipe = DUMMY_HANDLE;
        return DUMMY_HANDLE;
    }
    return orig_CreateFileW(name, access, share, sa, disp, flags, tmpl);
}

static HANDLE WINAPI hook_CreateFileA(LPCSTR name, DWORD access, DWORD share, LPSECURITY_ATTRIBUTES sa,
                                      DWORD disp, DWORD flags, HANDLE tmpl) {
    if (IsMhyDeviceA(name)) {
        Log("EMU", "CreateFileA(\\\\.\\mhyprot2) -> dummy handle");
        g_driver_pipe = DUMMY_HANDLE;
        return DUMMY_HANDLE;
    }
    return orig_CreateFileA(name, access, share, sa, disp, flags, tmpl);
}

static BOOL WINAPI hook_TerminateProcess(HANDLE h, UINT code) {
    Log("EMU", "TerminateProcess(%p, %u) blocked", h, code);
    return FALSE;
}

static SC_HANDLE WINAPI hook_OpenSCManagerW(LPCWSTR machine, LPCWSTR db, DWORD access) {
    Log("EMU", "OpenSCManagerW(machine=%ls, db=%ls, access=0x%x)", machine ? machine : L"NULL", db ? db : L"NULL", access);
    return MANAGER_DUMMY_HANDLE;
}

static SC_HANDLE WINAPI hook_CreateServiceW(SC_HANDLE mgr, LPCWSTR name, LPCWSTR display, DWORD acc,
                                            DWORD type, DWORD start, DWORD errCtrl, LPCWSTR bin,
                                            LPCWSTR group, LPDWORD tag, LPCWSTR deps,
                                            LPCWSTR acct, LPCWSTR pass) {
    Log("EMU", "CreateServiceW(name=%ls, bin=%ls)", name ? name : L"NULL", bin ? bin : L"NULL");
    if (IsMhyServiceName(name)) {
        g_service_created = true;
        Log("EMU", "-> fake created");
        return DUMMY_HANDLE;
    }
    return orig_CreateServiceW(mgr, name, display, acc, type, start, errCtrl, bin, group, tag, deps, acct, pass);
}

static SC_HANDLE WINAPI hook_OpenServiceW(SC_HANDLE mgr, LPCWSTR name, DWORD access) {
    Log("EMU", "OpenServiceW(name=%ls)", name ? name : L"NULL");
    if (IsMhyServiceName(name) && g_service_created) {
        Log("EMU", "-> fake open");
        return DUMMY_HANDLE;
    }
    return orig_OpenServiceW(mgr, name, access);
}

static BOOL WINAPI hook_StartServiceW(SC_HANDLE svc, DWORD argc, LPCWSTR* argv) {
    Log("EMU", "StartServiceW(handle=%p)", svc);
    if (svc == DUMMY_HANDLE) { Log("EMU", "-> fake started"); return TRUE; }
    return orig_StartServiceW(svc, argc, argv);
}

static BOOL WINAPI hook_QueryServiceStatus(SC_HANDLE svc, LPSERVICE_STATUS st) {
    if (svc == DUMMY_HANDLE && st) {
        st->dwServiceType             = SERVICE_KERNEL_DRIVER;
        st->dwCurrentState            = SERVICE_RUNNING;
        st->dwControlsAccepted        = SERVICE_ACCEPT_STOP;
        st->dwWin32ExitCode           = NO_ERROR;
        st->dwServiceSpecificExitCode = NO_ERROR;
        st->dwCheckPoint              = 0;
        st->dwWaitHint                = 0;
        Log("EMU", "QueryServiceStatus(dummy) -> RUNNING");
        return TRUE;
    }
    return orig_QueryServiceStatus(svc, st);
}

static BOOL WINAPI hook_ControlService(SC_HANDLE svc, DWORD control, LPSERVICE_STATUS st) {
    Log("EMU", "ControlService(handle=%p, control=0x%x)", svc, control);
    if (svc == DUMMY_HANDLE && st) {
        st->dwServiceType             = SERVICE_KERNEL_DRIVER;
        st->dwCurrentState            = SERVICE_STOPPED;
        st->dwControlsAccepted        = SERVICE_ACCEPT_STOP;
        st->dwWin32ExitCode           = NO_ERROR;
        st->dwServiceSpecificExitCode = NO_ERROR;
        st->dwCheckPoint              = 0;
        st->dwWaitHint                = 0;
        return TRUE;
    }
    return orig_ControlService(svc, control, st);
}

static BOOL WINAPI hook_DeleteService(SC_HANDLE svc) {
    Log("EMU", "DeleteService(handle=%p)", svc);
    if (svc == DUMMY_HANDLE) { g_service_created = false; return TRUE; }
    return orig_DeleteService(svc);
}

static BOOL WINAPI hook_CloseServiceHandle(SC_HANDLE svc) {
    if (svc == DUMMY_HANDLE || svc == MANAGER_DUMMY_HANDLE)
        return TRUE;
    return orig_CloseServiceHandle(svc);
}

// ---------------------------------------------------------------------------
// hook installation
// ---------------------------------------------------------------------------
#define MH_OK_OR_DIE(expr) do { MH_STATUS _s = (expr); if (_s != MH_OK) { \
    Log("EMU", "MinHook failed: %s (status %d)", #expr, (int)_s); return; } } while (0)

static void InstallHooks() {
    MH_OK_OR_DIE(MH_Initialize());

    MH_OK_OR_DIE(MH_CreateHookApi(L"kernel32.dll", "DeviceIoControl",     &hook_DeviceIoControl,  (LPVOID*)&orig_DeviceIoControl));
    MH_OK_OR_DIE(MH_CreateHookApi(L"kernel32.dll", "CreateFileW",         &hook_CreateFileW,      (LPVOID*)&orig_CreateFileW));
    MH_OK_OR_DIE(MH_CreateHookApi(L"kernel32.dll", "CreateFileA",         &hook_CreateFileA,      (LPVOID*)&orig_CreateFileA));
    MH_OK_OR_DIE(MH_CreateHookApi(L"advapi32.dll", "OpenSCManagerW",      &hook_OpenSCManagerW,   (LPVOID*)&orig_OpenSCManagerW));
    MH_OK_OR_DIE(MH_CreateHookApi(L"advapi32.dll", "CreateServiceW",      &hook_CreateServiceW,   (LPVOID*)&orig_CreateServiceW));
    MH_OK_OR_DIE(MH_CreateHookApi(L"advapi32.dll", "OpenServiceW",        &hook_OpenServiceW,     (LPVOID*)&orig_OpenServiceW));
    MH_OK_OR_DIE(MH_CreateHookApi(L"advapi32.dll", "StartServiceW",       &hook_StartServiceW,    (LPVOID*)&orig_StartServiceW));
    MH_OK_OR_DIE(MH_CreateHookApi(L"advapi32.dll", "QueryServiceStatus",  &hook_QueryServiceStatus, (LPVOID*)&orig_QueryServiceStatus));
    MH_OK_OR_DIE(MH_CreateHookApi(L"advapi32.dll", "ControlService",      &hook_ControlService,   (LPVOID*)&orig_ControlService));
    MH_OK_OR_DIE(MH_CreateHookApi(L"advapi32.dll", "DeleteService",       &hook_DeleteService,    (LPVOID*)&orig_DeleteService));
    MH_OK_OR_DIE(MH_CreateHookApi(L"advapi32.dll", "CloseServiceHandle",  &hook_CloseServiceHandle, (LPVOID*)&orig_CloseServiceHandle));

    // TerminateProcess forwards to kernelbase on Win10+, hook the real target.
    HMODULE kb = GetModuleHandleW(L"kernelbase.dll");
    if (kb) {
        void* tp = (void*)GetProcAddress(kb, "TerminateProcess");
        if (tp)
            MH_OK_OR_DIE(MH_CreateHook(tp, &hook_TerminateProcess, (LPVOID*)&orig_TerminateProcess));
    }

    MH_OK_OR_DIE(MH_EnableHook(MH_ALL_HOOKS));
    Log("EMU", "All hooks installed.");
}

// ---------------------------------------------------------------------------
// remove the real mhyprot2 service if one already exists from a prior run
// ---------------------------------------------------------------------------
static void KillRealService() {
    SC_HANDLE sc = OpenSCManagerW(nullptr, nullptr, SC_MANAGER_ALL_ACCESS);
    if (!sc) return; // not admin / no service manager access -> nothing to do
    SC_HANDLE svc = OpenServiceW(sc, L"mhyprot2", DELETE);
    if (svc) {
        DeleteService(svc);
        CloseServiceHandle(svc);
        Log("EMU", "Removed existing real mhyprot2 service.");
    }
    CloseServiceHandle(sc);
}

// ---------------------------------------------------------------------------
// unlink our DLL from the loader lists (hide from module enumeration)
// ---------------------------------------------------------------------------
static void UnlinkFromPEB() {
    // Correct x64 layouts (these are stable ABI in ntdll).
    struct PEB_LDR_DATA_X {
        ULONG      Length;
        BOOLEAN    Initialized;
        uint8_t    pad[3];
        PVOID      SsHandle;
        LIST_ENTRY InLoadOrderModuleList;
        LIST_ENTRY InMemoryOrderModuleList;
        LIST_ENTRY InInitializationOrderModuleList;
    };
    struct LDR_DATA_TABLE_ENTRY_X {
        LIST_ENTRY InLoadOrderLinks;
        LIST_ENTRY InMemoryOrderLinks;
        LIST_ENTRY InInitializationOrderLinks;
        PVOID      DllBase;
        PVOID      EntryPoint;
        ULONG      SizeOfImage;
    };

    PPEB peb = (PPEB)__readgsqword(0x60);
    auto* ldr = (PEB_LDR_DATA_X*)peb->Ldr;

    LIST_ENTRY* head = &ldr->InLoadOrderModuleList;
    for (LIST_ENTRY* e = head->Flink; e && e != head; e = e->Flink) {
        auto* entry = CONTAINING_RECORD(e, LDR_DATA_TABLE_ENTRY_X, InLoadOrderLinks);
        if (entry->DllBase == g_self_module) {
            entry->InLoadOrderLinks.Flink->Blink = entry->InLoadOrderLinks.Blink;
            entry->InLoadOrderLinks.Blink->Flink = entry->InLoadOrderLinks.Flink;
            entry->InMemoryOrderLinks.Flink->Blink = entry->InMemoryOrderLinks.Blink;
            entry->InMemoryOrderLinks.Blink->Flink = entry->InMemoryOrderLinks.Flink;
            entry->InInitializationOrderLinks.Flink->Blink = entry->InInitializationOrderLinks.Blink;
            entry->InInitializationOrderLinks.Blink->Flink = entry->InInitializationOrderLinks.Flink;
            Log("EMU", "Unlinked mhyemu from PEB loader lists.");
            break;
        }
    }
}

// ---------------------------------------------------------------------------
// entry point
// ---------------------------------------------------------------------------
BOOL APIENTRY DllMain(HMODULE module, DWORD reason, LPVOID) {
    if (reason == DLL_PROCESS_ATTACH) {
        DisableThreadLibraryCalls(module);
        g_self_module = module;

        MODULEINFO mi{};
        GetModuleInformation(GetCurrentProcess(), module, &mi, sizeof(mi));
        g_self_base = (uintptr_t)mi.lpBaseOfDll;
        g_self_size = (size_t)mi.SizeOfImage;
        wchar_t selfpath[MAX_PATH];
        if (GetModuleFileNameW(module, selfpath, MAX_PATH))
            g_self_name = PathFindFileNameW(selfpath);

        AllocConsole();
        freopen("CONOUT$", "w", stdout);
        HANDLE hcon = GetStdHandle(STD_OUTPUT_HANDLE);
        DWORD mode = 0;
        if (GetConsoleMode(hcon, &mode)) SetConsoleMode(hcon, mode | ENABLE_VIRTUAL_TERMINAL_PROCESSING);

        // truncate the log once at startup; every Log() appends after this
        FILE* logtmp = nullptr;
        fopen_s(&logtmp, "mhyemu.log", "w");
        if (logtmp) fclose(logtmp);

        Log("EMU", "mhyemu loaded pid=%lu process=%ls",
            GetCurrentProcessId(), PidToName(GetCurrentProcessId()).c_str());

        KillRealService();
        InstallHooks();
        UnlinkFromPEB();

        // private-server support: traffic redirect
        Redirect::Init();

        Log("EMU", "Initialization complete");
    }
    return TRUE;
}
