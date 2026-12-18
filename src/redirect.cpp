// Traffic redirect + HTTPS->HTTP downgrade via an in-process MITM proxy.
//
// getaddrinfo()/GetAddrInfoW() for any miHoYo domain is rewritten to
// 127.0.0.1:MITM_LISTEN_PORT. The MITM proxy (mitm.cpp) terminates the game's
// TLS locally, then forwards the plaintext HTTP to the private server from
// mhyemu.json.
//
// mhyemu.json:
//   { "enable_proxy": true, "ip": "192.168.31.181", "port": 2888 }
//
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <cstdlib>
#include <cstring>
#include <string>
#include <fstream>
#include <filesystem>

#include <MinHook.h>
#include "redirect.h"
#include "mitm.h"
#include "logging.h"

#define MITM_LISTEN_PORT 25565

// ---------------------------------------------------------------------------
// hardcoded miHoYo domain suffixes
// ---------------------------------------------------------------------------
static const char* kMhyDomainSuffixes[] = {
    ".yuanshen.com", ".mihoyo.com", ".hoyoverse.com",
};

static bool IsMhyDomain(const char* node) {
    if (!node) return false;
    if (_stricmp(node, "autopatchcn.yuanshen.com") == 0) return false;
    size_t nlen = strlen(node);
    for (const char* suffix : kMhyDomainSuffixes) {
        size_t slen = strlen(suffix);
        if (nlen >= slen && _stricmp(node + (nlen - slen), suffix) == 0)
            return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// config (target private server ip + port)
// ---------------------------------------------------------------------------
struct RedirectCfg {
    bool     enabled = false;
    uint32_t ip = 0;      // network byte order
    uint16_t port = 0;
};

static RedirectCfg g_redir;

static uint32_t ParseIpv4(const std::string& s) {
    unsigned a = 0, b = 0, c = 0, d = 0;
    if (sscanf_s(s.c_str(), "%u.%u.%u.%u", &a, &b, &c, &d) == 4 &&
        a <= 255 && b <= 255 && c <= 255 && d <= 255) {
        return ((uint32_t)a) | ((uint32_t)b << 8) | ((uint32_t)c << 16) | ((uint32_t)d << 24);
    }
    return 0;
}

// minimal JSON value extractor for a flat object { "key": value, ... }
static std::string JsonGet(const std::string& json, const std::string& key, bool& found) {
    found = false;
    std::string search = "\"" + key + "\"";
    size_t pos = json.find(search);
    if (pos == std::string::npos) return "";
    pos = json.find(':', pos + search.size());
    if (pos == std::string::npos) return "";
    pos++;
    while (pos < json.size() && (json[pos] == ' ' || json[pos] == '\t' || json[pos] == '\r' || json[pos] == '\n')) pos++;
    found = true;
    if (pos < json.size() && json[pos] == '"') {
        size_t end = json.find('"', pos + 1);
        if (end == std::string::npos) { found = false; return ""; }
        return json.substr(pos + 1, end - pos - 1);
    }
    size_t end = pos;
    while (end < json.size() && json[end] != ',' && json[end] != '}' &&
           json[end] != ' ' && json[end] != '\t' && json[end] != '\r' && json[end] != '\n') end++;
    return json.substr(pos, end - pos);
}

static bool LoadRedirectConfig() {
    std::ifstream ifs(std::filesystem::current_path() / "mhyemu.json");
    if (!ifs.good()) { Log("CONFIG", "mhyemu.json not found"); return false; }
    std::string json((std::istreambuf_iterator<char>(ifs)), std::istreambuf_iterator<char>());

    bool f = false;
    std::string enable = JsonGet(json, "enable_proxy", f);
    bool enableProxy = (enable == "true" || enable == "1");

    std::string ipStr = JsonGet(json, "ip", f);
    g_redir.ip = ParseIpv4(ipStr);

    std::string portStr = JsonGet(json, "port", f);
    g_redir.port = (uint16_t)atoi(portStr.c_str());

    g_redir.enabled = enableProxy && g_redir.ip != 0 && g_redir.port != 0;

    Log("CONFIG", "enable_proxy=%d ip=%u.%u.%u.%u port=%u",
        enableProxy ? 1 : 0,
        g_redir.ip & 0xFF, (g_redir.ip >> 8) & 0xFF, (g_redir.ip >> 16) & 0xFF, (g_redir.ip >> 24) & 0xFF,
        g_redir.port);

    if (!enableProxy)
        Log("CONFIG", "proxy disabled (anti-cheat only)");

    return g_redir.enabled;
}

// ---------------------------------------------------------------------------
// getaddrinfo hook: redirect miHoYo domains -> 127.0.0.1:MITM_LISTEN_PORT
// ---------------------------------------------------------------------------
static void RewriteToLoopback(sockaddr* sa) {
    if (!sa) return;
    if (sa->sa_family == AF_INET) {
        auto* in4 = (sockaddr_in*)sa;
        in4->sin_addr.s_addr = htonl(INADDR_LOOPBACK);
        in4->sin_port = htons(MITM_LISTEN_PORT);
    } else if (sa->sa_family == AF_INET6) {
        auto* in6 = (sockaddr_in6*)sa;
        memset(&in6->sin6_addr, 0, sizeof(in6->sin6_addr));
        in6->sin6_addr.u.Byte[15] = 1; // ::1
        in6->sin6_port = htons(MITM_LISTEN_PORT);
    }
}

static int (WSAAPI* orig_getaddrinfo)(PCSTR, PCSTR, const ADDRINFOA*, PADDRINFOA*) = nullptr;
static int WSAAPI hook_getaddrinfo(PCSTR node, PCSTR service, const ADDRINFOA* hints, PADDRINFOA* result) {
    int ret = orig_getaddrinfo(node, service, hints, result);
    if (node && IsMhyDomain(node)) {
        Log("REDIR", "getaddrinfo(%s) -> 127.0.0.1:%u (MITM)", node, MITM_LISTEN_PORT);
    }
    if (ret == 0 && node && result && g_redir.enabled && IsMhyDomain(node)) {
        for (ADDRINFOA* ai = *result; ai; ai = ai->ai_next)
            RewriteToLoopback(ai->ai_addr);
    }
    return ret;
}

static int (WSAAPI* orig_GetAddrInfoW)(PCWSTR, PCWSTR, const ADDRINFOW*, PADDRINFOW*) = nullptr;
static int WSAAPI hook_GetAddrInfoW(PCWSTR node, PCWSTR service, const ADDRINFOW* hints, PADDRINFOW* result) {
    int ret = orig_GetAddrInfoW(node, service, hints, result);
    if (node) {
        char narrow[256];
        WideCharToMultiByte(CP_UTF8, 0, node, -1, narrow, sizeof(narrow), nullptr, nullptr);
        if (IsMhyDomain(narrow)) {
            Log("REDIR", "GetAddrInfoW(%s) -> 127.0.0.1:%u (MITM)", narrow, MITM_LISTEN_PORT);
        }
    }
    if (ret == 0 && node && result && g_redir.enabled) {
        char narrow[256];
        WideCharToMultiByte(CP_UTF8, 0, node, -1, narrow, sizeof(narrow), nullptr, nullptr);
        if (IsMhyDomain(narrow)) {
            for (ADDRINFOW* ai = *result; ai; ai = ai->ai_next)
                RewriteToLoopback(ai->ai_addr);
        }
    }
    return ret;
}

namespace Redirect {
    bool Init() {
        if (!LoadRedirectConfig())
            return false;

        if (!Mitm::Start(MITM_LISTEN_PORT, g_redir.ip, g_redir.port))
            Log("REDIR", "MITM proxy failed to start");

        MH_Initialize();
        MH_CreateHookApi(L"ws2_32.dll", "getaddrinfo", &hook_getaddrinfo, (LPVOID*)&orig_getaddrinfo);
        MH_CreateHookApi(L"ws2_32.dll", "GetAddrInfoW", &hook_GetAddrInfoW, (LPVOID*)&orig_GetAddrInfoW);
        MH_EnableHook(MH_ALL_HOOKS);
        Log("REDIR", "redirect active (all miHoYo domains -> local MITM -> HTTP)");
        return true;
    }
}
