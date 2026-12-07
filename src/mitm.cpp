// In-process HTTPS MITM proxy: terminate the game's TLS locally (schannel),
// forward the plaintext HTTP request to the target private server, and
// re-encrypt the response for the game. Replicates the launcher's behavior.
//
// The TLS server certificate is an embedded self-signed wildcard cert
// (pfx_data.h), installed into the current user's ROOT store at startup.
//
#define SECURITY_WIN32
#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <wincrypt.h>
#include <security.h>
#include <schannel.h>
#include <cstdio>
#include <string_view>
#include <cstring>
#include <string>
#include <vector>
#include <thread>
#include <atomic>

#include "mitm.h"
#include "logging.h"
#include "pfx_data.h"

#pragma comment(lib, "crypt32.lib")
#pragma comment(lib, "secur32.lib")
#pragma comment(lib, "ws2_32.lib")

static uint16_t   g_listen_port = 0;
static uint32_t   g_target_ip = 0;     // network byte order
static uint16_t   g_target_port = 0;
static std::atomic<bool> g_running{false};

// ---------------------------------------------------------------------------
// embedded certificate (self-signed wildcard, password "mhyemu")
// ---------------------------------------------------------------------------
static HCERTSTORE    g_pfxStore = nullptr;
static PCCERT_CONTEXT g_mitmCert = nullptr;

static bool InitCert() {
    DWORD size = 0;
    if (!CryptStringToBinaryA(kPfxBase64, 0, CRYPT_STRING_BASE64, nullptr, &size, nullptr, nullptr)) {
        Log("MITM", "base64 size failed"); return false;
    }
    std::vector<BYTE> pfxBytes(size);
    if (!CryptStringToBinaryA(kPfxBase64, 0, CRYPT_STRING_BASE64, pfxBytes.data(), &size, nullptr, nullptr)) {
        Log("MITM", "base64 decode failed 0x%x", GetLastError()); return false;
    }

    CRYPT_DATA_BLOB blob{ size, pfxBytes.data() };
    g_pfxStore = PFXImportCertStore(&blob, L"mhyemu", CRYPT_EXPORTABLE);
    if (!g_pfxStore) { Log("MITM", "PFXImportCertStore failed 0x%x", GetLastError()); return false; }

    g_mitmCert = CertEnumCertificatesInStore(g_pfxStore, nullptr);
    if (!g_mitmCert) { Log("MITM", "no cert in pfx"); return false; }

    HCERTSTORE root = CertOpenSystemStoreW(0, L"ROOT");
    if (root) {
        if (CertAddCertificateContextToStore(root, g_mitmCert, CERT_STORE_ADD_REPLACE_EXISTING, nullptr))
            Log("MITM", "cert installed to CURRENT_USER ROOT store");
        else
            Log("MITM", "install to ROOT failed 0x%x", GetLastError());
        CertCloseStore(root, 0);
    }
    Log("MITM", "cert loaded from embedded pfx");
    return true;
}

// ---------------------------------------------------------------------------
// schannel server
// ---------------------------------------------------------------------------
struct TlsConn {
    CredHandle cred{};
    CtxtHandle ctx{};
    bool hasCtx = false;
    SecPkgContext_StreamSizes sizes{};
};

static bool ServerHandshake(SOCKET s, TlsConn& tls) {
    SCHANNEL_CRED sc{};
    sc.dwVersion = SCHANNEL_CRED_VERSION;
    sc.cCreds = 1;
    sc.paCred = &g_mitmCert;
    // enable every TLS version the client might use
    sc.grbitEnabledProtocols = SP_PROT_TLS1_0_SERVER | SP_PROT_TLS1_1_SERVER |
                               SP_PROT_TLS1_2_SERVER | SP_PROT_TLS1_3_SERVER;
    TimeStamp expiry{};
    SECURITY_STATUS ss = AcquireCredentialsHandleW(nullptr, const_cast<wchar_t*>(UNISP_NAME_W), SECPKG_CRED_INBOUND, nullptr, &sc, nullptr, nullptr, &tls.cred, &expiry);
    if (ss != SEC_E_OK) { Log("MITM", "AcquireCredentialsHandle failed 0x%x", ss); return false; }

    std::vector<BYTE> inbuf(64 * 1024);
    std::vector<BYTE> outbuf(64 * 1024);
    SecBuffer inBufs[2]{};
    inBufs[0].BufferType = SECBUFFER_TOKEN;
    inBufs[1].BufferType = SECBUFFER_EMPTY;
    SecBuffer outBuf{ (DWORD)outbuf.size(), SECBUFFER_TOKEN, outbuf.data() };
    SecBufferDesc inDesc{ SECBUFFER_VERSION, 2, inBufs };
    SecBufferDesc outDesc{ SECBUFFER_VERSION, 1, &outBuf };
    DWORD attrs = 0;
    ULONG ctxReq = ASC_REQ_SEQUENCE_DETECT | ASC_REQ_REPLAY_DETECT | ASC_REQ_CONFIDENTIALITY |
                   ASC_REQ_EXTENDED_ERROR | ASC_REQ_STREAM;

    ss = SEC_I_CONTINUE_NEEDED;
    while (ss == SEC_I_CONTINUE_NEEDED || ss == SEC_E_INCOMPLETE_MESSAGE || ss == SEC_I_INCOMPLETE_CREDENTIALS) {
        if (inBufs[0].cbBuffer == 0 || ss == SEC_E_INCOMPLETE_MESSAGE) {
            int got = recv(s, (char*)inbuf.data(), (int)inbuf.size(), 0);
            if (got <= 0) return false;
            inBufs[0].pvBuffer = inbuf.data();
            inBufs[0].cbBuffer = got;
            inBufs[0].BufferType = SECBUFFER_TOKEN;
            inBufs[1].pvBuffer = nullptr;
            inBufs[1].cbBuffer = 0;
            inBufs[1].BufferType = SECBUFFER_EMPTY;
        }
        outBuf.pvBuffer = outbuf.data();
        outBuf.cbBuffer = (DWORD)outbuf.size();
        outBuf.BufferType = SECBUFFER_TOKEN;
        ss = AcceptSecurityContext(&tls.cred, tls.hasCtx ? &tls.ctx : nullptr, &inDesc, ctxReq, 0, &tls.ctx, &outDesc, &attrs, &expiry);
        if (ss == SEC_E_OK || ss == SEC_I_CONTINUE_NEEDED || ss == SEC_E_INCOMPLETE_MESSAGE) {
            tls.hasCtx = true;
            if (outBuf.cbBuffer > 0 && send(s, (char*)outbuf.data(), outBuf.cbBuffer, 0) == SOCKET_ERROR)
                return false;
        }
        // move leftover bytes (SECBUFFER_EXTRA) to the front for the next round
        if (inBufs[1].BufferType == SECBUFFER_EXTRA) {
            memmove(inbuf.data(), inBufs[1].pvBuffer, inBufs[1].cbBuffer);
            inBufs[0].pvBuffer = inbuf.data();
            inBufs[0].cbBuffer = inBufs[1].cbBuffer;
            inBufs[0].BufferType = SECBUFFER_TOKEN;
            inBufs[1].BufferType = SECBUFFER_EMPTY;
            inBufs[1].cbBuffer = 0;
        } else {
            inBufs[0].cbBuffer = 0; // fully consumed
        }
        if (FAILED(ss) && ss != SEC_I_CONTINUE_NEEDED && ss != SEC_E_INCOMPLETE_MESSAGE) {
            Log("MITM", "AcceptSecurityContext 0x%x", ss);
            return false;
        }
    }
    QueryContextAttributes(&tls.ctx, SECPKG_ATTR_STREAM_SIZES, &tls.sizes);
    return true;
}

static bool TlsRead(SOCKET s, TlsConn& tls, std::vector<BYTE>& out) {
    std::vector<BYTE> buf(tls.sizes.cbHeader + tls.sizes.cbMaximumMessage + tls.sizes.cbTrailer);
    int got = recv(s, (char*)buf.data(), (int)buf.size(), 0);
    if (got <= 0) return false;

    SecBuffer bufs[4]{};
    bufs[0].pvBuffer = buf.data(); bufs[0].cbBuffer = (DWORD)got; bufs[0].BufferType = SECBUFFER_DATA;
    bufs[1].BufferType = SECBUFFER_EMPTY;
    bufs[2].BufferType = SECBUFFER_EMPTY;
    bufs[3].BufferType = SECBUFFER_EMPTY;
    SecBufferDesc desc{ SECBUFFER_VERSION, 4, bufs };

    SECURITY_STATUS ss = DecryptMessage(&tls.ctx, &desc, 0, nullptr);
    if (FAILED(ss)) {
        Log("MITM", "TLS read failed status=0x%08lx", static_cast<unsigned long>(ss));
        return false;
    }
    for (int i = 0; i < 4; i++) {
        if (bufs[i].BufferType == SECBUFFER_DATA) {
            out.insert(out.end(), (BYTE*)bufs[i].pvBuffer, (BYTE*)bufs[i].pvBuffer + bufs[i].cbBuffer);
            return true;
        }
    }
    return false;
}

static bool TlsWrite(SOCKET s, TlsConn& tls, const BYTE* data, size_t len) {
    size_t off = 0;
    while (off < len) {
        size_t chunk = len - off;
        if (chunk > tls.sizes.cbMaximumMessage) chunk = tls.sizes.cbMaximumMessage;
        std::vector<BYTE> buf(tls.sizes.cbHeader + chunk + tls.sizes.cbTrailer);
        SecBuffer bufs[3]{};
        bufs[0].pvBuffer = buf.data(); bufs[0].cbBuffer = tls.sizes.cbHeader; bufs[0].BufferType = SECBUFFER_STREAM_HEADER;
        bufs[1].pvBuffer = buf.data() + tls.sizes.cbHeader; bufs[1].cbBuffer = (DWORD)chunk; bufs[1].BufferType = SECBUFFER_DATA;
        bufs[2].pvBuffer = buf.data() + tls.sizes.cbHeader + chunk; bufs[2].cbBuffer = tls.sizes.cbTrailer; bufs[2].BufferType = SECBUFFER_STREAM_TRAILER;
        memcpy(bufs[1].pvBuffer, data + off, chunk);
        SecBufferDesc desc{ SECBUFFER_VERSION, 3, bufs };
        if (FAILED(EncryptMessage(&tls.ctx, 0, &desc, 0))) return false;
        int total = bufs[0].cbBuffer + bufs[1].cbBuffer + bufs[2].cbBuffer;
        if (send(s, (char*)buf.data(), total, 0) == SOCKET_ERROR) return false;
        off += chunk;
    }
    return true;
}

// ---------------------------------------------------------------------------
// plain HTTP forward
// ---------------------------------------------------------------------------
static bool ForwardHttp(const std::vector<BYTE>& request, std::vector<BYTE>& response) {
    // Force "Connection: close" so the server flushes the full (possibly
    // chunked) response and closes, letting us read every byte. Without this,
    // keep-alive + chunked responses get truncated (the game then fails 4201).
    std::string req((const char*)request.data(), request.size());
    size_t sep = req.find("\r\n\r\n");
    if (sep != std::string::npos) {
        std::string head = req.substr(0, sep);
        std::string body = req.substr(sep + 4);
        std::string rebuilt;
        size_t pos = 0;
        while (pos < head.size()) {
            size_t le = head.find("\r\n", pos);
            if (le == std::string::npos) le = head.size();
            std::string line = head.substr(pos, le - pos);
            if (!(line.size() >= 10 && _strnicmp(line.c_str(), "connection:", 11) == 0))
                rebuilt += line + "\r\n";
            pos = le + 2;
        }
        rebuilt += "Connection: close\r\n\r\n";
        req = rebuilt + body;
    }

    SOCKET t = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    if (t == INVALID_SOCKET) {
        Log("MITM", "Upstream socket failed wsa=%d", WSAGetLastError());
        return false;
    }
    sockaddr_in addr{};
    addr.sin_family = AF_INET;
    addr.sin_addr.s_addr = g_target_ip;
    addr.sin_port = htons(g_target_port);
    if (connect(t, (sockaddr*)&addr, sizeof(addr)) == SOCKET_ERROR) {
        Log("MITM", "Upstream connect failed wsa=%d", WSAGetLastError());
        closesocket(t);
        return false;
    }
    if (send(t, req.data(), (int)req.size(), 0) == SOCKET_ERROR)
        Log("MITM", "Upstream send failed wsa=%d", WSAGetLastError());
    char buf[16 * 1024];
    int n;
    while ((n = recv(t, buf, sizeof(buf), 0)) > 0)
        response.insert(response.end(), buf, buf + n);
    if (n == SOCKET_ERROR)
        Log("MITM", "Upstream receive failed wsa=%d bytes=%zu", WSAGetLastError(), response.size());
    closesocket(t);
    return !response.empty();
}

// ---------------------------------------------------------------------------
// connection handler
// ---------------------------------------------------------------------------
static void LogRequest(const char* protocol, const std::vector<BYTE>& request) {
    if (request.empty()) {
        Log("MITM", "%s request empty", protocol);
        return;
    }
    const std::string_view bytes(reinterpret_cast<const char*>(request.data()), request.size());
    const auto line = bytes.substr(0, bytes.find_first_of("\r\n"));
    const auto methodEnd = line.find(' ');
    if (methodEnd == std::string_view::npos || methodEnd > 16 ||
        line.substr(0, methodEnd).find_first_not_of("ABCDEFGHIJKLMNOPQRSTUVWXYZ") != std::string_view::npos) {
        Log("MITM", "%s request bytes=%zu", protocol, request.size());
        return;
    }

    const auto method = line.substr(0, methodEnd);
    auto path = line.substr(methodEnd + 1);
    path = path.substr(0, path.find_first_of(" ?#"));
    if (path.substr(0, 7) == "http://")
        path.remove_prefix(7);
    else if (path.substr(0, 8) == "https://")
        path.remove_prefix(8);
    const auto slash = path.find('/');
    path = slash == std::string_view::npos ? "/" : path.substr(slash);
    std::string printablePath(path.substr(0, 160));
    for (char& ch : printablePath) {
        if (static_cast<unsigned char>(ch) < 0x20 || ch == 0x7f)
            ch = '?';
    }
    Log("MITM", "%s request %.*s %s bytes=%zu", protocol, static_cast<int>(method.size()),
        method.data(), printablePath.c_str(), request.size());
}

static void LogResponse(const char* protocol, const std::vector<BYTE>& response,
                        ULONGLONG start, bool forwarded, bool sent) {
    int status = 0;
    if (response.size() >= 12 && memcmp(response.data(), "HTTP/", 5) == 0) {
        char prefix[13]{};
        memcpy(prefix, response.data(), 12);
        sscanf_s(prefix, "HTTP/%*u.%*u %3d", &status);
    }
    Log("MITM", "%s response status=%d bytes=%zu elapsed_ms=%llu source=%s sent=%s",
        protocol, status, response.size(), GetTickCount64() - start,
        forwarded ? "upstream" : "proxy", sent ? "yes" : "no");
}

static void HandleConnection(SOCKET s) {
    char peek[7]{};
    int pn = recv(s, peek, sizeof(peek), MSG_PEEK);

    // --- plain HTTP (no TLS), e.g. uspider POST ---
    bool isHttp = pn >= 4 && (memcmp(peek, "GET ", 4) == 0 || memcmp(peek, "POST", 4) == 0 ||
                              memcmp(peek, "PUT ", 4) == 0 || memcmp(peek, "HEAD", 4) == 0 ||
                              memcmp(peek, "DELE", 4) == 0 || memcmp(peek, "OPTI", 4) == 0 ||
                              memcmp(peek, "PATC", 4) == 0);
    if (isHttp) {
        std::vector<BYTE> request;
        std::string head;
        char ch;
        while (head.find("\r\n\r\n") == std::string::npos) {
            int got = recv(s, &ch, 1, 0);
            if (got <= 0) { closesocket(s); return; }
            head += ch;
        }
        request.assign(head.begin(), head.end());
        size_t cl = 0, pos = head.find("content-length:");
        if (pos == std::string::npos) pos = head.find("Content-Length:");
        if (pos != std::string::npos) cl = (size_t)atoi(head.c_str() + pos + 15);
        while (request.size() < head.size() + cl) {
            char buf[4096];
            int got = recv(s, buf, sizeof(buf), 0);
            if (got <= 0) break;
            request.insert(request.end(), buf, buf + got);
        }
        const auto start = GetTickCount64();
        LogRequest("HTTP", request);
        std::vector<BYTE> response;
        const bool forwarded = ForwardHttp(request, response);
        if (!forwarded) {
            const char* err = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
            response.assign(err, err + strlen(err));
        }
        const int sent = send(s, (const char*)response.data(), (int)response.size(), 0);
        LogResponse("HTTP", response, start, forwarded, sent == static_cast<int>(response.size()));
        closesocket(s);
        return;
    }

    // --- HTTP CONNECT tunnel (the game thinks we're a proxy) ---
    if (pn >= 7 && memcmp(peek, "CONNECT", 7) == 0) {
        std::string head;
        char ch;
        while (head.find("\r\n\r\n") == std::string::npos) {
            int got = recv(s, &ch, 1, 0);
            if (got <= 0) { closesocket(s); return; }
            head += ch;
        }
        const char* ok = "HTTP/1.1 200 Connection Established\r\n\r\n";
        send(s, ok, (int)strlen(ok), 0);
        // fall through: the client now sends its TLS ClientHello
    }

    // --- direct TLS (or the tunnel established above) ---
    TlsConn tls;
    if (!ServerHandshake(s, tls)) { closesocket(s); DeleteSecurityContext(&tls.ctx); FreeCredentialsHandle(&tls.cred); return; }

    std::vector<BYTE> request, chunk;
    while (true) {
        if (!TlsRead(s, tls, chunk)) break;
        request.insert(request.end(), chunk.begin(), chunk.end());
        size_t sep = std::string::npos;
        const char* p = (const char*)request.data();
        for (size_t i = 0; i + 4 <= request.size(); i++)
            if (memcmp(p + i, "\r\n\r\n", 4) == 0) { sep = i + 4; break; }
        if (sep != std::string::npos) {
            std::string head((const char*)request.data(), sep);
            size_t cl = 0, pos = head.find("content-length:");
            if (pos == std::string::npos) pos = head.find("Content-Length:");
            if (pos != std::string::npos) cl = (size_t)atoi(head.c_str() + pos + 15);
            if (request.size() >= sep + cl) break;
        }
        chunk.clear();
    }

    const auto start = GetTickCount64();
    LogRequest("HTTPS", request);

    std::vector<BYTE> response;
    const bool forwarded = ForwardHttp(request, response);
    if (!forwarded) {
        const char* err = "HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\nConnection: close\r\n\r\n";
        response.assign(err, err + strlen(err));
    }
    const bool sent = TlsWrite(s, tls, response.data(), response.size());
    LogResponse("HTTPS", response, start, forwarded, sent);

    shutdown(s, SD_SEND);
    closesocket(s);
    DeleteSecurityContext(&tls.ctx);
    FreeCredentialsHandle(&tls.cred);
}

static void ListenerThread() {
    SOCKET ls = socket(AF_INET, SOCK_STREAM, IPPROTO_TCP);
    sockaddr_in la{};
    la.sin_family = AF_INET;
    la.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    la.sin_port = htons(g_listen_port);
    if (bind(ls, (sockaddr*)&la, sizeof(la)) == SOCKET_ERROR) {
        Log("MITM", "bind 127.0.0.1:%u failed (0x%x)", g_listen_port, WSAGetLastError());
        return;
    }
    listen(ls, 16);
    Log("MITM", "listening 127.0.0.1:%u -> target %u.%u.%u.%u:%u",
        g_listen_port, g_target_ip & 0xFF, (g_target_ip >> 8) & 0xFF, (g_target_ip >> 16) & 0xFF, (g_target_ip >> 24) & 0xFF, g_target_port);

    while (g_running) {
        sockaddr_in ca{};
        int clen = sizeof(ca);
        SOCKET c = accept(ls, (sockaddr*)&ca, &clen);
        if (c == INVALID_SOCKET) { if (!g_running) break; continue; }
        std::thread([c]() { HandleConnection(c); }).detach();
    }
    closesocket(ls);
}

namespace Mitm {
    bool Start(uint16_t listen_port, uint32_t target_ip, uint16_t target_port) {
        g_listen_port = listen_port;
        g_target_ip = target_ip;
        g_target_port = target_port;

        WSADATA wd;
        WSAStartup(MAKEWORD(2, 2), &wd);

        if (!InitCert())
            Log("MITM", "cert init failed - MITM will not work");

        g_running = true;
        std::thread(ListenerThread).detach();
        return true;
    }
}
