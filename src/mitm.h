#pragma once
#include <cstdint>

namespace Mitm {
    // Start an in-process HTTPS MITM proxy: terminates the game's TLS locally,
    // forwards the plaintext HTTP to the target private server, re-encrypts.
    //  listen_port : local port the game is redirected to (127.0.0.1)
    //  target_ip   : private server IPv4 (network byte order)
    //  target_port : private server port (host byte order)
    // Returns true if the listener + root cert were set up.
    bool Start(uint16_t listen_port, uint32_t target_ip, uint16_t target_port);
}
