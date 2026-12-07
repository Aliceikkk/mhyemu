#pragma once

namespace Redirect {
    // Reads proxy.ini and installs getaddrinfo()/GetAddrInfoW() redirect hooks
    // for the configured domains -> custom IP:port. Returns true if active.
    bool Init();
}
