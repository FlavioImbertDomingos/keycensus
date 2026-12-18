"""Planted libraries for the crypto-libs episode, like the demo's planted certificate files.

The files are not programs: each is an ELF header followed by the version strings a real build carries, which
is all the crypto-libs collector reads. They give the episode the same libraries on any machine, whatever the
container's own packages are:

    <out>/legacy-app/   mounted at /opt/legacy-app: an application that ships its own OpenSSL 1.1.1, an agent
                        built with an old Go, and a Node.js with a current OpenSSL (yours to fix)
    <out>/os-packages/  mounted under /usr/lib: an OpenSSL 3.0 and a GnuTLS as an older distribution installs
                        them (the OS vendor's to fix)
"""

import sys
from pathlib import Path

ELF = b"\x7fELF\x02\x01\x01\x00" + b"\x00" * 56
FILES = {
    "os-packages/libcrypto.so.3": b'OpenSSL 3.0.13 30 Jan 2024\x00OPENSSLDIR: "/usr/lib/ssl"\x00',
    "os-packages/libgnutls.so.30": b"Enabled GnuTLS 3.8.3 logging...\x00",
    "legacy-app/lib/libcrypto.so.1.1": b'OpenSSL 1.1.1w  11 Sep 2023\x00OPENSSLDIR: "/opt/legacy-app/ssl"\x00',
    "legacy-app/bin/settlement-agent": b"\x00Go buildinf:\x08\x02" + b"\x00" * 16 + b"\x09go1.22.12\x00crypto/tls\x00",
    "legacy-app/bin/node": b'OpenSSL 3.5.4 30 Sep 2025\x00OPENSSLDIR: "/usr/local/ssl"\x00',
}

out = Path(sys.argv[1])
for rel, body in FILES.items():
    p = out / rel
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_bytes(ELF + body + b"\x00" * 64)
