"""Episode 5: certificates, network endpoints and platforms."""

from common import EPISODES, REPO, REPORT, Screens, seg, write_episode

EP = "05"
s = Screens(EPISODES / EP / "screens", EP, "Episode 5 · Certificates, network, platforms")
S = []
COL = REPO / "docs/COLLECTORS.md"


def assets(f: str, name: str, height: int = 820) -> str:
    return s.report(
        REPORT, "#q", height=height, name=name, width=1250, js=f"document.getElementById('q').value='{f}';filterRows()"
    )


S.append(
    seg(
        s.title(
            "KeyCensus training · Episode 5",
            "Certificates, network and platforms",
            "Files and keystores, TLS, SSH, network discovery, Certificate Transparency, AD CS, F5, "
            "NetScaler and Kubernetes.",
        ),
        """Certificates and private keys are the part of an estate that sprawls the most. This episode
             covers where KeyCensus finds them: files and keystores on servers, live TLS and SSH endpoints,
             network ranges nobody listed, public Certificate Transparency logs, Microsoft certificate services,
             load balancers, and Kubernetes.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(COL, "## `files`", name="files-doc"),
        """The files source, also called pem, walks folders and reads every certificate and key format you
             are likely to meet: PEM and DER, PKCS#12, Java keystores, OpenSSH private and public keys,
             authorized keys, known hosts and SSH certificates. Keystore passwords come from the same credential
             references as everything else; a PKCS#12 file without its password is still reported, with its
             protection. Java keystores store entries readably, so their contents are listed without a
             password. Key material is never stored.""",
        "Files and keystores",
    )
)

S.append(
    seg(
        assets("app-certs", "files-assets", height=1500),
        """In the demo folder you can see an expired certificate, one about to expire, a long-lived
             leaf, an RSA-1024 certificate, an Ed25519 certificate, an internal CA, and a private key
             file with no certificate beside it. A private key found in a file is marked exportable and
             software, with no creation date, because a key with no register entry is exactly what an inventory
             should surface.""",
    )
)

S.append(
    seg(
        s.points(
            "Who can reach a private key file",
            [
                "<code>private-key-world-readable</code> · high: every account on the host can read it",
                "<code>private-key-no-passphrase</code> · medium: in clear, in a home folder or a git working tree",
                "<code>private-key-copied</code> · medium: the same key in more than one place",
                "<code>keystore-weak-protection</code> · medium: JKS, legacy PKCS#12, or a well-known password",
            ],
            name="key-files",
        ),
        """For each private key file, KeyCensus also records who can reach it. A key every account on the host
    can read is high. A key with no passphrase in a home folder or a git working tree is medium, because any
    program running as that user can use it, AI coding agents included. The same key found in two places
    gets a finding for each copy, naming the others. And keystores that are JKS, use legacy PKCS#12
    protection, or open with changeit or another well-known password are flagged too.""",
    )
)

S.append(
    seg(
        s.doc(COL, "## `tls`", upto="### Key exchange", name="tls-doc"),
        """The tls source connects to live endpoints. For each one it records the negotiated version and
             cipher suite, which legacy versions the server also accepts, the key exchange group, the leaf
             certificate, and the CA certificates the server sends. Verification is off on purpose: the goal is
             to inventory what is there, not to trust it. LDAP endpoints are upgraded with StartTLS first, before
             any bind. If the local OpenSSL cannot send a TLS 1.0 hello, those versions are reported as not
             tested, never as refused.""",
        "TLS endpoints",
    )
)

S.append(
    seg(
        s.doc(COL, "### Key exchange", name="kex-doc"),
        """For TLS 1.3, KeyCensus finds out whether an endpoint uses classical, hybrid or pure post-quantum
             key exchange. It sends its own ClientHello and reads the server's first reply, which names the
             group, and never finishes the handshake. One probe offers what browsers offer, to learn what real
             clients get today. A second offers only post-quantum groups, to learn what the server supports. A
             server that supports X25519MLKEM768 but prefers X25519 needs a change to its preference order, not
             an upgrade, and the finding says so.""",
    )
)

S.append(
    seg(
        assets("edges", "tls-assets", height=520),
        """The demo endpoint negotiates TLS 1.3 with the hybrid group X25519MLKEM768, so it is counted as
             protected against future quantum computers, with an informational note that hybrids are allowed
             but temporary. Its self-signed certificate is close to expiry, so it has a finding of its own.""",
    )
)

S.append(
    seg(
        s.doc(COL, "## `ssh`", name="ssh-doc"),
        """SSH servers send their banner and their algorithm lists in the clear before any login.
             KeyCensus reads exactly that and disconnects: no authentication. It records the key exchange a
             current OpenSSH client would choose, so a server offering mlkem768x25519 or sntrup761x25519 is
             hybrid, and it flags SHA-1 key exchange, ssh-rsa signatures, DSA, CBC ciphers and weak MACs.""",
        "SSH",
    )
)

S.append(
    seg(
        s.doc(COL, "## `network`", name="network-doc"),
        """The network source finds endpoints nobody listed. It makes a plain TCP connection to every host
             and port in the ranges you give, then probes each open port as TLS, LDAP or SSH. The defaults are
             deliberately small: private ranges only, a cap on addresses, and a short list of ports. Raising those limits
             should be a written decision, and you should only scan networks you are authorized to scan. An LDAP
             server that refuses StartTLS gets an ldap-cleartext finding, because simple binds to it send
             passwords in the clear.""",
        "Network discovery",
    )
)

S.append(
    seg(
        s.doc(COL, "## `ct`", upto="## `code`", name="ct-doc"),
        """Certificate Transparency logs record every publicly trusted certificate issued for your
             domains, whether or not it is installed anywhere you know of. With expected issuers set, a
             certificate from any other CA is a high finding: either a team bought one outside the process, or
             someone else did. Cert Spotter works best with an API key; crt.sh needs none but is often slow.""",
        "Certificate Transparency",
    )
)

S.append(
    seg(
        s.doc(COL, "## `adcs`", name="adcs-doc"),
        """Microsoft Active Directory Certificate Services is read two ways. Over LDAP, any domain user can
             read the forest's CA certificates and certificate templates. The certificates a CA has issued live
             in its own database, so those come from certutil exports, one CSV per CA. Templates that still allow
             weak keys get their own finding. Issued certificates go through the same expiry, key size and
             signature rules as any other certificate, so the internal PKI that rarely gets audited is counted
             too.""",
        "AD CS",
    )
)

S.append(
    seg(
        s.doc(COL, "## `f5-bigip`", name="f5-doc"),
        """F5 BIG-IP is read over iControl REST with GET requests only, by a user with the Auditor role.
             Every certificate and key in every partition, the key's protection, normal, passphrase, FIPS or
             network HSM, and which virtual servers serve each certificate, through their SSL profiles. The
             certificate's fingerprint means the same certificate on the appliance, on its address as seen by
             the tls source, and in a file is one asset.""",
        "Load balancers",
    )
)

S.append(
    seg(
        s.doc(COL, "## `netscaler`", name="netscaler-doc"),
        """NetScaler is read over NITRO, also with GET requests only. Each certificate-key pair becomes a
             certificate and, when present, a key, with the SSL virtual servers bound to it. Keys in the FIPS
             HSM or an external HSM are hardware-backed. With read certificates on, each certificate file is
             downloaded and parsed in full, so a key copied to another appliance or a server is found.""",
    )
)

S.append(
    seg(
        s.doc(COL, "## `kubernetes`", name="k8s-doc"),
        """In Kubernetes, KeyCensus reads TLS secrets, Opaque secrets that hold keys, certificates or
             keystores, and cert-manager Certificates and issuers. It checks that each tls.key matches its
             tls.crt, because a mismatch breaks the workload at its next restart, and flags cert-manager
             certificates that reuse their private key at every renewal. The used-by column lists the pods and
             ingresses that use each secret. Kubernetes RBAC cannot limit read access to TLS secrets only, so
             scope the grant with namespaced role bindings if that matters to you.""",
        "Kubernetes",
    )
)

S.append(
    seg(
        s.points(
            "To remember",
            [
                "Point <code>files</code> at certificate folders, keystores and <code>/etc/ssh</code>; add keystore passwords as references",
                "Use <code>tls</code> for what you know and <code>network</code> for what you do not",
                "<code>ct</code> with <code>expected_issuers</code> catches certificates bought outside the process",
                "Next: source code, crypto libraries in programs and images, and the macOS and Windows certificate stores",
            ],
            name="summary",
        ),
        """To remember: point the files source at certificate folders, keystores and the SSH folder. Use the
    tls source for the endpoints you know, and network discovery for the ones you do not. Certificate
    Transparency with expected issuers catches certificates bought outside your process. Next episode:
    source code, crypto libraries, and the macOS and Windows certificate stores.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "certificates-network-and-platforms",
        "title": "KeyCensus training 5: Certificates, network and platforms",
        "description": (
            "Files and keystores, live TLS endpoints and post-quantum key exchange probing, SSH, network "
            "discovery, Certificate Transparency, Microsoft AD CS, F5 BIG-IP, NetScaler and Kubernetes "
            "with cert-manager."
        ),
        "links": ["Collectors: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/COLLECTORS.md"],
    },
    S,
)
