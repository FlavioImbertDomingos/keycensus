"""Episode 6: code, crypto libraries and host certificate stores."""

from common import EPISODES, HOSTS, REPO, Screens, find, seg, term_hl, term_lines, work, write_episode

EP = "06"
s = Screens(EPISODES / EP / "screens", EP, "Episode 6 · Code, libraries, host stores")
S = []
COL = REPO / "docs/COLLECTORS.md"
REP = HOSTS

S.append(
    seg(
        s.title(
            "KeyCensus training · Episode 6",
            "Code, libraries and host stores",
            "Crypto calls and committed keys in source code, TLS libraries in programs and container "
            "images, and the macOS and Windows certificate stores.",
        ),
        """Some cryptography never shows up in a key store. It is written into source code, compiled into
             programs as a TLS library, or kept in the certificate store of a laptop or a Windows server. This
             episode covers the four sources that find it.""",
        "Welcome",
    )
)

S.append(
    seg(
        s.doc(COL, "## `code`", upto="**API usage.**", name="code-doc"),
        """The code source scans repositories for two things. First, committed private keys: PEM blocks,
             including ones pasted into string literals or split across concatenated strings, OpenSSH keys, and
             keystore files. Each becomes a key asset with the file and line, and a critical finding. Keys under
             test folders are reported too, with a note, because test keys sometimes are production keys. Text
             that only looks like a key, such as a REPLACE ME placeholder, is ignored.""",
        "Source code",
    )
)

S.append(
    seg(
        s.doc(COL, "**API usage.**", upto="When a repository has a `CODEOWNERS`", name="code-api-doc"),
        """Second, crypto API calls, in Python, Java and other JVM languages, Go, JavaScript and TypeScript,
             C sharp, and C and C plus plus. Each algorithm, size and mode becomes one asset per repository, with
             every call site as evidence, so RSA and elliptic-curve calls land in the post-quantum plan with their
             locations. KeyCensus reads code the way the language does: an API name inside a string or a comment
             is not a call, a constant is read as its value, and a small helper function that passes the
             algorithm on is read at each place it is called. A call found through a constant or a helper has
             medium confidence, and says which. To skip a line, such as an MD5 that only computes a cache key,
             put keycensus colon ignore on it and write why.""",
        None,
    )
)

scan = work("hosts-scan.txt")
body = "\n".join(l for l in scan.split("\n") if not l[:4].isdigit())
lines = term_lines("keycensus scan -c keycensus.yml -o out", body)
end = find(lines, "quantum:") - 1
S.append(
    seg(
        s.terminal(
            lines[:end],
            name="code-scan",
            font=24,
            highlight=term_hl(lines[:end], "assets:", "sources:", "findings:", "fix:"),
        ),
        """Here is a scan of a sample payments repository, together with the libraries on an application
             server. The code gives algorithm assets, and the server gives library assets. The fix line counts
             findings by who can fix them: yours, and the operating system vendor's, for libraries the OS
             installed. The brief names the worst problems first.""",
        None,
    )
)

S.append(
    seg(
        s.report(
            REP, "h2:Findings", height=900, name="code-findings", width=1250, url="localhost:9742/report.html#findings"
        ),
        """In the report, each code finding has the algorithm, where it is called and what to do instead.
             ECB mode is high because it leaks patterns in the data; Java's Cipher.getInstance with a bare AES is
             ECB by default, and KeyCensus reports it so. MD5 and SHA-1 calls are medium.""",
    )
)

S.append(
    seg(
        s.report(
            REP, "h2:Ignored lines", height=320, name="ignored", width=1250, url="localhost:9742/report.html#ignored"
        ),
        """Every skipped line is listed under Ignored lines, with its file, line and reason, so a reviewer
             can see what was waved through and why. Turn on the ignore-without-reason rule in a policy pack to
             make the reason mandatory.""",
        None,
    )
)

S.append(
    seg(
        s.report(
            REP,
            "h2:Calls the code scan could not read",
            height=320,
            name="unresolved",
            width=1250,
            url="localhost:9742/report.html#unresolved",
        ),
        """Some code picks the algorithm at run time, from a settings file for example. No scan of the code can
             read that, so KeyCensus does not guess: it lists the call, with the argument it could not follow,
             under Calls the code scan could not read. Check each one by hand, or make the name a constant so
             the next scan reads it.""",
        None,
    )
)

S.append(
    seg(
        s.doc(COL, "## `crypto-libs`", name="libs-doc"),
        """Next, crypto libraries. A TLS scan shows what a server negotiates today; this shows which TLS
             library each program carries, and whether that version could offer post-quantum key exchange after
             an upgrade or a configuration change. That includes clients and batch jobs that never listen on a
             port. KeyCensus reads the version strings the libraries carry, and never runs the program. It reads
             folders, single programs, saved container images and OCI image layouts, applying each layer in
             order.""",
        "Crypto libraries",
    )
)

S.append(
    seg(
        s.report(
            REP,
            "#q",
            height=1600,
            name="libs-assets",
            width=1250,
            js="document.getElementById('q').value='app-server-libs';filterRows()",
        ),
        """Here are the libraries. The system's own come from the operating system's packages. The
             application folder has the kind of thing this source is for: a legacy OpenSSL 1.1.1 shipped inside
             the application, long past end of support, an agent built with an old Go that cannot offer
             post-quantum key exchange, and a Node.js whose OpenSSL offers it by default. For a library, the
             quantum column says whether it can do post-quantum TLS, and the state column says when it is past
             end of support.""",
    )
)

S.append(
    seg(
        s.points(
            "What the library findings say",
            [
                "<code>crypto-library-end-of-support</code> · high: OpenSSL past its upstream end of support",
                "<code>crypto-library-no-pq-hybrid</code> · low: the version cannot offer X25519MLKEM768",
                "<code>crypto-library-pq-not-default</code> · info: it can, but only if enabled or built in",
                "Libraries under <code>/usr/lib</code> are the <b>OS vendor's</b>; in a container image they are <b>yours</b>",
            ],
            name="libs-findings",
        ),
        """Three rules use this. End of support is high: for OpenSSL, KeyCensus knows each release line's
    upstream end of support date. The finding
    adds that Linux distributions often backport fixes under the old version number, so check your
    distribution's support before treating it as unpatched. No hybrid means the version cannot offer
    X25519MLKEM768 at all. Not default means it can, but only if enabled or built in. Libraries the operating
    system installed are the OS vendor's to update; the same library inside a container image is yours,
    because you rebuild the image.""",
    )
)

S.append(
    seg(
        s.doc(COL, "## `keychain`", name="keychain-doc"),
        """On a Mac, the keychain source reads the system roots, the System keychain and the login
             keychain, with Apple's security command. It also asks which certificates have a private key, without
             reading the key, and reports each of those as a key asset linked to its certificate. Apple's roots
             are the OS vendor's. Certificates an administrator or an MDM added to the System keychain are yours,
             unless a public CA runs them.""",
        "Host certificate stores",
    )
)

S.append(
    seg(
        s.doc(COL, "## `windows-certstore`", name="windows-doc"),
        """On Windows, the windows-certstore source reads the machine and user certificate stores through
             PowerShell. For each private key it reads two facts without exporting anything: the export policy,
             and the provider, which tells you whether the key is in a TPM, a smart card, an HSM or software. An
             exportable software key gets the usual key-exportable and key-software-backed findings. For hosts
             where KeyCensus does not run, the same script ships in the deploy folder; run it there and point
             from_file at its output.""",
    )
)

S.append(
    seg(
        s.points(
            "To remember",
            [
                "Scan repositories with <code>code</code>; explain every <code>keycensus:ignore</code>",
                "Scan app servers and images with <code>crypto-libs</code> to see what can move to post-quantum TLS",
                "Laptops and Windows servers: <code>keychain</code> and <code>windows-certstore</code>",
                "That completes the sources. Next: reading the report, section by section",
            ],
            name="summary",
        ),
        """To remember: scan repositories with the code source and give every ignored line a reason. Scan
    application servers and images with crypto-libs to see which programs can move to post-quantum TLS. And
    use the keychain and Windows sources for laptops and Windows servers. That completes the sources. Next
    episode: the report, section by section.""",
        "Summary",
    )
)

s.close()
write_episode(
    s,
    {
        "slug": "code-libraries-and-host-stores",
        "title": "KeyCensus training 6: Code, libraries and host certificate stores",
        "description": (
            "Committed private keys and crypto API calls in source code, OpenSSL and other TLS library "
            "versions in programs and container images, and the macOS Keychain and Windows certificate "
            "stores."
        ),
        "links": ["Collectors: https://github.com/FlavioImbertDomingos/keycensus/blob/main/docs/COLLECTORS.md"],
    },
    S,
)
