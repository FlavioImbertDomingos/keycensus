# KeyCensus training 6: Code, libraries and host certificate stores

Committed private keys and crypto API calls in source code, OpenSSL and other TLS library versions in programs and container images, and the macOS Keychain and Windows certificate stores.

## Welcome

Screen: `01-title.png`

Some cryptography never shows up in a key store. It is written into source code, compiled into programs as a TLS library, or kept in the certificate store of a laptop or a Windows server. This episode covers the four sources that find it.

## Source code

Screen: `02-code-doc.png`

The code source scans repositories for two things. First, committed private keys: PEM blocks, including ones pasted into string literals or split across concatenated strings, OpenSSH keys, and keystore files. Each becomes a key asset with the file and line, and a critical finding. Keys under test folders are reported too, with a note, because test keys sometimes are production keys. Text that only looks like a key, such as a REPLACE ME placeholder, is ignored.

Screen: `03-code-api-doc.png`

Second, crypto API calls, in Python, Java and other JVM languages, Go, JavaScript and TypeScript, C sharp, and C and C plus plus. Each algorithm, size and mode becomes one asset per repository, with every call site as evidence, so RSA and elliptic-curve calls land in the post-quantum plan with their locations. To skip a line, such as an MD5 that only computes a cache key, put keycensus colon ignore on it and write why.

Screen: `04-code-scan.png`

Here is a scan of a sample payments repository, together with the libraries on an application server. Nineteen algorithm assets come from the code. The fix line counts findings by who can fix them: seventeen are yours, and five belong to the operating system vendor, because they are about libraries the OS installed. The brief names the worst: 3DES, AES in ECB mode, and RSA-1024, each in payments-api.

Screen: `05-code-findings.png`

In the report, each code finding has the algorithm, where it is called and what to do instead. ECB mode is high because it leaks patterns in the data; Java's Cipher.getInstance with a bare AES is ECB by default, and KeyCensus reports it so. MD5 and SHA-1 calls are medium.

Screen: `06-ignored.png`

Every skipped line is listed under Ignored lines, with its file, line and reason, so a reviewer can see what was waved through and why. Turn on the ignore-without-reason rule in a policy pack to make the reason mandatory.

## Crypto libraries

Screen: `07-libs-doc.png`

Next, crypto libraries. A TLS scan shows what a server negotiates today; this shows which TLS library each program carries, and whether that version could offer post-quantum key exchange after an upgrade or a configuration change. That includes clients and batch jobs that never listen on a port. KeyCensus reads the version strings the libraries carry, and never runs the program. It reads folders, single programs, saved container images and OCI image layouts, applying each layer in order.

Screen: `08-libs-assets.png`

On this application server it found OpenSSL 3.0.13 in the system libcrypto, GnuTLS, NSS and Mbed TLS, OpenSSL 3.5 inside Node.js, and Go 1.26 inside a command-line tool. The system OpenSSL is past its upstream end of support, and none of the system libraries can offer hybrid post-quantum key exchange, while the OpenSSL in Node.js and the Go program offer it by default. For a library, the quantum column says whether it can do post-quantum TLS, and the state column says when it is past end of support.

Screen: `09-libs-findings.png`

Three rules use this. End of support is high: OpenSSL 3.0 reached it in September 2026. The finding adds that Linux distributions often backport fixes under the old version number, so check your distribution's support before treating it as unpatched. No hybrid means the version cannot offer X25519MLKEM768 at all. Not default means it can, but only if enabled or built in. Libraries the operating system installed are the OS vendor's to update; the same library inside a container image is yours, because you rebuild the image.

## Host certificate stores

Screen: `10-keychain-doc.png`

On a Mac, the keychain source reads the system roots, the System keychain and the login keychain, with Apple's security command. It also asks which certificates have a private key, without reading the key, and reports each of those as a key asset linked to its certificate. Apple's roots are the OS vendor's. Certificates an administrator or an MDM added to the System keychain are yours, unless a public CA runs them.

Screen: `11-windows-doc.png`

On Windows, the windows-certstore source reads the machine and user certificate stores through PowerShell. For each private key it reads two facts without exporting anything: the export policy, and the provider, which tells you whether the key is in a TPM, a smart card, an HSM or software. An exportable software key gets the usual key-exportable and key-software-backed findings. For hosts where KeyCensus does not run, the same script ships in the deploy folder; run it there and point from_file at its output.

## Summary

Screen: `12-summary.png`

To remember: scan repositories with the code source and give every ignored line a reason. Scan application servers and images with crypto-libs to see which programs can move to post-quantum TLS. And use the keychain and Windows sources for laptops and Windows servers. That completes the sources. Next episode: the report, section by section.
