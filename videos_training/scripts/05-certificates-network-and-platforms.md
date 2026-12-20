# KeyCensus training 5: Certificates, network and platforms

Files and keystores, live TLS endpoints and post-quantum key exchange probing, SSH, network discovery, Certificate Transparency, Microsoft AD CS, F5 BIG-IP, NetScaler and Kubernetes with cert-manager.

## Welcome

Screen: `01-title.png`

Certificates and private keys are the part of an estate that sprawls the most. This episode covers where KeyCensus finds them: files and keystores on servers, live TLS and SSH endpoints, network ranges nobody listed, public Certificate Transparency logs, Microsoft certificate services, load balancers, and Kubernetes.

## Files and keystores

Screen: `02-files-doc.png`

The files source, also called pem, walks folders and reads every certificate and key format you are likely to meet: PEM and DER, PKCS#12, Java keystores, OpenSSH private and public keys, authorized keys, known hosts and SSH certificates. Keystore passwords come from the same credential references as everything else; a PKCS#12 file without its password is still reported, with its protection. Java keystores store entries readably, so their contents are listed without a password. Key material is never stored.

Screen: `03-files-assets.png`

In the demo folder you can see an expired certificate, one that expires in ten days, a long-lived leaf, an RSA-1024 certificate, an Ed25519 certificate, an internal CA, and a private key file with no certificate beside it. A private key found in a file is marked exportable and software, with no creation date, because a key with no register entry is exactly what an inventory should surface.

Screen: `04-key-files.png`

For each private key file, KeyCensus also records who can reach it. A key every account on the host can read is high. A key with no passphrase in a home folder or a git working tree is medium, because any program running as that user can use it, AI coding agents included. The same key found in two places gets a finding for each copy, naming the others. And keystores that are JKS, use legacy PKCS#12 protection, or open with changeit or another well-known password are flagged too.

## TLS endpoints

Screen: `05-tls-doc.png`

The tls source connects to live endpoints. For each one it records the negotiated version and cipher suite, which legacy versions the server also accepts, the key exchange group, the leaf certificate, and the CA certificates the server sends. Verification is off on purpose: the goal is to inventory what is there, not to trust it. LDAP endpoints are upgraded with StartTLS first, before any bind. If the local OpenSSL cannot send a TLS 1.0 hello, those versions are reported as not tested, never as refused.

Screen: `06-kex-doc.png`

For TLS 1.3, KeyCensus finds out whether an endpoint uses classical, hybrid or pure post-quantum key exchange. It sends its own ClientHello and reads the server's first reply, which names the group, and never finishes the handshake. One probe offers what browsers offer, to learn what real clients get today. A second offers only post-quantum groups, to learn what the server supports. A server that supports X25519MLKEM768 but prefers X25519 needs a change to its preference order, not an upgrade, and the finding says so.

Screen: `07-tls-assets.png`

The demo endpoint negotiates TLS 1.3 with the hybrid group X25519MLKEM768, so it is counted as protected against future quantum computers, with an informational note that hybrids are allowed but temporary. Its self-signed certificate expires in twenty days.

## SSH

Screen: `08-ssh-doc.png`

SSH servers send their banner and their algorithm lists in the clear before any login. KeyCensus reads exactly that and disconnects: no authentication. It records the key exchange a current OpenSSH client would choose, so a server offering mlkem768x25519 or sntrup761x25519 is hybrid, and it flags SHA-1 key exchange, ssh-rsa signatures, DSA, CBC ciphers and weak MACs.

## Network discovery

Screen: `09-network-doc.png`

The network source finds endpoints nobody listed. It makes a plain TCP connection to every host and port in the ranges you give, then probes each open port as TLS, LDAP or SSH. The defaults are deliberately small: private ranges only, at most 4096 addresses and six ports. Raising those limits should be a written decision, and you should only scan networks you are authorized to scan. An LDAP server that refuses StartTLS gets an ldap-cleartext finding, because simple binds to it send passwords in the clear.

## Certificate Transparency

Screen: `10-ct-doc.png`

Certificate Transparency logs record every publicly trusted certificate issued for your domains, whether or not it is installed anywhere you know of. With expected issuers set, a certificate from any other CA is a high finding: either a team bought one outside the process, or someone else did. Cert Spotter works best with an API key; crt.sh needs none but is often slow.

## AD CS

Screen: `11-adcs-doc.png`

Microsoft Active Directory Certificate Services is read two ways. Over LDAP, any domain user can read the forest's CA certificates and certificate templates. The certificates a CA has issued live in its own database, so those come from certutil exports, one CSV per CA. Templates that still allow weak keys get their own finding. Issued certificates go through the same expiry, key size and signature rules as any other certificate, so the internal PKI that rarely gets audited is counted too.

## Load balancers

Screen: `12-f5-doc.png`

F5 BIG-IP is read over iControl REST with GET requests only, by a user with the Auditor role. Every certificate and key in every partition, the key's protection, normal, passphrase, FIPS or network HSM, and which virtual servers serve each certificate, through their SSL profiles. The certificate's fingerprint means the same certificate on the appliance, on its address as seen by the tls source, and in a file is one asset.

Screen: `13-netscaler-doc.png`

NetScaler is read over NITRO, also with GET requests only. Each certificate-key pair becomes a certificate and, when present, a key, with the SSL virtual servers bound to it. Keys in the FIPS HSM or an external HSM are hardware-backed. With read certificates on, each certificate file is downloaded and parsed in full, so a key copied to another appliance or a server is found.

## Kubernetes

Screen: `14-k8s-doc.png`

In Kubernetes, KeyCensus reads TLS secrets, Opaque secrets that hold keys, certificates or keystores, and cert-manager Certificates and issuers. It checks that each tls.key matches its tls.crt, because a mismatch breaks the workload at its next restart, and flags cert-manager certificates that reuse their private key at every renewal. The used-by column lists the pods and ingresses that use each secret. Kubernetes RBAC cannot limit read access to TLS secrets only, so scope the grant with namespaced role bindings if that matters to you.

## Summary

Screen: `15-summary.png`

To remember: point the files source at certificate folders, keystores and the SSH folder. Use the tls source for the endpoints you know, and network discovery for the ones you do not. Certificate Transparency with expected issuers catches certificates bought outside your process. Next episode: source code, crypto libraries, and the macOS and Windows certificate stores.
