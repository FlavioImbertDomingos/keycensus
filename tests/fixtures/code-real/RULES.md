# How the lines are labelled

A result is (repository, file, line, algorithm). Only production code is labelled: files the collector treats as
tests (TEST_PATH) are left out, as the collector leaves them out of the inventory.

## Uses

A line is a use when it calls a cryptographic library and the call selects a named algorithm: a hash, a block or
stream cipher, a MAC, a signature, key generation or key agreement, a key derivation function, a JOSE or COSE
algorithm. A key loaded for a named algorithm or curve (`KeyFactory.getInstance("RSA")`, `RSA.Create(params)`,
`SECP256R1()` for a JWK) is a use.

An expression that names a crypto library's algorithm object is a use at that line when it is passed to a crypto
call there, or stored, returned or put in a table for one: a call such as `EVP_sha1()` or `elliptic.P256()`, or a
reference such as `hashlib.sha256`, `sha256.New` or `HashAlgorithmName.SHA256`. The call that later takes it is not
counted again.

An algorithm written as a string is not a use where it is assigned (`algorithm = "sha1"`). The use is the call
that takes it: `via` a local variable when the string reaches the call in the same function (a switch, a ternary,
a copy), and `unresolved` otherwise.

A call to a function of the project that passes a literal or constant algorithm on to a crypto API, through its
parameters at any depth, is a use at the caller; the collector reports a wrapper's callers the same way. The API
call inside the function is then `unresolved`. A value stored in a field and read by another method is not
followed this way.

A package of the project that only re-exports a library algorithm under its name (MinIO's `internal/hash/sha256`)
is read as that algorithm. A local helper function is not: the use is the library call inside it. A project's own
implementation of an algorithm (curl's HMAC, nginx's and Redis's MD5, SHA-1 and SHA-256) is not a library call, so
calls to it are not uses.

Each use carries:

- `family`: hash, cipher, mac, sign, keygen, key, kex, kdf or jose
- `labels`: the algorithms, in the collector's notation (MD5, SHA-256, AES/GCM, RSA-2048, EC-P-256, Ed25519); a
  signature names its key algorithm and its hash (`RSA,SHA-256`)
- `covered`: yes when the call is to an API the collector matches (docs/CODE-ANALYSIS.md), no otherwise (HMAC
  classes, javax `Mac`, PBKDF2 and other KDFs, WebCrypto `subtle`, JOSE libraries, Python's `cryptography` padding
  and ML-KEM classes, Go's `mldsa`)
- `note`: what the line does and, where it is not plain, why it is labelled so

## Unresolved

A line is `unresolved` when it calls an API that takes the algorithm by name and the name cannot be read from the
file: a parameter, a field set elsewhere, configuration, a value computed at run time.

## Not a use

Comments, documentation strings, log and error messages, imports, identifiers and type names, type switches and
`isinstance` checks, comparisons, algorithm names in protocol tables or negotiation strings (TLS cipher suites,
SSH method names, JOSE `alg` names as strings), configuration defaults, constants defined but not passed to a
crypto call on that line, and calls on an object already created (`h.Sum(nil)`, `md.update(...)`). Each such
line carries a note too, shared by the lines of a file or a repository that are excluded for the same reason.

## Scoring

- A reported result matches a labelled use when the line is the same and the algorithm family is the same (AES/GCM
  reported for AES-256/GCM matches; MD5 reported for SHA-1 does not). The hash the collector records with a
  signature or an RSA padding counts as reported.
- precision: of the results the collector reports, the share that match a labelled use
- exact: of those, the share whose label is the same exactly
- recall: of the labelled uses in the sampled files, the share the collector reports
- recall on covered APIs: the same, over the uses with `covered: yes`
- unresolved: of the lines labelled `unresolved` in the sampled files, the share the collector lists
