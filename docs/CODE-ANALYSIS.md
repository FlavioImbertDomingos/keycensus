# Code analysis

How the `code` collector reads source code to find which algorithms it calls, and how accurate that is.
The collector's options are in [COLLECTORS.md](COLLECTORS.md#code--source-code).

## What the patterns see

The collector matches the standard crypto APIs of each language with patterns: `hashlib.md5(`,
`Cipher.getInstance("...")`, `createCipheriv('...')` and so on. Before 0.29 they ran on each line of the
file as written. Since 0.29 they run on a view of the file that `keycensus/collectors/code_analysis.py`
builds, in five steps.

1. Strings and comments. Each file is split into code, string literals and comments, with the rules of its
   language: triple-quoted and prefixed strings in Python, text blocks in Java and Kotlin, raw strings in Go,
   template literals in JavaScript and TypeScript, verbatim strings in C#. Comments are blanked, and a match
   that starts inside a string does not count. The expressions inside a Python f-string (`{...}`) and a
   JavaScript template literal (`${...}`) are code, so `f"{hashlib.md5(b).hexdigest()}"` is still found.
2. Constants. A string or integer constant passed to an API is written in as its value, so
   `Cipher.getInstance(TRANSFORMATION)` reads as `Cipher.getInstance("AES/ECB/PKCS5Padding")` and
   `kpg.initialize(RSA_BITS)` as `kpg.initialize(1024)`.
3. Wrappers. A function that passes one of its parameters to a crypto API is a wrapper, and each call to it
   is read as that API call, at the caller's line.
4. Local variables. An API called with a local variable is read with the values the function assigns to it:
   `String t = TRANSFORMATION; Cipher.getInstance(t)`, or one value per branch of a switch.
5. Unresolved calls. An API that takes the algorithm by name, called with something that is still not a
   literal, is listed as a call the scan could not read.

### Constants

A constant is a name assigned a string or integer literal: `static final String`, `const`, `val`,
`#define`, a module or class attribute in Python, `const` or `:=` in Go. It is followed:

| Written as | Found |
|---|---|
| `NAME` | in the same file; or in another file of the same repository and language, when only one value is ever given to that name (an import) |
| `Class.NAME` | Java, Kotlin, C#: in the class that declares it, anywhere in the repository |
| `module.NAME` | Python: in `module.py` |
| `package.NAME` | Go: in that package |
| `this.NAME`, `self.NAME` | as `NAME` |

A name given two different values, or also assigned something that is not a literal (`alg = config.get(...)`,
a loop variable, `+=`), is not followed. A parameter hides a constant with the same name. Strings longer than
80 characters or spread over several lines are never taken as an algorithm name.

### Wrappers

```java
static Cipher cipherFor(String transformation) throws Exception {
    return Cipher.getInstance(transformation);
}

Cipher legacy() throws Exception {
    return cipherFor("DES/ECB/PKCS5Padding");   // reported here: DES/ECB, via cipherFor()
}
```

A call to a wrapper is read with its arguments by position, by keyword (Python, Kotlin) and, for an argument
left out, by the parameter's default value. The argument can be a literal or a constant. Only one level is
followed: a wrapper that passes its parameter on to another wrapper is not. A wrapper's name must be defined
once in the repository for its language; a name like `encrypt` with two definitions is not followed, because
the call could be to either.

### Local variables

```java
Cipher legacy(int kind) throws Exception {
    String transformation;
    switch (kind) {
        case 1: transformation = "DES/CBC/PKCS5Padding"; break;
        default: transformation = "AES/CBC/PKCS5Padding"; break;
    }
    return Cipher.getInstance(transformation);   // reported here: DES/CBC and AES/CBC, via local variable transformation
}
```

When an API that takes the algorithm by name is called with a variable of the function, the analysis reads every
assignment to that variable in the function. If each one is a literal, a constant it can read, or a conditional
between two of those (`legacy ? "MD5" : "SHA256"`, Python's `"sha1" if legacy else "sha256"`), the call is
reported once for each value, with `via` naming the variable. If the variable is a parameter or a field, or is
ever given anything else (`name = requested`, `+=`), the call stays unresolved.

The same holds for the language's own ways of naming an algorithm before the call:

| Language | Read |
|---|---|
| Python | a hash imported from `hashlib` and called by its name (`from hashlib import md5`, then `md5(data)`) |
| Go | `elliptic.P256()` and the other curves, and `mldsa.MLDSA65()` and the other parameter sets, where they are chosen; not in a `case` or a comparison |
| C# | `HashAlgorithmName.SHA256` and the others passed to a call, stored or returned; not in a comparison; `RSA.Create(keySizeInBits: 4096)` and `RSA.Create(parameters)` |
| C, C++ | OpenSSL's one-shot `SHA256()`, `SHA384()`, `SHA512()` and `SHA224()`, with `MD5()` and `SHA1()` |

### Calls the scan could not read

These APIs take the algorithm as a string, so a variable there hides it:

| Language | APIs |
|---|---|
| Python | `hashlib.new` |
| Java, Kotlin | `Cipher`, `MessageDigest`, `KeyPairGenerator`, `KeyFactory`, `KeyGenerator`, `Signature`, `KeyAgreement`, `KEM` `.getInstance` |
| JavaScript, TypeScript | `createHash`, `createCipheriv`, `createDecipheriv`, `generateKeyPair(Sync)` |
| C# | `HashAlgorithm.Create`, `SymmetricAlgorithm.Create` |
| C, C++ | `EVP_get_digestbyname`, `EVP_get_cipherbyname`, `EVP_MD_fetch`, `EVP_CIPHER_fetch` |

When the argument is still a variable after constants and wrappers (read from a settings file, built at run
time, passed through two functions), the call is listed in the source's coverage as `unresolved` (file, line,
API, argument), in the report under "Calls the code scan could not read", in `keycensus doctor`, and by the
MCP `coverage` tool. Nothing is guessed: these calls are not in the inventory. Check each one, or make the
name a constant so the next scan reads it. A `keycensus:ignore` marker on the line takes it off the list.
The argument can be a name, with subscripts, and one call with simple arguments (`os.getenv("ALG")`).

## Where the algorithm comes from

Each call also records where its algorithm comes from, which says what it takes to swap it:

| Origin | Means | To swap it |
|---|---|---|
| `code` | written at the call, or passed as a literal to a wrapper function | a code change |
| `constant` | a named constant | a code change |
| `configuration` | read at run time from an environment variable, a configuration file or framework settings | a configuration change |
| `unknown` | a variable the analysis could not follow | not known |

`configuration` is an unresolved call whose argument reads configuration, or a name with one assignment that
does: in the same file, or for a constant-style or qualified name (`TOKEN_DIGEST`, `Config.DIGEST`), the only
assignment to it in another file of the language. Spring's `@Value("${...}")` on a field counts as that
field's assignment. What counts as reading configuration:

| Language | Reads |
|---|---|
| Python | `os.environ`, `os.getenv`, `decouple.config`, `env("...")`, and `config`, `settings`, `conf`, `options` and similar objects (Django settings, `configparser`) |
| Java, Kotlin | `System.getenv`, `System.getProperty`, Spring `Environment.getProperty` and `@Value`, `Properties.getProperty`, `ResourceBundle.getString`, and the same objects |
| JavaScript, TypeScript | `process.env`, `import.meta.env`, `config.get` (the `config` and `nconf` packages), and the same objects |
| C# | `Environment.GetEnvironmentVariable`, `IConfiguration["..."]`, `GetValue<>`, `GetSection`, `IOptions<>.Value`, `ConfigurationManager.AppSettings`, and the same objects |
| C, C++ | `getenv`, `secure_getenv`, OpenSSL `NCONF_get_string` and `CONF_get_string`, `config_get*` and `config_lookup*` |

Go picks algorithms by calling a package (`sha256.New()`) rather than by name, so a Go call's origin is
`code`. Calls in test files are left out.

Algorithm assets carry their call sites' origins in `extra.origins`, and unresolved calls their `origin`
and, for `configuration`, `from` (the expression or assignment that reads it). `keycensus pqc-plan`, the
MCP `pqc_plan` tool and the report's migration order add them up for each application, over the
repositories whose algorithm assets the application uses:

```
 2. billing  [next]  owner: billing-team
    ...
    - algorithms in its code: code change to swap (every algorithm is set in the code)
```

The verdict is `code change` when every algorithm the analysis could follow is set in the code,
`configuration change` when every one is read from configuration, `mostly code` or `mostly configuration`
otherwise, and `not known` when it could follow none. In JSON, `agility` has the counts, each origin's share,
`configurable_share` (configuration out of the calls it could follow) and the repositories. An application
whose swap is a code change needs a release to move to post-quantum algorithms; one whose swap is a
configuration change needs a deployment, once its libraries support them.

## Confidence

Each call site has a confidence, in the occurrence and in the CBOM:

| Confidence | Means |
|---|---|
| high | The algorithm is written at the call. |
| medium | It was followed through a constant or a wrapper; `via` names which (`TRANSFORMATION`, `cipherFor() at src/Crypto.java:42`). |

An algorithm asset's `extra.confidence` is high when any of its call sites is. In the CBOM each component
has a `keycensus:confidence` property, and each evidence occurrence followed through a constant or wrapper
says so in its `additionalContext`.

## Accuracy

### On real repositories

Measured on 24 open-source repositories, four per language, each pinned to a commit
([tests/fixtures/code-real/repos.yaml](../tests/fixtures/code-real/repos.yaml)), none written with keycensus in
mind. In each one, every line the collector reports was labelled, and so was every candidate line in a random
sample of its files. A candidate is a line, outside comments, that a wide search for crypto vocabulary matches:
algorithm names, crypto API names, curve names. The labels are in
[tests/fixtures/code-real/labels](../tests/fixtures/code-real/labels), one line each with the reason for it, and
the rules they follow in [RULES.md](../tests/fixtures/code-real/RULES.md).

The repositories were split before any labelling, at random, two per language for development and two held out.
The changes in 0.45 were made looking only at the development repositories; the held-out ones were measured
before and after, and nothing was changed because of them. The table below is the held-out repositories, after.

<!-- accuracy-real:start -->
| Language | Held-out repositories | Results reported | Precision | Uses labelled | Recall | Recall, covered APIs | Unresolved calls listed |
|---|---|---|---|---|---|---|---|
| Python | paramiko, certbot | 21 | 100% (84-100) | 38 | 32% (19-48) | 92% (67-99) | 0 of 0 |
| Java | shiro, jenkins | 41 | 100% (91-100) | 13 | 46% (23-71) | 60% (31-83) | 4 of 4 |
| Go | minio, gitea | 97 | 97% (91-99) | 38 | 47% (32-63) | 94% (72-99) | 0 of 2 |
| JavaScript / TypeScript | openid-client, node-mongodb-native | 1 | 100% (21-100) | 9 | 11% (2-44) | 100% (21-100) | 0 of 1 |
| C# | server, jellyfin | 14 | 100% (78-100) | 15 | 93% (70-99) | 100% (74-100) | 0 of 0 |
| C / C++ | openssh-portable, nginx | 104 | 78% (69-85) | 15 | 87% (62-96) | 100% (77-100) | 0 of 0 |
| All held-out | 12 | 278 | 91% (87-94) | 128 | 50% (42-58) | 91% (81-96) | 4 of 7 |
| All development | 12 | 215 | 100% (98-100) | 137 | 55% (46-63) | 96% (87-99) | 3 of 11 |
<!-- accuracy-real:end -->

A result is a file, a line and an algorithm. It matches a labelled use on the same line with the same algorithm
family: AES/GCM reported where the label says AES-256/GCM matches; MD5 where it says SHA-1 does not. Precision is
over every result reported; recall over the uses labelled in the sampled files. "Covered APIs" are calls to the
APIs this page lists, as they stood when the labels were made (0.44.0). The ranges in brackets are 95% intervals:
with tens of uses per language, they are wide. The test suite fails if this table and
`tests/fixtures/code-real/results.json` disagree, and the `code-real` CI job fails if a change to the collector
moves the numbers without updating both.

Before 0.45, on the same held-out repositories, recall was 42% (34-51) and 84% (74-91) on covered APIs, with the
same precision; on the development repositories it was 23% and 58%.

What the numbers say:

- Most uses the collector misses are calls to APIs it does not claim to cover: JOSE and JWT libraries (`RS256`,
  `SigningMethodECDSA`), key derivation (PBKDF2, bcrypt, scrypt, Argon2), HMAC classes and `javax.crypto.Mac`,
  WebCrypto's `crypto.subtle`, RSA padding and ML-KEM in Python's `cryptography`, Go's `mldsa` key generation, and
  hashes passed as references (`digest = hashlib.sha256`, `HashAlgorithmName.SHA256` in an argument list of
  another library). They are in the labels, so the gap is measured.
- On covered APIs, what it still misses in the held-out repositories: an RSA key whose size is a variable
  (`rsa.GenerateKey(rand.Reader, bits)`), an elliptic curve passed in as a parameter, a constant whose name two
  classes of one file define with different values, `KeyGenerator.getInstance("HmacSHA256")`, and a value passed
  through a constructor to a wrapper.
- Every false result in the held-out repositories is one of three kinds: an OpenSSL curve constant in a `case`
  label, a comparison or a `#define` (OpenSSH), Go's `h.Sum(nil)` on a hash created earlier, and OpenSSL's
  `SHA512_Final` on a context set up earlier. These were found on held-out code, so they are left for the next
  round, to be measured on repositories not yet seen.
- The search that found the candidate lines misses some uses itself. Twelve sampled files read whole held 35
  uses, of which the search had found 32; three more were found while reading around candidates. So recall here is
  over the uses the search finds, and the true recall is somewhat lower.

The labels were made with an AI assistant that read each line in its file and recorded the reason. No second
reader has checked them yet. Every label carries its note, so any of them can be checked or disputed: open an
issue or a pull request against the TSV file.

To fetch the repositories (about 260 MB, cached) and score:

```bash
python tests/code_accuracy_real.py            # the table
python tests/code_accuracy_real.py --detail   # also every miss and every false result
```

A change that makes the collector report a line nobody has labelled stops the script with the list: label each
line in the TSV of its language, then run with `--write` and paste the table above.

### On the labelled corpus

Measured on the labelled corpus in `tests/fixtures/code-corpus`: a few files per language, each line written
to test one case (a direct call, a constant, a wrapper, a local variable, an API name inside a string or a
comment, a call the analysis is known to miss, an algorithm read from configuration). A result is a file, a line
and an algorithm label. "Before" is the line-by-line matching of 0.28; "now" is this analysis. "Read from
configuration" counts the calls labelled as such that the analysis found, and any other call it wrongly said
reads configuration. The test suite fails if this table and `python tests/code_accuracy.py` disagree.

<!-- accuracy:start -->
| Language | Labelled results | Precision before | Recall before | Precision now | Recall now | Unresolved calls listed | Read from configuration |
|---|---|---|---|---|---|---|---|
| Python | 18 | 42% | 28% | 100% | 94% | 10 of 10 | 6 of 6 |
| Java | 11 | 25% | 9% | 100% | 100% | 6 of 6 | 3 of 3 |
| Go | 8 | 55% | 75% | 100% | 88% | 0 of 0 | none labelled |
| JavaScript / TypeScript | 10 | 33% | 20% | 100% | 90% | 6 of 6 | 3 of 3 |
| C# | 10 | 50% | 40% | 100% | 90% | 4 of 4 | 3 of 3 |
| C / C++ | 8 | 50% | 25% | 100% | 100% | 4 of 4 | 2 of 2 |
| All | 65 | 44% | 31% | 100% | 94% | 30 of 30 | 17 of 17 |
<!-- accuracy:end -->

The corpus was written together with the analysis, so treat these figures as what it can do on the cases it
was built for, not as what it will do on your code: the table above is that. What it misses on purpose, to keep
that visible:

- a value looked up in a map or object (`ALGS.legacy`),
- a parameter passed through two wrappers,
- `crypto.SHA1` in Go and `CryptoConfig.CreateFromName` in C#, which no pattern covers yet.

The first two are listed as unresolved, so they are not lost silently.

To see every miss and every false result:

```bash
python tests/code_accuracy.py --detail
```

To add a case, write the line in a corpus file with `expect: <labels>`, `unresolved` or
`unresolved origin: configuration` in a comment on it
([the corpus README](../tests/fixtures/code-corpus/README.md)), run the script, and paste its table above.

## What it is not

It is a lexer and a few rules per language, not a compiler. It follows a value through the assignments to a
local variable within one function, but not through fields, collections, other functions' return values or
reflection, and it does not resolve types or read values from configuration files. Python
files are read with Python's own parser (`ast`); the other languages with regular expressions over the
code once strings and comments are set aside. A parser such as tree-sitter would read more, but would add
native grammars to every install, including the single-file binaries and offline installs, for each
language. The table of real repositories is the measure to watch if that trade changes.
