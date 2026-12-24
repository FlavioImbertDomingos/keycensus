# Code analysis

How the `code` collector reads source code to find which algorithms it calls, and how accurate that is.
The collector's options are in [COLLECTORS.md](COLLECTORS.md#code--source-code).

## What the patterns see

The collector matches the standard crypto APIs of each language with patterns: `hashlib.md5(`,
`Cipher.getInstance("...")`, `createCipheriv('...')` and so on. Before 0.29 they ran on each line of the
file as written. Since 0.29 they run on a view of the file that `keycensus/collectors/code_analysis.py`
builds, in four steps.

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
4. Unresolved calls. An API that takes the algorithm by name, called with something that is still not a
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

Measured on the labelled corpus in `tests/fixtures/code-corpus`: a few files per language, each line written
to test one case (a direct call, a constant, a wrapper, an API name inside a string or a comment, a call the
analysis is known to miss, an algorithm read from configuration). A result is a file, a line and an algorithm
label. "Before" is the line-by-line matching of 0.28; "now" is this analysis. "Read from configuration"
counts the calls labelled as such that the analysis found, and any other call it wrongly said reads
configuration. The test suite fails if this table and
`python tests/code_accuracy.py` disagree.

<!-- accuracy:start -->
| Language | Labelled results | Precision before | Recall before | Precision now | Recall now | Unresolved calls listed | Read from configuration |
|---|---|---|---|---|---|---|---|
| Python | 14 | 42% | 36% | 100% | 93% | 9 of 9 | 6 of 6 |
| Java | 9 | 25% | 11% | 100% | 89% | 6 of 6 | 3 of 3 |
| Go | 6 | 44% | 67% | 100% | 83% | 0 of 0 | none labelled |
| JavaScript / TypeScript | 8 | 33% | 25% | 100% | 88% | 5 of 5 | 3 of 3 |
| C# | 5 | 25% | 20% | 100% | 80% | 4 of 4 | 3 of 3 |
| C / C++ | 5 | 33% | 20% | 100% | 100% | 4 of 4 | 2 of 2 |
| All | 47 | 37% | 30% | 100% | 89% | 28 of 28 | 17 of 17 |
<!-- accuracy:end -->

The corpus was written together with the analysis, so treat these figures as what it can do on the cases it
was built for, not as what it will do on your code. What it misses on purpose, to keep that visible:

- a value copied into a local variable first (`String t = TRANSFORMATION; Cipher.getInstance(t)`),
- a value looked up in a map or object (`ALGS.legacy`),
- a parameter passed through two wrappers,
- `crypto.SHA1` in Go and `CryptoConfig.CreateFromName` in C#, which no pattern covers yet.

The first three are listed as unresolved, so they are not lost silently.

As a check on code it was not written for, both versions were run over the Python, C and JavaScript files
installed in the development environment in December 2026 (pip, setuptools, moto, playwright, joserfc and
the rest: 9,751 files, 136 MB). The line-by-line patterns reported 174 call sites and the analysis 167.
Of the patterns' extra results, eight were examples inside docstrings and one was the same call with a less
exact label (AES where the analysis reads AES/GCM, the mode being on the next line). The analysis found one
call the patterns missed (SHA-256 through a class attribute and a wrapper) and listed eight calls it could
not read, each a hash name passed in as a parameter. It took 38 seconds against 16, most of it in Python's
own parser.

To see every miss and every false result:

```bash
python tests/code_accuracy.py --detail
```

To add a case, write the line in a corpus file with `expect: <labels>`, `unresolved` or
`unresolved origin: configuration` in a comment on it
([the corpus README](../tests/fixtures/code-corpus/README.md)), run the script, and paste its table above.

## What it is not

It is a lexer and a few rules per language, not a compiler. It does not resolve types, follow values through
assignments between variables, collections or reflection, or read values from configuration files. Python
files are read with Python's own parser (`ast`); the other languages with regular expressions over the
code once strings and comments are set aside. A parser such as tree-sitter would read more, but would add
native grammars to every install, including the single-file binaries and offline installs, for each
language. The accuracy table is the measure to watch if that trade changes.
