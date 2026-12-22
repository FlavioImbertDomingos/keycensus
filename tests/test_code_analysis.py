"""The code collector's language-aware reading: strings and comments, constants, wrappers, unresolved calls,
confidence, and the accuracy figures docs/CODE-ANALYSIS.md publishes."""

from __future__ import annotations

import json
import re
from pathlib import Path

from keycensus.collectors.code import Analysis, _label, scan_api
from keycensus.doctor import diagnose
from keycensus.exporters import cbom, html_report
from keycensus.model import KIND_ALGORITHM, Inventory, utcnow
from keycensus.redact import collect_paths

from . import code_accuracy
from .test_code import _scan

ROOT = Path(__file__).resolve().parents[1]


def _labels(text: str, lang: str) -> set[tuple[int, str]]:
    return {(h.line, _label(h)) for h in scan_api(text, lang, "f", False)}


def _project(files: dict[str, str], lang: str):
    an = Analysis()
    for rel, text in files.items():
        an.add(rel, lang, False, lambda t=text: t)
    return an.run()


# ----------------------------------------------------------------- strings and comments
def test_names_in_strings_and_comments_are_not_calls():
    py = '''
msg = "use hashlib.sha256( instead of hashlib.md5("
doc = """
>>> hashlib.sha1(b"x")
"""
x = 1  # was hashlib.md5(b"x")
h = hashlib.sha1(b"x")
'''
    assert _labels(py, "python") == {(7, "SHA-1")}
    java = """class A {
  String s = "Cipher.getInstance(\\"DES\\")";
  /* Cipher.getInstance("DES/ECB/PKCS5Padding");
     MessageDigest.getInstance("MD5"); */
  int n = 1; // MessageDigest.getInstance("SHA-1")
  Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
}"""
    assert _labels(java, "java") == {(6, "AES/GCM")}
    go = 'const help = "md5.Sum is gone"\nvar u = `\nsha1.Sum(b)\n`\nh := sha256.Sum256(b)\n'
    assert _labels(go, "go") == {(5, "SHA-256")}


def test_code_inside_fstrings_and_template_literals_is_code():
    assert _labels("e = f'\"{hashlib.md5(b).hexdigest()}\" {{hashlib.sha1(}}'\n", "python") == {(1, "MD5")}
    assert _labels("const e = `${crypto.createHash('md5').digest()} createHash('sha1')`;\n", "javascript") == {
        (1, "MD5")
    }


def test_line_numbers_survive_multiline_constants_and_comments():
    py = 'BANNER = """line one\nline two\nline three"""\n\n\nh = hashlib.md5(b"x")\n'
    assert _labels(py, "python") == {(6, "MD5")}
    c = '/* a\n * b\n */\n#define N "md5"\nconst EVP_MD *m(void) { return EVP_get_digestbyname(N); }\n'
    assert _labels(c, "c") == {(5, "MD5")}


# ----------------------------------------------------------------- constants
def test_constants_in_the_same_file_and_across_files():
    hits, _, unresolved = _project(
        {
            "com/acme/Config.java": (
                'public final class Config {\n  public static final String T = "DESede/CBC/PKCS5Padding";\n}\n'
            ),
            "com/acme/App.java": (
                "class App {\n"
                '  private static final String D = "MD5";\n'
                "  void a() throws Exception {\n"
                "    MessageDigest.getInstance(D);\n"
                "    Cipher.getInstance(Config.T);\n"
                "  }\n}\n"
            ),
        },
        "java",
    )
    got = {(h.file, h.line, _label(h), h.confidence, h.via) for h in hits}
    assert got == {
        ("com/acme/App.java", 4, "MD5", "medium", "D"),
        ("com/acme/App.java", 5, "3DES-168/CBC", "medium", "Config.T"),
    }
    assert unresolved == []


def test_python_module_and_imported_constants():
    hits, _, _ = _project(
        {
            "consts.py": 'DIGEST = "md5"\nBITS = 1024\n',
            "app.py": (
                "import consts\nfrom consts import BITS\n"
                "def a(d):\n    return hashlib.new(consts.DIGEST, d)\n"
                "def b():\n    return rsa.generate_private_key(public_exponent=65537, key_size=BITS)\n"
            ),
        },
        "python",
    )
    assert {(h.line, _label(h)) for h in hits} == {(4, "MD5"), (6, "RSA-1024")}


def test_a_constant_with_two_values_or_reassigned_is_not_followed():
    hits, _, unresolved = _project(
        {
            "a.py": 'ALG = "md5"\ndef f(d):\n    return hashlib.new(ALG, d)\n',
            "b.py": 'ALG = "sha256"\n',
            "c.py": 'NAME = "sha1"\nNAME = settings.get("hash")\nhashlib.new(NAME, b"")\n',
        },
        "python",
    )
    # a.py's own ALG is one value in its file, so it is followed there; b.py does not change that
    assert {(h.file, _label(h)) for h in hits} == {("a.py", "MD5")}
    assert [(r["file"], r["argument"]) for r in unresolved] == [("c.py", "NAME")]


def test_a_parameter_hides_a_constant_of_the_same_name():
    js = "const alg = 'md5';\nfunction h(alg, b) { return crypto.createHash(alg).update(b); }\n"
    hits, _, unresolved = _project({"a.js": js}, "javascript")
    assert hits == [] and unresolved == []  # a wrapper nobody calls


# ----------------------------------------------------------------- wrappers
def test_wrappers_are_read_at_each_call():
    py = (
        "def digest(data, name='sha384'):\n    return hashlib.new(name, data)\n\n"
        "a = digest(b'x', 'md5')\n"
        "b = digest(name='sha1', data=b'x')\n"
        "c = digest(b'x')\n"
        "d = digest(b'x', settings.name)\n"
    )
    hits, _, unresolved = _project({"w.py": py}, "python")
    assert {(h.line, _label(h)) for h in hits} == {(4, "MD5"), (5, "SHA-1"), (6, "SHA-384")}
    assert all(h.confidence == "medium" and h.via == "digest() at w.py:1" for h in hits)
    assert all(h.api == "hashlib.new via digest()" for h in hits)
    assert [(r["line"], r["argument"]) for r in unresolved] == [(7, "settings.name")]


def test_a_wrapper_name_defined_twice_is_not_followed():
    hits, _, unresolved = _project(
        {
            "a.go.js": "function make(a) { return crypto.createHash(a); }\n",
            "b.js": "function make(x) { return x; }\nmake('md5');\n",
        },
        "javascript",
    )
    assert hits == []
    assert [(r["file"], r["api"]) for r in unresolved] == [("a.go.js", "createHash")]


def test_wrapper_across_files_c_and_java():
    hits, _, _ = _project(
        {
            "d.c": "const EVP_MD *by_name(const char *n) { return EVP_get_digestbyname(n); }\n",
            "r.c": 'const EVP_MD *r(void) { return by_name("sha1"); }\n',
        },
        "c",
    )
    assert {(h.file, h.line, _label(h)) for h in hits} == {("r.c", 1, "SHA-1")}
    java = (
        "class K {\n  static Cipher of(String t) throws Exception {\n    return Cipher.getInstance(t);\n  }\n"
        '  Cipher a() throws Exception { return of("DES/ECB/PKCS5Padding"); }\n}\n'
    )
    assert _labels(java, "java") == {(5, "DES-56/ECB")}


# ----------------------------------------------------------------- unresolved calls
def test_unresolved_calls_are_listed_unless_ignored():
    java = (
        "class A {\n"
        "  Cipher a(Config c) throws Exception { return Cipher.getInstance(c.transformation()); }\n"
        "  Cipher b() throws Exception { return Cipher.getInstance(name); } // keycensus:ignore checked in review\n"
        "}\n"
    )
    ignored, unresolved = [], []
    scan_api(java, "java", "A.java", False, ignored, unresolved=unresolved)
    assert unresolved == [
        {"file": "A.java", "line": 2, "api": "Cipher", "argument": "c.transformation()", "origin": "unknown"}
    ]


def test_collector_puts_unresolved_calls_in_coverage_report_doctor_and_redaction(tmp_path):
    (tmp_path / "app.py").write_text(
        "import hashlib\nALG = 'md5'\nhashlib.new(ALG, b'')\nhashlib.new(cfg['hash'], b'')\n"
    )
    r = _scan(tmp_path)
    [a] = [a for a in r.assets if a.kind == KIND_ALGORITHM]
    assert a.extra["confidence"] == "medium"
    assert a.extra["occurrences"] == [
        {"file": "app.py", "line": 3, "api": "hashlib.new", "language": "python", "confidence": "medium", "via": "ALG"}
    ]
    assert r.coverage.unresolved == [
        {
            "file": "app.py",
            "line": 4,
            "api": "hashlib.new",
            "argument": "cfg['hash']",
            "origin": "configuration",
            "from": "cfg['hash']",
            "repository": str(tmp_path),
        }
    ]
    inv = Inventory(generated_at=utcnow(), sources=[r])
    record = json.loads(json.dumps(inv.to_dict()))["sources"][0]
    assert any("could not be read" in line for line in diagnose(record).reached)

    page = html_report.render(inv)
    assert "Calls the code scan could not read (1)" in page and "app.py:4" in page
    comp = next(c for c in cbom.build(inv)["components"] if c.get("bom-ref") == a.id)
    assert {"name": "keycensus:confidence", "value": "medium"} in comp["properties"]
    assert comp["evidence"]["occurrences"][0]["additionalContext"] == "hashlib.new (python), followed through ALG"
    assert "app.py" in collect_paths(inv, None)


def test_patterns_mode_is_the_old_line_matching():
    text = 'msg = "hashlib.md5("\nh = hashlib.sha1(b"x")\n'
    assert {(h.line, _label(h)) for h in scan_api(text, "python", "f", False, analysis="patterns")} == {
        (1, "MD5"),
        (2, "SHA-1"),
    }


# ----------------------------------------------------------------- accuracy
def test_accuracy_on_the_labelled_corpus():
    now = code_accuracy.measure("aware")
    expected = sum(len(s.expected) for s in now.values())
    found = sum(len(s.found) for s in now.values())
    tp = sum(s.tp for s in now.values())
    assert tp / found >= 0.95 and tp / expected >= 0.85
    for lang, s in now.items():
        assert s.unresolved_expected <= s.unresolved_found, lang


def test_published_accuracy_table_is_current():
    doc = (ROOT / "docs" / "CODE-ANALYSIS.md").read_text()
    m = re.search(r"<!-- accuracy:start -->\n(.*?)\n<!-- accuracy:end -->", doc, re.S)
    assert m, "docs/CODE-ANALYSIS.md lost its accuracy markers"
    assert m.group(1).strip() == code_accuracy.table().strip(), (
        "the corpus or the analysis changed: paste the output of `python tests/code_accuracy.py` into "
        "docs/CODE-ANALYSIS.md"
    )
