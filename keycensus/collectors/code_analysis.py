"""Language-aware reading of source code for the `code` collector.

The collector's patterns match the standard crypto APIs of each language. This module decides what those
patterns see, so that they match code and only code:

    strings and comments   Each language is split into code, string literals and comments. Comments are blanked
                           and a pattern that starts inside a string literal does not count, so `log("hashlib.sha1(")`
                           or a docstring that shows an example call is not a finding.
    constants              String and integer constants are followed: `Cipher.getInstance(ALG)` with
                           `static final String ALG = "DES/ECB/PKCS5Padding"` is read as the literal. Constants are
                           found in the same file, as `Class.NAME` (Java, Kotlin, C#), `module.NAME` (Python) and
                           `package.NAME` (Go) anywhere in the repository, and by bare name when one file defines it
                           (an import). A name given two values, or assigned anything but a literal, is not followed.
    wrappers               A function that passes one of its parameters to a crypto API is a wrapper: each call to it
                           with a literal or a constant is read as that API call, at the caller's line. One level deep,
                           and only for a function name defined once in the repository.
    unresolved calls       An algorithm-by-name API whose argument is still a variable after all that (read from a
                           config file, built at run time) is listed with the source's coverage, so the inventory says
                           what it could not read instead of passing over it.

Each result carries a confidence: `high` when the algorithm is written at the call, `medium` when it was
followed through a constant or a wrapper. This is a lexer and a few rules per language, not a compiler: it does
not follow values across assignments between variables, through collections, or through reflection.
"""

from __future__ import annotations

import ast
import bisect
import re
from collections.abc import Callable, Iterable
from dataclasses import dataclass, field

# ----------------------------------------------------------------- lexing
_DQ = r'"(?:\\.|[^"\\\n])*"'
_SQ = r"'(?:\\.|[^'\\\n])*'"
_LINE = r"//[^\n]*"
_BLOCK = r"/\*[\s\S]*?(?:\*/|\Z)"
_STRINGS = {
    "python": [r"(?<!\w)[rRbBuUfF]{0,2}(?:\"\"\"[\s\S]*?(?:\"\"\"|\Z)|'''[\s\S]*?(?:'''|\Z)|" + _DQ + "|" + _SQ + ")"],
    "java": [r'"""[\s\S]*?(?:"""|\Z)', _DQ, _SQ],
    "csharp": [r'"""[\s\S]*?(?:"""|\Z)', r'\$?@"(?:""|[^"])*"', r'@\$?"(?:""|[^"])*"', r"\$?" + _DQ, _SQ],
    "go": [r"`[^`]*`", _DQ, _SQ],
    "javascript": [r"`(?:\\[\s\S]|[^`\\])*`", _DQ, _SQ],
    "c": [_DQ, _SQ],
}
_COMMENTS = {"python": [r"#[^\n]*"]}


def _lexer(lang: str) -> re.Pattern:
    comments = _COMMENTS.get(lang, [_LINE, _BLOCK])
    return re.compile("(?P<c>" + "|".join(comments) + ")|(?P<s>" + "|".join(_STRINGS[lang]) + ")")


_LEXERS = {lang: _lexer(lang) for lang in _STRINGS}


def tokens(text: str, lang: str, base: int = 0) -> list[tuple[int, int, str]]:
    """(start, end, 'c' or 's') for every comment and string literal, in order. The expressions inside a Python
    f-string or a JavaScript template literal are code, and are left out of the string."""
    out: list[tuple[int, int, str]] = []
    for m in _LEXERS[lang].finditer(text):
        a, b = m.start(), m.end()
        if m.group("c") is not None:
            out.append((base + a, base + b, "c"))
            continue
        lit = m.group(0)
        holes = _holes(lit, lang)
        last = a
        for ha, hb in holes:
            out.append((base + last, base + a + ha, "s"))
            out += tokens(text[a + ha : a + hb], lang, base + a + ha)
            last = a + hb
        out.append((base + last, base + b, "s"))
    return out


_FPREFIX = re.compile(r"[rRbBuU]?[fF][rRbBuU]?['\"]")


def _holes(lit: str, lang: str) -> list[tuple[int, int]]:
    """Offsets of the code inside an f-string ({...}) or a template literal (${...})."""
    if lang == "python":
        if not _FPREFIX.match(lit):
            return []
        opener = "{"
    elif lang == "javascript" and lit.startswith("`") and "${" in lit:
        opener = "${"
    else:
        return []
    holes, j = [], 0
    while True:
        j = lit.find(opener, j)
        if j < 0:
            return holes
        if opener == "{" and lit.startswith("{{", j):
            j += 2
            continue
        start = j + len(opener)
        depth, k = 1, start
        while k < len(lit) and depth:
            depth += {"{": 1, "}": -1}.get(lit[k], 0)
            k += 1
        if depth:
            return holes
        holes.append((start, k - 1))
        j = k


def _blank(s: str) -> str:
    return re.sub(r"[^\n]", " ", s)


def blanked(text: str, toks: list[tuple[int, int, str]], strings: bool) -> str:
    """The text with comments (and, if asked, string literals) turned into spaces; offsets and lines unchanged."""
    out, last = [], 0
    for a, b, kind in toks:
        out.append(text[last:a])
        out.append(_blank(text[a:b]) if kind == "c" or strings else text[a:b])
        last = b
    out.append(text[last:])
    return "".join(out)


# ----------------------------------------------------------------- functions
@dataclass
class Function:
    name: str
    params: list[str]
    start: int  # character offsets of the body in the original text
    end: int
    line: int
    defaults: dict[int, str] = field(default_factory=dict)  # parameter index -> default value, as a literal


_KEYWORDS = {"if", "for", "while", "switch", "catch", "synchronized", "using", "lock", "foreach", "fixed", "return",
             "new", "else", "do", "try", "sizeof", "when", "elif", "with", "match", "func", "function", "typeof",
             "defined", "await", "yield", "throw", "case", "assert"}  # fmt: skip
_SIG = {
    "java": [r"(?<![\w.])(\w+)\s*\(([^()]*)\)\s*(?:throws\s+[\w.,\s]+)?\{",
             r"\bfun\s+(?:<[^>]*>\s*)?(\w+)\s*\(([^()]*)\)[^{=\n]*\{",
             r"\bdef\s+(\w+)\s*\(([^()]*)\)[^{=\n]*=?\s*\{"],
    "csharp": [r"(?<![\w.])(\w+)\s*\(([^()]*)\)\s*(?:where\s+[^{]+)?\{"],
    "c": [r"(?<![\w.])(\w+)\s*\(([^()]*)\)\s*\{"],
    "go": [r"\bfunc\s+(?:\([^)]*\)\s*)?(\w+)\s*(?:\[[^\]]*\]\s*)?\(([^()]*)\)[^{\n]*\{"],
    "javascript": [r"\bfunction\s*\*?\s*(\w+)\s*\(([^()]*)\)[^{\n]*\{",
                   r"\b(?:const|let|var)\s+(\w+)\s*=\s*(?:async\s+)?function\s*\*?\s*\(([^()]*)\)[^{\n]*\{",
                   r"\b(?:const|let|var)\s+(\w+)\s*(?::[^=\n]+)?=\s*(?:async\s+)?\(([^()]*)\)\s*(?::\s*[^=\n]+)?=>",
                   r"(?m)^[ \t]*(?:(?:public|private|protected|static|async|override|readonly)\s+)*(\w+)\s*\(([^()]*)\)"
                   r"\s*(?::\s*[^{;\n]+)?\{"],
}  # fmt: skip
_SIG_RX = {k: [re.compile(p) for p in v] for k, v in _SIG.items()}


def _split_top(s: str) -> list[str]:
    """Split on commas outside brackets and quotes."""
    parts, depth, cur, quote = [], 0, [], None
    for ch in s:
        if quote:
            cur.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "\"'`":
            quote = ch
        elif ch in "([{<":
            depth += 1
        elif ch in ")]}>":
            depth -= 1
        elif ch == "," and depth <= 0:
            parts.append("".join(cur))
            cur = []
            continue
        cur.append(ch)
    if cur or parts:
        parts.append("".join(cur))
    return [p.strip() for p in parts]


def _defaults(raw: str) -> dict[int, str]:
    out = {}
    for n, p in enumerate(_split_top(raw) if raw.strip() else []):
        if "=" in p and _literal(p.split("=", 1)[1]) is not None:
            out[n] = p.split("=", 1)[1].strip()
    return out


def _param_names(lang: str, raw: str) -> list[str]:
    names: list[str] = []
    parts = _split_top(raw) if raw.strip() else []
    if lang == "go":
        # "a, b string, c int": a part with one word takes the type of the next part that has one
        for p in parts:
            words = p.split()
            names.append(words[0] if words else "")
        return names
    for p in parts:
        p = p.split("=", 1)[0].strip()
        if lang == "javascript" or ":" in p:  # TypeScript, Kotlin and Scala put the type after a colon
            p = p.split(":", 1)[0].strip()
            p = p.lstrip(".").replace("?", "")
            words = re.findall(r"[A-Za-z_$][\w$]*", p)
            names.append(words[-1] if words else "")
            continue
        p = re.sub(r"@\w+(?:\([^)]*\))?", " ", p)
        words = re.findall(r"[A-Za-z_]\w*", p)
        names.append(words[-1] if words else "")
    return names


def _brace_end(blank: str, open_at: int) -> int:
    depth = 0
    for j in range(open_at, len(blank)):
        c = blank[j]
        if c == "{":
            depth += 1
        elif c == "}":
            depth -= 1
            if depth == 0:
                return j + 1
    return len(blank)


def functions(text: str, lang: str, blank: str) -> list[Function]:
    """Functions and methods with their parameter names and the span of their bodies."""
    if lang == "python":
        return python_info(text, "")[0]
    out: list[Function] = []
    seen: set[int] = set()
    for rx in _SIG_RX.get(lang, []):
        for m in rx.finditer(blank):
            name = m.group(1)
            after_new = re.search(r"\bnew\s+$", blank[max(0, m.start(1) - 8) : m.start(1)])
            if name in _KEYWORDS or m.start(1) in seen or after_new:
                continue
            seen.add(m.start(1))
            brace = blank.find("{", m.end(2), m.end() + 1)
            if brace == -1:  # an arrow function without braces: the rest of the statement
                semi = re.search(r"[;\n]", blank[m.end() :])
                end = m.end() + (semi.start() if semi else len(blank) - m.end())
            else:
                end = _brace_end(blank, brace)
            params = _param_names(lang, m.group(2))
            out.append(Function(name, params, m.start(), end, blank.count("\n", 0, m.start()) + 1,
                                _defaults(text[m.start(2) : m.end(2)])))  # fmt: skip
    return out


def _line_offsets(text: str) -> list[int]:
    offs = [0]
    for m in re.finditer("\n", text):
        offs.append(m.end())
    return offs


def _py_tree(text: str) -> ast.AST | None:
    try:
        return ast.parse(text)
    except (SyntaxError, ValueError, MemoryError, RecursionError):
        return None


# ----------------------------------------------------------------- constants
_VAL = r"(?P<v>\"(?:\\.|[^\"\\\n])*\"|'(?:\\.|[^'\\\n])*'|`[^`$\n]*`|\d{1,6})"
_CONST = {
    "java": [r"(?:\b(?:private|public|protected|static|final|const|internal)\s+)*"
             r"\b(?:String|int|Integer|long|short|var|val)\s+(\w+)\s*(?::\s*\w+\??\s*)?=\s*" + _VAL + r"\s*;?\s*$"],
    "csharp": [r"(?:\b(?:private|public|protected|internal|static|readonly|const)\s+)*"
               r"\b(?:string|String|int|var)\s+(\w+)\s*=\s*" + _VAL + r"\s*;\s*$"],
    "go": [r"^\s*(?:const\s+|var\s+)?(\w+)(?:\s+(?:string|int))?\s*(?::=|=)\s*" + _VAL + r"\s*$"],
    "javascript": [r"\b(?:const|let|var)\s+(\w+)\s*(?::\s*\w+)?\s*=\s*" + _VAL + r"\s*;?\s*$",
                   r"^\s*(?:(?:public|private|protected|static|readonly)\s+)+(\w+)\s*(?::\s*\w+)?\s*=\s*" + _VAL
                   + r"\s*;?\s*$"],
    "c": [r"^\s*#\s*define\s+(\w+)\s+" + _VAL + r"\s*$",
          r"(?:\b(?:static|const|unsigned)\s+)*\b(?:char|int|size_t|long)\s*\*?\s*(?:const\s+)?(\w+)(?:\[\d*\])?\s*=\s*"
          + _VAL + r"\s*;\s*$"],
}  # fmt: skip
_CONST_RX = {k: [re.compile(p, re.M) for p in v] for k, v in _CONST.items()}
_ASSIGN = re.compile(r"(?<![\w.$])([A-Za-z_]\w*)\s*(?:[-+*/|&]|\?\?)?(?::=|=)(?!=)\s*([^;\n]*)")
_CONTAINER = {"java": r"\b(?:class|object|interface|enum|record)\s+(\w+)",
              "csharp": r"\b(?:class|struct|interface|record)\s+(\w+)",
              "go": r"(?m)^\s*package\s+(\w+)"}  # fmt: skip


def _literal(raw: str) -> str | int | None:
    raw = raw.strip().rstrip(";").strip()
    if re.fullmatch(r"\d{1,6}", raw):
        return int(raw)
    if len(raw) >= 2 and raw[0] == raw[-1] and raw[0] in "\"'`" and "\\" not in raw[1:-1] and len(raw) <= 82 \
            and raw[1:-1].isprintable():  # fmt: skip
        return raw[1:-1]
    return None


@dataclass
class Constants:
    """name -> values seen. A name with one value is followed; with two or more, or a non-literal assignment, not."""

    local: dict[str, set] = field(default_factory=dict)
    dirty: set[str] = field(default_factory=set)
    qualified: dict[str, set] = field(default_factory=dict)  # Class.NAME, module.NAME, package.NAME

    def add(self, name: str, value: str | int, qualifier: str | None = None) -> None:
        self.local.setdefault(name, set()).add(value)
        if qualifier:
            self.qualified.setdefault(f"{qualifier}.{name}", set()).add(value)

    def get(self, name: str) -> str | int | None:
        vals = self.local.get(name)
        if name in self.dirty or not vals or len(vals) != 1:
            return None
        return next(iter(vals))


def constants(text: str, lang: str, code: str, module: str) -> Constants:
    """String and integer constants in one file. `code` is the text with comments blanked, strings kept."""
    if lang == "python":
        return python_info(text, module)[1]
    c = Constants()
    rx = _CONTAINER.get(lang)
    owners = [(m.start(), m.group(1)) for m in re.finditer(rx, code)] if rx else []
    for crx in _CONST_RX.get(lang, []):
        for m in crx.finditer(code):
            v = _literal(m.group("v"))
            if v is not None:
                # the class (or Go package) declared last before the constant owns it
                qualifier = next((name for pos, name in reversed(owners) if pos < m.start()), owners[0][1] if owners
                                 else None)  # fmt: skip
                c.add(m.group(1), v, qualifier)
    for m in _ASSIGN.finditer(code):
        name = m.group(1)
        if name in c.local and _literal(m.group(2)) is None:
            c.dirty.add(name)
    return c


def python_info(text: str, module: str) -> tuple[list[Function], Constants]:
    """Functions and constants of a Python file, from one parse and one walk of its syntax tree."""
    funcs: list[Function] = []
    c = Constants()
    tree = _py_tree(text)
    if tree is None:
        return funcs, c
    offs = _line_offsets(text)

    def literal(node: ast.AST | None) -> str | int | None:
        if isinstance(node, ast.Constant) and isinstance(node.value, (str, int)) and not isinstance(node.value, bool):
            # an algorithm name is short and on one line; a long or multi-line string is text, not a setting
            if isinstance(node.value, str) and (len(node.value) > 80 or not node.value.isprintable()):
                return None
            return node.value
        return None

    def names(t: ast.AST | None) -> Iterable[str]:
        return (n.id for n in ast.walk(t) if isinstance(n, ast.Name)) if t is not None else ()

    def statements(body: list[ast.stmt], cls: str | None) -> Iterable[tuple[ast.stmt, str | None]]:
        # statements only: assignments and definitions never sit inside an expression (bar :=, ignored)
        for node in body:
            yield node, cls
            inner = node.name if isinstance(node, ast.ClassDef) else None
            for name in ("body", "orelse", "finalbody"):
                yield from statements(getattr(node, name, None) or [], inner)
            for h in getattr(node, "handlers", None) or []:
                yield from statements(h.body, None)
            for case in getattr(node, "cases", None) or []:
                yield from statements(case.body, None)

    for node, cls in statements(tree.body, None):
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            a = node.args
            positional = a.posonlyargs + a.args
            pairs = [(x, None) for x in positional[: len(positional) - len(a.defaults)]]
            pairs += list(zip(positional[len(positional) - len(a.defaults) :], a.defaults, strict=True))
            pairs += list(zip(a.kwonlyargs, a.kw_defaults, strict=True))
            if pairs and pairs[0][0].arg in ("self", "cls"):
                pairs = pairs[1:]
            params = [x.arg for x, _ in pairs]
            defaults = {n: '"' + v + '"' if isinstance(v, str) else str(v) for n, (_, d) in enumerate(pairs)
                        if (v := literal(d)) is not None and '"' not in str(v)}  # fmt: skip
            end_line = getattr(node, "end_lineno", None) or node.lineno
            end = offs[end_line] if end_line < len(offs) else len(text)
            funcs.append(Function(node.name, params, offs[node.lineno - 1], end, node.lineno, defaults))
        elif isinstance(node, (ast.Assign, ast.AnnAssign)):
            targets = node.targets if isinstance(node, ast.Assign) else [node.target]
            v = literal(node.value)
            for t in targets:
                if isinstance(t, ast.Name) and v is not None:
                    c.add(t.id, v, cls or module)
                elif node.value is not None and v is None:
                    c.dirty.update(names(t))
        elif isinstance(node, (ast.AugAssign, ast.For, ast.AsyncFor)):
            c.dirty.update(names(node.target))
        elif isinstance(node, (ast.With, ast.AsyncWith)):
            for item in node.items:
                c.dirty.update(names(item.optional_vars))
    return funcs, c


# ----------------------------------------------------------------- the view the patterns read
_ARG_ID = re.compile(r"(?P<pre>(?:[(,:]|(?<![=!<>+\-*/%&|^])=(?!=))\s*)"
                     r"(?P<id>(?:this\.|self\.)?[A-Za-z_]\w*(?:\.[A-Za-z_]\w*)*)(?=\s*[,)}\]\n])")  # fmt: skip
_NOT_NAMES = {"null", "nullptr", "NULL", "None", "nil", "undefined", "true", "false", "True", "False", "this", "self"}
PARAM = "KCPARAM"


@dataclass
class View:
    """What the patterns read: the file with comments blanked and constants written in, line by line."""

    text: str
    lines: list[str]
    starts: list[int]  # offset of each line in the view
    strings: list[tuple[int, int]]  # string literals, including values written in for constants
    resolved: list[tuple[int, int, str]]  # (start, end, how): "constant NAME" or "param N"

    def in_string(self, pos: int) -> bool:
        i = bisect.bisect_right(self.strings, (pos, 1 << 60)) - 1
        return i >= 0 and self.strings[i][0] <= pos < self.strings[i][1]

    def line_of(self, pos: int) -> int:
        return bisect.bisect_right(self.starts, pos) - 1

    def overlaps(self, a: int, b: int) -> list[str]:
        return [how for s, e, how in self.resolved if s < b and e > a]


Resolver = Callable[[str, int], "tuple[str | int, str] | None"]


def build_view(text: str, toks: list[tuple[int, int, str]], resolve: Resolver | None) -> View:
    out: list[str] = []
    strings: list[tuple[int, int]] = []
    resolved: list[tuple[int, int, str]] = []
    pos = 0

    def emit(s: str) -> None:
        nonlocal pos
        out.append(s)
        pos += len(s)

    def code(seg: str, base: int) -> None:
        last = 0
        if resolve is not None:
            for m in _ARG_ID.finditer(seg):
                ident = m.group("id")
                if ident in _NOT_NAMES:
                    continue
                r = resolve(ident, base + m.start("id"))
                if r is None:
                    continue
                value, how = r
                rep = str(value) if isinstance(value, int) else '"' + str(value).replace('"', '\\"') + '"'
                emit(seg[last : m.start("id")])
                if not isinstance(value, int):
                    strings.append((pos, pos + len(rep)))
                resolved.append((pos, pos + len(rep), how))
                emit(rep)
                last = m.end("id")
        emit(seg[last:])

    last = 0
    for a, b, kind in toks:
        code(text[last:a], last)
        if kind == "c":
            emit(_blank(text[a:b]))
        else:
            strings.append((pos, pos + (b - a)))
            emit(text[a:b])
        last = b
    code(text[last:], last)
    view = "".join(out)
    lines = view.split("\n")
    starts, acc = [], 0
    for ln in lines:
        starts.append(acc)
        acc += len(ln) + 1
    return View(view, lines, starts, sorted(strings), resolved)


# ----------------------------------------------------------------- calls to a wrapper
def call_args(view: View, line: int, col: int, max_lines: int = 12) -> list[str] | None:
    """The arguments of the call whose '(' is at (line, col) in the view, split at top-level commas."""
    text = "\n".join(view.lines[line : line + max_lines])
    depth, quote = 0, None
    for j in range(col, len(text)):
        ch = text[j]
        if quote:
            if ch == "\\":
                continue
            if ch == quote:
                quote = None
            continue
        if ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                return _split_top(text[col + 1 : j])
    return None


UNRESOLVED = {
    "java": r"\b(Cipher|MessageDigest|KeyPairGenerator|KeyGenerator|Signature|KeyAgreement|KEM)\.getInstance\(\s*",
    "python": r"\bhashlib\.new\(\s*",
    "javascript": r"\b(createHash|createCipheriv|createDecipheriv|generateKeyPair(?:Sync)?)\(\s*",
    "csharp": r"\b(HashAlgorithm|SymmetricAlgorithm)\.Create\(\s*",
    "c": r"\b(EVP_get_digestbyname|EVP_get_cipherbyname)\(\s*|\b(EVP_MD_fetch|EVP_CIPHER_fetch)\(\s*[^,()]+,\s*",
}
# the argument: a name, with subscripts and at most one call with simple arguments (os.getenv("ALG", "x"))
_UNRESOLVED_RX = {k: re.compile("(?:" + v + r")(?P<arg>[A-Za-z_][\w.]*(?:\[[^\]\n]*\])*"
                                r"(?:\((?:[^()\n]|\([^()\n]*\))*\)(?:\.\w+|\[[^\]\n]*\])*)?)\s*[,)]")
                  for k, v in UNRESOLVED.items()}  # fmt: skip


def unresolved_calls(view: View, lang: str) -> list[tuple[int, str, str]]:
    """(line index, API, argument) for algorithm-by-name calls whose argument is still not a literal."""
    rx = _UNRESOLVED_RX.get(lang)
    out = []
    if rx is None:
        return out
    for i, ln in enumerate(view.lines):
        for m in rx.finditer(ln):
            if view.in_string(view.starts[i] + m.start()) or m.group("arg") in _NOT_NAMES:
                continue
            api = next((g for g in m.groups()[:-1] if g), "") or m.group(0).split("(")[0].strip()
            out.append((i, api, m.group("arg")))
    return out


# ---------------------------------------------------------------- where an unresolved algorithm comes from
# Reading configuration at run time: environment variables, configuration files and framework settings. An
# algorithm read this way changes with a configuration change; one written in code needs a code change.
_ANY_CONFIG = r"\b(?:cfg|conf|config|configuration|settings|options|opts|app_?settings|properties|props)(?:\.\w+|\[)"
CONFIG = {
    "python": [
        r"\bos\.environ\b",
        r"\b(?:os\.)?getenv\(",
        r"\benviron(?:\.get\(|\[)",
        r"\bdecouple\.config\(",
        r"\benv\(\s*[\"']",
        _ANY_CONFIG,
    ],
    "java": [
        r"\bSystem\.(?:getenv|getProperty)\(",
        r"\b(?:env|environment)\.(?:getProperty|getRequiredProperty)\(",
        r"@Value\(\s*\"\$\{",
        r"\.getProperty\(",
        r"\.getString\(\s*\"",
        _ANY_CONFIG,
    ],
    "javascript": [r"\bprocess\.env\b", r"\bimport\.meta\.env\b", r"\bconfig\.get\(", r"\bnconf\.get\(", _ANY_CONFIG],
    "csharp": [
        r"\bEnvironment\.GetEnvironmentVariable\(",
        r"\b_?[Cc]onfig(?:uration)?\[",
        r"\.GetValue<",
        r"\.GetSection\(",
        r"\bConfigurationManager\.AppSettings\b",
        r"\b_?[Oo]ptions\.(?:Value|CurrentValue)\.",
        _ANY_CONFIG,
    ],
    "c": [r"\b(?:secure_)?getenv\(", r"\b(?:NCONF|CONF)_get_string\(", r"\bconfig_(?:get|lookup)\w*\(", _ANY_CONFIG],
    "go": [r"\bos\.(?:Getenv|LookupEnv)\(", r"\bviper\.Get\w*\(", r"\bflag\.\w+\(", _ANY_CONFIG],
}
_CONFIG_RX = {k: re.compile("|".join(v), re.I if k == "csharp" else 0) for k, v in CONFIG.items()}
_ANNOTATED = re.compile(r'@Value\(\s*"\$\{[^}]*\}"\s*\)\s*(?:(?:private|public|protected|final|static)\s+)*'
                        r"[\w<>\[\],.? ]+?\s+(\w+)\b")  # fmt: skip


def reads_config(expr: str, lang: str) -> bool:
    """Whether this expression reads configuration at run time."""
    rx = _CONFIG_RX.get(lang)
    return bool(rx and rx.search(expr))


def assignments(text: str, name: str) -> list[str]:
    """The right-hand sides assigned to `name` (or self.name / this.name) in this text, and for a Java field or
    parameter with Spring's @Value, the annotation."""
    out = [m.group(0) for m in _ANNOTATED.finditer(text) if m.group(1) == name]
    rx = re.compile(r"(?<![\w.])(?:(?:self|this)\.)?" + re.escape(name)
                    + r"\s*(?::=|(?<![=!<>])=(?!=))\s*([^;\n]+)")  # fmt: skip
    out += [m.group(1).strip() for m in rx.finditer(text)]
    return out
