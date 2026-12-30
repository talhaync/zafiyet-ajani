"""
title: Zafiyet On Tarama
author: Talha Yuncu
version: 0.6.4
description: Adds line numbers and a pattern-based pre-scan report to the code in the user's message, before the knowledge base search and the model see it.
"""
# One file on purpose: Open WebUI needs the whole filter in a single function file.
# The pre-scan comes first, the Open WebUI Filter class is at the end.

import ast
import re
import sys
from dataclasses import dataclass
from pathlib import Path


@dataclass
class Finding:
    line: int
    kind: str      # "input": external data enters here, "check": look closely, "safe": traced and protected
    message: str
    confirmed: bool = False   # value tracking saw outside data reach this line without protection


# ---------------------------------------------------------------
# Language detection
# ---------------------------------------------------------------
LANG_BY_EXT = {
    ".c": "c", ".h": "c", ".cpp": "c", ".cc": "c", ".hpp": "c",
    ".py": "python", ".php": "php", ".java": "java",
    ".js": "js", ".mjs": "js", ".ts": "js",
}


def detect_language(code: str, file_name: str = "") -> str:
    ext = Path(file_name).suffix.lower()
    if ext in LANG_BY_EXT:
        return LANG_BY_EXT[ext]
    if "<?php" in code:
        return "php"
    if re.search(r"#include\s*[<\"]", code):
        return "c"
    # Java before Python: "import java.io.*;" would also look like a Python import.
    if (re.search(r"\b(public|private|protected)\s+(final\s+|abstract\s+)?(class|interface|static)\b", code)
            or re.search(r"^\s*import\s+[\w.]+(\.\*)?\s*;", code, re.M)):
        return "java"
    # Python imports have no ";" and no quotes (JavaScript "import x from 'y'" has quotes).
    if re.search(r"^\s*(def \w+\s*\(|import [\w.]+(\s+as\s+\w+)?\s*$|from [\w.]+ import )", code, re.M):
        return "python"
    if re.search(r"\brequire\(|\bconst \w+\s*=|\blet \w+\s*=|=>|^\s*import .+ from ['\"]|"
                 r"\b(app|router)\.(use|get|post|put|delete|patch|enable)\s*\(|\bmodule\.exports\b|"
                 r"^\s*export\s+(default\s+|async\s+)?(function|class|const)\b", code, re.M):
        return "js"
    return "unknown"


# ---------------------------------------------------------------
# Small helpers
# ---------------------------------------------------------------
def is_comment(line: str) -> bool:
    s = line.strip()
    return s.startswith(("//", "#", "/*", "*")) and not s.startswith("#include")


def call_args(text: str, open_paren: int) -> list[str]:
    """Splits the arguments of a call: f(a, g(b, c), "x,y") -> ['a', 'g(b, c)', '"x,y"']"""
    args, cur, depth, quote = [], "", 0, None
    i = open_paren
    while i < len(text):
        ch = text[i]
        if quote:
            cur += ch
            if ch == "\\" and i + 1 < len(text):
                cur += text[i + 1]
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
            cur += ch
        elif ch == "(":
            depth += 1
            if depth > 1:
                cur += ch
        elif ch == ")":
            depth -= 1
            if depth == 0:
                args.append(cur.strip())
                return args
            cur += ch
        elif ch == "," and depth == 1:
            args.append(cur.strip())
            cur = ""
        else:
            cur += ch
        i += 1
    if cur.strip():
        args.append(cur.strip())
    return args


def is_string_literal(arg: str) -> bool:
    return arg.startswith(('"', "'", 'L"', 'u8"'))


# ---------------------------------------------------------------
# C / C++ rules
# ---------------------------------------------------------------
C_INPUTS = [
    (r"\bargv\s*\[", "command-line argument (argv)"),
    (r"\bfgets\s*\(", "fgets reads external input"),
    (r"\bscanf\s*\(", "scanf reads external input"),
    (r"\bgets\s*\(", "gets reads external input"),
    (r"\bfread\s*\(", "fread reads data from a file or stream"),
    (r"\b(recv|recvfrom|read)\s*\(", "data read from a socket or file descriptor"),
    (r"\bgetenv\s*\(", "environment variable"),
]

C_UNBOUNDED = r"\b(strcpy|strcat|gets|sprintf|vsprintf|stpcpy|wcscpy|wcscat)\s*\("

# function name -> index of its format argument
C_FORMAT_FUNCS = {
    "printf": 0, "vprintf": 0, "fprintf": 1, "vfprintf": 1, "dprintf": 1,
    "sprintf": 1, "vsprintf": 1, "snprintf": 2, "vsnprintf": 2, "syslog": 1,
}

C_CONTROL_WORDS = {"if", "while", "for", "switch", "return", "sizeof", "else"}


def scan_c(lines: list[str]) -> list[Finding]:
    out: list[Finding] = []

    # --- line-by-line rules ---
    for no, line in enumerate(lines, start=1):
        if is_comment(line):
            continue
        for pattern, msg in C_INPUTS:
            if re.search(pattern, line):
                out.append(Finding(no, "input", msg))

        m = re.search(C_UNBOUNDED, line)
        if m:
            args = call_args(line, m.end() - 1) if m.group(1) in ("sprintf", "vsprintf") else []
            fmt = args[1].strip() if len(args) > 1 else ""
            if fmt and is_string_literal(fmt) and not re.search(r"%[-+ #0-9.*]*(l|ls|hh|h|ll|z|j|t)?[s\[]", fmt):
                out.append(Finding(no, "check",
                    f"{m.group(1)} writes only numbers or single characters here ({fmt}) -> is the destination "
                    f"big enough for them? (possible buffer overflow)"))
            else:
                out.append(Finding(no, "check",
                    f"{m.group(1)} copies without a length limit -> is the destination big enough? (possible buffer overflow)"))

        if re.search(r'\bscanf\s*\(\s*"[^"]*%s', line):
            out.append(Finding(no, "check", "scanf with %s has no length limit (possible buffer overflow)"))

        for call in re.finditer(r"\b(\w+)\s*\(", line):
            name = call.group(1)
            if name in C_FORMAT_FUNCS:
                args = call_args(line, call.end() - 1)
                idx = C_FORMAT_FUNCS[name]
                if len(args) > idx and args[idx] and not is_string_literal(args[idx]):
                    out.append(Finding(no, "check",
                        f"the format argument of {name} is a variable ({args[idx]}), not a string literal "
                        f"-> can it contain user data? (possible format string vulnerability)"))

        if re.search(r"\*\s*(\(\s*\w+\s*\)\s*)?sizeof\b|\bsizeof\s*\([^)]*\)\s*\*", line):
            msg = "a size is computed by multiplication -> can it overflow? (possible integer overflow)"
            target = re.match(r"\s*(?:[\w\s\*]+\s)?\**(\w+)\s*=[^=]", line)
            if target:
                var = target.group(1)
                for later_no in range(no + 1, min(no + 15, len(lines)) + 1):
                    if re.search(rf"\b(malloc|calloc|realloc|alloca)\s*\([^;]*\b{var}\b", lines[later_no - 1]):
                        msg += f"; {var} is used to allocate memory on line {later_no}"
                        break
            out.append(Finding(no, "check", msg))
        elif re.search(r"\b(malloc|calloc|realloc|alloca)\s*\([^;]*[\*\+]", line):
            out.append(Finding(no, "check",
                "allocation size uses arithmetic -> can it overflow? (possible integer overflow)"))

    out.extend(scan_c_more(lines))
    out.extend(scan_c_extra(lines))
    out.extend(scan_c_literal_args(lines))
    return out


def scan_c_literal_args(lines: list[str]) -> list[Finding]:
    """A string literal (read-only memory) passed to a parameter that the called function writes into:
    usually the arguments are in the wrong order (e.g. decode(dest, src) called as decode(src, dest))."""
    out: list[Finding] = []
    code = [c_code_part(l) for l in lines]
    sigs = {}                                      # name -> (definition line, [(param name, writable pointer)])
    for no, line in enumerate(code, start=1):
        m = re.match(r"^\s*[\w\s\*]*?\b(\w+)\s*\(([^;{()]*)\)\s*\{?\s*$", line)
        if m and m.group(1) not in C_CONTROL_WORDS and not re.match(r"\s*(return|else)\b", line):
            params = []
            for p in m.group(2).split(","):
                names = re.findall(r"\w+", p)
                if names and names != ["void"]:
                    params.append((names[-1], "*" in p and "const" not in p))
            sigs[m.group(1)] = (no, params)
    if not sigs:
        return out
    bodies = c_functions(lines)
    written = set()                                # (function, parameter) pairs written through
    for no, (fname, params) in bodies.items():
        line = code[no - 1]
        for pname in params:
            if re.search(rf"\*\s*\(?\s*{pname}\b[^=;]*?\)?\s*=(?!=)|\b{pname}\s*\[[^\]]*\]\s*=(?!=)|"
                         rf"\b(strcpy|strncpy|strcat|strncat|memcpy|memmove|memset|sprintf|snprintf|fgets|gets)"
                         rf"\s*\(\s*{pname}\b", line):
                written.add((fname, pname))
    literal_ptrs = set(re.findall(r"\bchar\s*\*\s*(\w+)\s*=\s*\"", "\n".join(lines)))
    for no, raw in enumerate(lines, start=1):
        if is_comment(raw):
            continue
        for call in re.finditer(r"\b(\w+)\s*\(", raw):
            fname = call.group(1)
            if fname not in sigs or sigs[fname][0] == no:
                continue
            args = call_args(raw, call.end() - 1)
            for (pname, writable), arg in zip(sigs[fname][1], args):
                a = arg.strip()
                if writable and (fname, pname) in written and (a in literal_ptrs or is_string_literal(a)):
                    out.append(Finding(no, "check",
                        f"the argument {a} points to a string literal (read-only memory), but {fname}() writes into its parameter "
                        f"'{pname}' -> are the arguments in the wrong order? (possible incorrect function arguments)"))
    return out


def c_functions(lines: list[str]) -> dict[int, tuple[str, list[str]]]:
    """line number -> (function name, parameter names) for lines inside a C function body."""
    result: dict[int, tuple[str, list[str]]] = {}
    current, params, depth = None, [], 0
    for no, line in enumerate(lines, start=1):
        if depth == 0:
            m = re.match(r"^\s*[\w\s\*]*?\b(\w+)\s*\(([^;{]*)\)\s*\{?\s*$", line)
            if m and m.group(1) not in C_CONTROL_WORDS:
                current = m.group(1)
                params = [re.findall(r"\w+", p)[-1] for p in m.group(2).split(",") if re.findall(r"\w+", p)]
        if current:
            result[no] = (current, params)
        depth += line.count("{") - line.count("}")
        if depth <= 0 and "}" in line:
            current, params, depth = None, [], 0
    return result


def c_code_part(line: str) -> str:
    """The line without string/char literals and comments."""
    line = re.sub(STRING_LITERAL, '""', line)
    line = re.sub(r"/\*.*?\*/", " ", line)
    return re.sub(r"//.*", "", line)


C_NULL_ON_ERROR = r"(malloc|calloc|realloc|strdup|strndup|fopen|fdopen|getenv|strchr|strrchr|strstr)"
C_PRIVILEGE_CALLS = r"(setuid|setgid|seteuid|setegid|setreuid|setregid|setresuid|setresgid|setgroups|initgroups|chroot)"


def scan_c_extra(lines: list[str]) -> list[Finding]:
    """Reachable assert, free of a moved pointer, wrong or missing return checks."""
    out: list[Finding] = []
    funcs = c_functions(lines)
    code = "\n".join(lines)
    reads_input = any(re.search(p, code) for p, _ in C_INPUTS)

    def body_before(no: int) -> list[tuple[int, str]]:
        """Earlier lines of the same function as line no (code part only)."""
        func = funcs.get(no)
        return [(n, c_code_part(lines[n - 1])) for n in range(1, no) if func and funcs.get(n) == func]

    null_vars: dict[str, int] = {}   # pointer variable -> line where it got a NULL-on-error result
    macros = {m.group(1): m.group(2).replace(" ", "") for m in re.finditer(r"(?m)^\s*#\s*define\s+(\w+)\s+\(?\s*(-?\s*\d+)\s*\)?\s*$", code)}
    for no, raw in enumerate(lines, start=1):
        if is_comment(raw) or raw.lstrip().startswith("#"):
            continue
        line = c_code_part(raw)
        func = funcs.get(no)
        params = func[1] if func else []

        # --- assert() reachable from input
        if reads_input and re.search(r"\bassert\s*\(", line):
            out.append(Finding(no, "check",
                "assert() stops the program when it fails -> can outside data make it fail? (possible reachable assertion)"))

        # --- free() of a pointer that was moved inside its block
        fm = re.search(r"\bfree\s*\(\s*(\w+)\s*\)", line)
        if fm:
            var = re.escape(fm.group(1))
            moved = None
            for n, text in body_before(no):
                if re.search(rf"\b{var}\s*(\+\+|--|\+=|-=)|(\+\+|--)\s*{var}\b|\b{var}\s*=\s*{var}\s*[+-]", text):
                    moved = n
                elif moved and re.search(rf"\b{var}\s*=(?!=)", text):
                    moved = None              # pointer reset to a new value
            if moved:
                out.append(Finding(no, "check",
                    f"{fm.group(1)} is moved on line {moved} and then freed -> free() needs the pointer that "
                    f"malloc returned (possible free of pointer not at start of buffer)"))

        # --- results checked the wrong way
        am = re.search(rf"\b(\w+)\s*=\s*(?:\([^()]*\)\s*)?{C_NULL_ON_ERROR}\s*\(", line)
        if am:
            null_vars[am.group(1)] = no
        resolved = re.sub(r"\b([A-Z_][A-Z0-9_]*)\b", lambda mm: macros.get(mm.group(1), mm.group(1)), line)
        wrong = re.search(rf"\b{C_NULL_ON_ERROR}\s*\([^;]*\)\s*(<=?\s*0\b|==\s*-1\b)", resolved)
        for var in null_vars:
            if re.search(rf"\b{re.escape(var)}\s*(<=?\s*0\b|[=!]=\s*-\d+\b)", resolved):
                wrong = True
        if wrong:
            out.append(Finding(no, "check",
                "a pointer result is compared with 0 or -1, but the function returns NULL on error "
                "(possible incorrect check of return value)"))
        if re.search(r"\b(strcmp|strncmp|strcasecmp|strncasecmp|memcmp)\s*\([^;]*\)\s*(==|!=)\s*-?1\b", line):
            out.append(Finding(no, "check",
                "a compare function result is tested against 1 or -1; only 0 / non-zero is reliable "
                "(possible incorrect check of return value)"))
        if re.search(r"\b(scanf|sscanf|fscanf)\s*\([^;]*\)\s*==\s*0\b", line):
            out.append(Finding(no, "check",
                "scanf result is compared with 0, so EOF (-1) is treated as success "
                "(possible incorrect check of return value)"))

        # --- allocation result used without a NULL check
        alloc = re.search(r"\b(\w+)\s*=\s*(?:\([^()]*\)\s*)?(malloc|calloc|realloc|strdup|strndup)\s*\(", line)
        if alloc and func:
            var, fname = re.escape(alloc.group(1)), alloc.group(2)
            body = [(n, c_code_part(lines[n - 1])) for n in sorted(funcs) if funcs[n] == func]
            checked = any(re.search(rf"\b{var}\s*[!=]=\s*NULL|NULL\s*[!=]=\s*{var}\b|!\s*{var}\b"
                                    rf"|(?:if|while)\s*\(\s*{var}\s*\)|\b{var}\s*&&", t) for _, t in body)
            if not checked:
                for n, t in body:
                    if n > no and re.search(rf"\b{var}\s*(\[|->)|\*\s*{var}\b(?!\s*=\s*(?:\([^()]*\)\s*)?\w*alloc)"
                                            rf"|\b(strcpy|strncpy|strcat|memcpy|memmove|memset|sprintf|snprintf|fgets|fread|strlen)\s*\(\s*{var}\b", t):
                        out.append(Finding(n, "check",
                            f"{alloc.group(1)} comes from {fname}() on line {no} and is used without a NULL check "
                            f"(possible NULL pointer dereference)"))
                        break

        # --- privilege changes whose result is ignored
        if re.match(rf"\s*{C_PRIVILEGE_CALLS}\s*\(", line):
            out.append(Finding(no, "check",
                "the result of this privilege call is ignored -> if it fails the program keeps running "
                "(possible unchecked return value)"))
    return out


# ---------------------------------------------------------------
# C / C++ rules added in 0.6.3: a small model of each function
# (blocks, constants, where outside data goes) and the rules built on it:
# divide by zero, uncontrolled recursion, allocation without a limit,
# NULL returned and used, file names from input, type punning,
# and free() tracking that follows pointer copies, swaps and early returns.
# ---------------------------------------------------------------
C_TYPE_WORDS = r"(?:unsigned|signed|long|short|int|char|float|double|size_t|ssize_t|const|volatile|u?int(?:8|16|32|64)_t|bool|_Bool)"
C_CAST = re.compile(rf"\(\s*(?:{C_TYPE_WORDS}\s*)+\**\s*\)")
C_EXIT = re.compile(r"\b(return|exit|_exit|abort|goto|break|continue|longjmp)\b")
C_DEF = re.compile(r"^\s*([\w\s\*]*?)\b(\w+)\s*\(([^;{]*)\)\s*(\{.*)?$")


class CFunc:
    def __init__(self, name, ret, params, start):
        self.name, self.ret, self.start, self.end = name, ret, start, start
        self.params = params            # [(name, type text)]
        self.body: list[int] = []       # line numbers inside the braces

    @property
    def pnames(self):
        return [p for p, _ in self.params]


class CModel:
    """What the C rules need to know about a file: functions, blocks, constants, outside data."""

    def __init__(self, lines: list[str]):
        self.lines = lines
        self.code = [c_code_part(l) if not l.lstrip().startswith("#") else "" for l in lines]
        self.text = "\n".join(lines)
        self.raw = _c_no_comments(self.text).split("\n")       # comments removed, strings kept
        self.macros = {}
        for m in re.finditer(r"(?m)^\s*#\s*define\s+(\w+)\s+([^\n]+)$", self.text):
            self.macros[m.group(1)] = re.sub(r"/\*.*?\*/|//.*", "", m.group(2)).strip()
        self.funcs: dict[str, CFunc] = {}
        self.func_of: dict[int, CFunc] = {}
        self._functions()
        self.blocks = self._blocks()            # (open line, close line, header text)
        self.reads_input = any(re.search(p, self.text) for p, _ in C_INPUTS)
        self.taint: dict[str, dict[str, int]] = {}   # function -> variable -> line where outside data arrives
        self._taint()

    # ---- structure
    def _functions(self):
        current, depth = None, 0
        for no, line in enumerate(self.code, start=1):
            if depth == 0:
                m = C_DEF.match(line)
                if m and m.group(2) not in C_CONTROL_WORDS and not re.match(r"\s*(return|else)\b", line):
                    params = []
                    for p in m.group(3).split(","):
                        words = re.findall(r"\w+", p)
                        if words and words != ["void"]:
                            params.append((words[-1], p.strip()))
                    ret = m.group(1) + (" *" if re.search(r"\*\s*$", m.group(1)) else "")
                    current = CFunc(m.group(2), ret, params, no)
                    self.funcs[current.name] = current
            if current:
                self.func_of[no] = current
                current.end = no
                if depth > 0 or "{" in line:
                    current.body.append(no)
            depth += line.count("{") - line.count("}")
            if depth <= 0 and "}" in line:
                current, depth = None, 0

    def _blocks(self):
        out, stack = [], []
        for no, line in enumerate(self.code, start=1):
            for i, ch in enumerate(line):
                if ch == "{":
                    head = line[:i].strip()
                    if not head:
                        k = no - 1
                        while k >= 1 and not self.code[k - 1].strip():
                            k -= 1
                        head = self.code[k - 1].strip() if k >= 1 else ""
                    stack.append((no, head))
                elif ch == "}" and stack:
                    start, head = stack.pop()
                    out.append((start, no, head))
        return out

    def inner_block(self, no: int):
        """The innermost block around line no that is not the function body itself."""
        func = self.func_of.get(no)
        if not func:
            return None
        cands = [b for b in self.blocks if b[0] <= no <= b[1] and func.start <= b[0] and b[1] <= func.end
                 and not (b[0] <= func.start + 1 and b[1] == func.end)]
        return max(cands, key=lambda b: b[0]) if cands else None

    def body_lines(self, func: CFunc, start: int = 0, end: int = 10 ** 9, raw: bool = False):
        """(line, text) inside the function's braces; on the definition line only the part after '{'."""
        src = self.raw if raw else self.code
        out = []
        for n in func.body:
            if start <= n <= end:
                text = src[n - 1]
                if n == func.start:
                    text = text[text.find("{") + 1:] if "{" in text else ""
                out.append((n, text))
        return out

    # ---- constants
    def const_value(self, expr: str, func: CFunc | None, at: int, depth: int = 0):
        """The value of a C expression if it only uses numbers, macros and local variables that
        are set once to a constant before line `at`; otherwise None."""
        if depth > 6:
            return None
        e = expr.strip()
        e = re.sub(r"\b(atoi|atol|atoll|strtol|strtoll|strtoul)\s*\(\s*\"\s*([-+]?\d+)\s*\"[^)]*\)", r"(\2)", e)
        e = re.sub(r"\b(atof|strtod)\s*\(\s*\"\s*([-+]?[\d.]+)\s*\"[^)]*\)", r"(\2)", e)
        e = C_CAST.sub(" ", e)
        if re.search(r"[\"'?\[\]{}]|->|\.(?!\d)|\w\s*\(", e.replace("sizeof", "")) or "sizeof" in e:
            return None

        def name_value(name):
            if name in self.macros:
                return self.const_value(self.macros[name], func, at, depth + 1)
            return self.var_const(name, func, at, depth)

        values = {}
        for name in set(re.findall(r"\b[A-Za-z_]\w*\b", e)):
            v = name_value(name)
            if v is None:
                return None
            values[name] = v
        e = re.sub(r"\b(0[xX][0-9a-fA-F]+|\d+\.?\d*(?:[eE][-+]?\d+)?)[uUlLfF]*\b", r"\1", e)
        e = re.sub(r"\b0(\d+)\b", r"0o\1", e)
        try:
            tree = ast.parse(e.strip(), mode="eval")
        except SyntaxError:
            return None
        return _c_eval(tree.body, values)

    def var_const(self, name: str, func: CFunc | None, at: int, depth: int = 0):
        if func is None or name in func.pnames:
            return None
        esc = re.escape(name)
        sets = []
        for (n, text), (_, raw) in zip(self.body_lines(func), self.body_lines(func, raw=True)):
            if re.search(rf"&\s*{esc}\b|\b{esc}\s*(\+\+|--|[-+*/%&|^]=|<<=|>>=)|(\+\+|--)\s*{esc}\b", text):
                return None
            if re.search(rf"(?<![\w>.*\]])\b{esc}\s*=(?!=)", text):
                m = re.search(rf"(?<![\w>.*\]])\b{esc}\s*=(?!=)\s*((?:\"(?:\\.|[^\"\\])*\"|[^;,\"])+)", raw)
                sets.append((n, m.group(1) if m else "?"))
        before = [(n, v) for n, v in sets if n < at]
        if not before or len(sets) != len(before) or len(sets) > 1:
            return None
        n, rhs = before[-1]
        if self.inner_block(n) and not (self.inner_block(at) and self.inner_block(n) == self.inner_block(at)):
            return None                       # set inside an if / loop
        return self.const_value(rhs, func, n, depth + 1)

    # ---- outside data
    def _taint(self):
        for func in self.funcs.values():
            self.taint[func.name] = {}
        for _ in range(3):                    # parameters: tainted when a call passes outside data
            changed = False
            for func in self.funcs.values():
                t = self.taint[func.name]
                for n, text in self.body_lines(func):
                    for var in self._new_taint(text, t):
                        if var not in t:
                            t[var] = n
                            changed = True
                    for call in re.finditer(r"\b(\w+)\s*\(", text):
                        callee = self.funcs.get(call.group(1))
                        if not callee or callee is func:
                            continue
                        for (pname, _), arg in zip(callee.params, call_args(text, call.end() - 1)):
                            if self.tainted_expr(arg, t) and pname not in self.taint[callee.name]:
                                self.taint[callee.name][pname] = n
                                changed = True
            if not changed:
                break

    def _new_taint(self, text: str, t: dict) -> list[str]:
        out = []
        for m in re.finditer(r"\b(scanf|fscanf|sscanf)\s*\(", text):
            args = call_args(text, m.end() - 1)
            skip = 1 if m.group(1) == "scanf" else 2
            if m.group(1) == "sscanf" and args and not self.tainted_expr(args[0], t):
                continue
            out += [re.sub(r"[&\s]", "", a).split("[")[0] for a in args[skip:] if re.fullmatch(r"\s*&?\s*\w+(\[.*\])?\s*", a)]
        for m in re.finditer(r"\b(fgets|gets|read|recv|recvfrom|fread|getline)\s*\(", text):
            args = call_args(text, m.end() - 1)
            pos = 1 if m.group(1) in ("read", "recv", "recvfrom") else 0
            if len(args) > pos:
                a = re.sub(r"[&*\s]", "", args[pos]).split("[")[0]
                if re.fullmatch(r"\w+", a):
                    out.append(a)
        for m in re.finditer(r"\b(strcpy|strncpy|strcat|strncat|memcpy|memmove|sprintf|snprintf)\s*\(", text):
            args = call_args(text, m.end() - 1)
            if len(args) > 1 and any(self.tainted_expr(a, t) for a in args[1:]):
                d = re.sub(r"[&*\s]", "", args[0]).split("[")[0]
                if re.fullmatch(r"\w+", d):
                    out.append(d)
        for m in re.finditer(r"(?<![\w>.*\]])\b(\w+)\s*(?:\[[^\]]*\]\s*)?=(?!=)\s*([^;]+)", text):
            if self.tainted_expr(m.group(2), t) or re.search(r"\b(getchar|fgetc|getc)\s*\(", m.group(2)):
                out.append(m.group(1))
        return out

    def tainted_expr(self, expr: str, t: dict) -> bool:
        e = re.sub(r"\bsizeof\s*\([^)]*\)", "", expr)
        if re.search(r"\bargv\s*\[|\bgetenv\s*\(|\*\s*argv\b", e):
            return True
        return any(v in t for v in re.findall(r"\b[A-Za-z_]\w*\b", e))

    def taint_of(self, expr: str, func: CFunc) -> list[str]:
        t = self.taint.get(func.name, {})
        names = [v for v in re.findall(r"\b[A-Za-z_]\w*\b", re.sub(r"\bsizeof\s*\([^)]*\)", "", expr)) if v in t]
        if re.search(r"\bargv\s*\[", expr):
            names.append("argv")
        return names

    def where_from(self, var: str, func: CFunc) -> str:
        """'n is read on line 12' / 'n comes from the call on line 30'."""
        if var == "argv":
            return "it comes from the command line (argv)"
        n = self.taint.get(func.name, {}).get(var)
        if var in func.pnames:
            return f"{var} gets outside data from the call on line {n}"
        return f"{var} gets outside data on line {n}"

    def bounded(self, var: str, texts: list[str]) -> bool:
        """var is compared with an upper limit (or clamped) somewhere in texts."""
        esc = re.escape(var)
        small = r"\s*(?:0|1|-1|0[uUlL]*|NULL|'\\0'|\"\")\s*"
        for text in texts:
            for m in re.finditer(rf"\b{esc}\b\s*(<=|<(?!<)|>=|>(?!>))\s*([^;&|)]+)", text):
                if not re.fullmatch(small, m.group(2)):
                    return True
            for m in re.finditer(rf"([\w.\]]+|\))\s*(?<![<>-])(<=|<|>=|>)\s*{esc}\b", text):
                if not re.fullmatch(small, m.group(1)):
                    return True
            if re.search(rf"\b(min|MIN|fmin|clamp)\s*\([^;]*\b{esc}\b|\b{esc}\s*%\s*\w", text):
                return True
        return False


def _c_no_comments(code: str) -> str:
    """Removes // and /* */ comments, keeps strings and every newline."""
    out, i, n, state = [], 0, len(code), None
    while i < n:
        ch, nxt = code[i], code[i + 1] if i + 1 < n else ""
        if state is None:
            if ch == "/" and nxt in "/*":
                state, i = ("line" if nxt == "/" else "block"), i + 2
                continue
            if ch in "\"'":
                state = ch
            out.append(ch)
            i += 1
        elif state in ("line", "block"):
            if state == "block" and ch == "*" and nxt == "/":
                state, i = None, i + 2
                continue
            if ch == "\n":
                if state == "line":
                    state = None
                out.append("\n")
            i += 1
        else:
            out.append(ch)
            if ch == "\\" and i + 1 < n:
                out.append(code[i + 1])
                i += 2
                continue
            if ch == state or ch == "\n":
                state = None
            i += 1
    return "".join(out)


def _c_eval(node, values):
    if isinstance(node, ast.Constant) and isinstance(node.value, (int, float)):
        return node.value
    if isinstance(node, ast.Name):
        return values.get(node.id)
    if isinstance(node, ast.UnaryOp):
        v = _c_eval(node.operand, values)
        if v is None:
            return None
        if isinstance(node.op, ast.USub):
            return -v
        if isinstance(node.op, ast.UAdd):
            return v
        if isinstance(node.op, ast.Invert) and isinstance(v, int):
            return ~v
        if isinstance(node.op, ast.Not):
            return int(not v)
        return None
    if isinstance(node, ast.BinOp):
        a, b = _c_eval(node.left, values), _c_eval(node.right, values)
        if a is None or b is None:
            return None
        op = node.op
        try:
            if isinstance(op, ast.Add):
                return a + b
            if isinstance(op, ast.Sub):
                return a - b
            if isinstance(op, ast.Mult):
                return a * b
            if isinstance(op, (ast.Div, ast.Mod)):
                if b == 0:
                    return None
                if isinstance(a, int) and isinstance(b, int):
                    q = abs(a) // abs(b) * (1 if (a >= 0) == (b >= 0) else -1)   # C: truncate toward zero
                    return q if isinstance(op, ast.Div) else a - b * q
                return a / b if isinstance(op, ast.Div) else None
            if isinstance(a, int) and isinstance(b, int):
                if isinstance(op, ast.LShift):
                    return a << b if 0 <= b < 64 else None
                if isinstance(op, ast.RShift):
                    return a >> b if 0 <= b < 64 else None
                if isinstance(op, ast.BitAnd):
                    return a & b
                if isinstance(op, ast.BitOr):
                    return a | b
                if isinstance(op, ast.BitXor):
                    return a ^ b
        except (OverflowError, ValueError):
            return None
    return None


def _divisor(text: str, pos: int) -> str:
    """The operand right of a / or % at text[pos-1]."""
    rest = text[pos:]
    m = re.match(r"\s*", rest)
    i = m.end()
    if i < len(rest) and rest[i] == "(":
        depth, j = 0, i
        while j < len(rest):
            depth += {"(": 1, ")": -1}.get(rest[j], 0)
            if depth == 0:
                break
            j += 1
        inner = rest[i + 1:j]
        if re.fullmatch(rf"\s*(?:{C_TYPE_WORDS}\s*)+\**\s*", inner):      # a cast: take what follows
            return _divisor(rest, j + 1)
        return "(" + inner + ")"
    m = re.match(r"[A-Za-z_]\w*(?:\s*(?:->|\.)\s*[A-Za-z_]\w*|\s*\[[^\]]*\])*(?:\s*\([^()]*\))?|\d[\w.]*", rest[i:])
    return m.group(0) if m else ""


def scan_c_more(lines: list[str]) -> list[Finding]:
    try:
        return _scan_c_more(lines)
    except Exception:          # these rules must never break the pre-scan
        return []


def _scan_c_more(lines: list[str]) -> list[Finding]:
    model = CModel(lines)
    out: list[Finding] = []
    out += _c_divide(model)
    out += _c_recursion(model)
    out += _c_allocation(model)
    out += _c_null(model)
    out += _c_path(model)
    out += _c_punning(model)
    out += _c_free(model)
    return out


# ---- divide by zero
def _c_divide(model: CModel) -> list[Finding]:
    out = []
    for no, line in enumerate(model.code, start=1):
        func = model.func_of.get(no)
        if not func or no == func.start:
            continue
        for m in re.finditer(r"(?<![/*])[/%](?![/*])=?", line):
            div = _divisor(line, m.end())
            if not div or re.fullmatch(r"sizeof\b.*", div):
                continue
            if model.const_value(div, func, no) is not None:
                continue                      # a fixed value: no outside data decides it (a 0 here is a plain bug)
            names = [v for v in re.findall(r"\b[A-Za-z_]\w*\b", div) if v not in model.macros]
            if not names or re.fullmatch(r"\s*[\d.]+[fFlL]?\s*", div):
                continue
            earlier = " ".join(t for n, t in model.body_lines(func, end=no - 1)) + " " + line[:m.start()]
            if len(names) == 1:
                esc = re.escape(names[0])
                if re.search(rf"(?<![\w>.]){esc}\s*(==|!=|<=|>=|<|>)\s*-?\d|\d\s*(==|!=|<=|>=|<|>)\s*{esc}\b"
                             rf"|(?:\(|!|&&|\|\|)\s*{esc}\s*(?:\)|&&|\|\||\?)", earlier):
                    continue                  # checked against a number or used as a condition
            tainted = model.taint_of(div, func)
            param = names[0] if len(names) == 1 and names[0] in func.pnames else None
            if param and _param_calls(model, func, param) is not None:
                continue                      # every call passes a fixed value
            if tainted:
                out.append(Finding(no, "check",
                    f"division by {div.strip()}; {model.where_from(tainted[0], func)} and it is not checked for 0 "
                    f"(possible divide by zero)", confirmed=True))
            elif model.reads_input:
                out.append(Finding(no, "check", f"division by {div.strip()} -> can it be zero? (possible divide by zero)"))
    return out


def _param_calls(model: CModel, func: CFunc, param: str):
    """'nonzero' when every call passes a constant that is not 0, (line, arg) for a call passing 0, else None
    (None also when a call passes something that is not a constant)."""
    idx = func.pnames.index(param)
    seen = False
    for no, line in enumerate(model.code, start=1):
        if no == func.start:
            continue
        for call in re.finditer(rf"\b{re.escape(func.name)}\s*\(", line):
            args = call_args(line, call.end() - 1)
            if len(args) <= idx:
                return None
            seen = True
            v = model.const_value(args[idx], model.func_of.get(no), no)
            if v is None:
                return None
            if v == 0:
                return (no, args[idx].strip())
    return "nonzero" if seen else None


# ---- uncontrolled recursion: the depth is chosen by outside data and has no upper limit.
# (A recursion that never stops whatever the input is a plain bug: every run crashes, no attacker needed.)
def _c_recursion(model: CModel) -> list[Finding]:
    out = []
    for func in model.funcs.values():
        body = model.body_lines(func)
        calls = [(n, t) for n, t in body if re.search(rf"\b{re.escape(func.name)}\s*\(", t)]
        if not calls:
            continue
        conds = []                            # conditions of if / while / ?: in the body
        for n, t in body:
            for m in re.finditer(r"\b(if|while)\s*\(", t):
                conds.append(" ".join(call_args(t, m.end() - 1)))
            if "?" in t:
                conds.append(t.split("?")[0])
        depth_params = [p for p in func.pnames if any(re.search(rf"\b{re.escape(p)}\b", c) for c in conds)]
        reported = False
        for caller in model.funcs.values():
            if caller is func or reported:
                continue
            for n, t in model.body_lines(caller):
                m = re.search(rf"\b{re.escape(func.name)}\s*\(", t)
                if not m:
                    continue
                for p, a in zip(func.pnames, call_args(t, m.end() - 1)):
                    if p not in depth_params:
                        continue
                    src = model.taint_of(a, caller)
                    if not src or model.bounded(p, [x for _, x in body]) or _limited(model, caller, src, n):
                        continue
                    out.append(Finding(calls[0][0], "check",
                        f"the recursion depth of {func.name}() comes from outside data ({model.where_from(src[0], caller)}, "
                        f"passed on line {n}) and has no upper limit (possible uncontrolled recursion)", confirmed=True))
                    reported = True
                    break
                if reported:
                    break
    return out


# ---- allocation without a limit
C_RESOURCE_START = r"\b(fork|vfork|pthread_create|CreateThread|_beginthread|thrd_create)\s*\("
C_RESOURCE_LIMIT = r"\b(wait|pthread_join|sem_wait|thrd_join|WaitForSingleObject)\s*\(|\bwaitpid\s*\((?![^;]*WNOHANG)"


def _limited(model: CModel, func: CFunc, names: list[str], at: int, depth: int = 0) -> bool:
    """Every outside value in names has an upper-limit check before line `at`
    (for a parameter: in each caller, before the call)."""
    texts = [t for _, t in model.body_lines(func, end=at)]
    for v in names:
        if model.bounded(v, texts):
            continue
        if v not in func.pnames or depth > 2:
            return False
        idx = func.pnames.index(v)
        found = False
        for caller in model.funcs.values():
            if caller is func:
                continue
            for n, t in model.body_lines(caller):
                m = re.search(rf"\b{re.escape(func.name)}\s*\(", t)
                if not m:
                    continue
                args = call_args(t, m.end() - 1)
                if idx >= len(args):
                    continue
                src = model.taint_of(args[idx], caller)
                if not src:
                    continue
                found = True
                if not _limited(model, caller, src, n, depth + 1):
                    return False
        if not found:
            return False
    return True


def _c_allocation(model: CModel) -> list[Finding]:
    out = []
    for no, line in enumerate(model.code, start=1):
        func = model.func_of.get(no)
        if not func or no == func.start:
            continue
        sizes = []
        for m in re.finditer(r"\b(malloc|calloc|realloc|alloca)\s*\(", line):
            args = call_args(line, m.end() - 1)
            sizes.append((m.group(1), " ".join(args[1:] if m.group(1) == "realloc" else args)))
        vla = re.match(rf"\s*(?:static\s+)?(?:{C_TYPE_WORDS}\s*)+\s*\w+\s*\[([^\]]*[A-Za-z_][^\]]*)\]\s*[;=]", line)
        if vla and not re.fullmatch(r"\s*[A-Z_][A-Z0-9_]*\s*([-+*]\s*\d+)?\s*", vla.group(1)):
            sizes.append(("array", vla.group(1)))
        for what, size in sizes:
            src = model.taint_of(size, func)
            if not src:
                continue
            if _limited(model, func, src, no):
                continue
            where = "this array" if what == "array" else f"{what}()"
            out.append(Finding(no, "check",
                f"the size for {where} comes from outside data ({model.where_from(src[0], func)}) and has no "
                f"upper limit (possible uncontrolled memory allocation)", confirmed=True))
    # a process or thread started for every request in an endless loop, with nothing limiting how many
    for start, end, head in model.blocks:
        if not re.search(r"\bwhile\s*\(\s*(1|true|TRUE)\s*\)|\bfor\s*\(\s*;\s*;\s*\)", head):
            continue
        inner = [(n, model.code[n - 1]) for n in range(start, end + 1)]
        starts = [(n, t) for n, t in inner if re.search(C_RESOURCE_START, t)]
        if not starts:
            continue
        limited = any(re.search(C_RESOURCE_LIMIT, t) for _, t in inner) or any(
            re.search(r"\b\w+\s*(>=|>|<|<=)\s*[A-Za-z_]\w*", t) and re.search(r"\b(if|while)\b", t)
            and not re.search(r"\b(fork|accept|recv|read|socket)\s*\(", t) for _, t in inner)
        if limited:
            continue
        n, t = starts[0]
        what = re.search(C_RESOURCE_START, t).group(1)
        out.append(Finding(n, "check",
            f"{what}() starts a new process/thread on every pass of an endless loop, and nothing limits how many "
            f"run at once (possible unlimited resource allocation)", confirmed=True))
    return out


# ---- NULL returned by one of the program's own functions on some paths, then used without a check.
# (A pointer that is NULL on every run is a plain bug: it crashes every time, no attacker needed.)
def _c_null(model: CModel) -> list[Finding]:
    out = []
    null_funcs = set()
    for f in model.funcs.values():
        if "*" not in f.ret:
            continue
        body = model.body_lines(f)
        allocated = {m.group(1) for _, t in body for m in re.finditer(
            r"\b(\w+)\s*=\s*(?:\([^()]*\)\s*)?(?:malloc|calloc|realloc|strdup|strndup)\s*\(", t)}
        rets = [(n, t) for n, t in body if re.search(r"\breturn\b", t)]
        nulls = [(n, t) for n, t in rets if re.search(r"\breturn\s*(\(\s*\w+\s*\*\s*\)\s*0|NULL|nullptr)\s*;", t)]

        def out_of_memory(n, t):
            """return NULL only because an allocation failed (not something outside data decides)"""
            near = " ".join(model.code[k - 1] for k in range(max(f.start, n - 2), n + 1))
            m = re.findall(r"\bif\s*\(([^;{]*)", near)
            return bool(m) and all(any(re.search(rf"\b{re.escape(v)}\b", c) for v in allocated) for c in m[-1:])

        if nulls and len(nulls) < len(rets) and not all(out_of_memory(n, t) for n, t in nulls):
            null_funcs.add(f.name)
    for func in model.funcs.values():
        body = model.body_lines(func)
        for n, t in body:
            got = re.search(r"\b(\w+)\s*=\s*(?:\([^()]*\)\s*)?(\w+)\s*\(", t)
            if not got or got.group(2) not in null_funcs or got.group(2) == func.name:
                continue
            var, esc = got.group(1), re.escape(got.group(1))
            for n2, t2 in body:
                if n2 <= n:
                    continue
                if re.search(rf"(?<![\w>.*\]])\b{esc}\s*=(?!=)|&\s*{esc}\b", t2):
                    break             # gets a new value
                if re.search(rf"\b{esc}\s*[!=]=\s*(NULL|0|nullptr)\b|(NULL|nullptr)\s*[!=]=\s*{esc}\b|!\s*{esc}\b"
                             rf"|\b(if|while|assert)\s*\(\s*{esc}\s*[)&|]|\b{esc}\s*(&&|\?)", t2):
                    break             # checked
                if re.search(rf"(?:^|[=(,;!&|?:{{}}+\-]|\breturn)\s*\*\s*{esc}\b|\b{esc}\s*(->|\[)"
                             rf"|\b(strcpy|strncpy|strcat|strncat|memcpy|memmove|memset|sprintf|snprintf|fgets|fread|strlen|strcmp)"
                             rf"\s*\(\s*{esc}\b", t2):
                    out.append(Finding(n2, "check",
                        f"{var} comes from {got.group(2)}() on line {n}, which can return NULL, and is used here "
                        f"without a NULL check (possible NULL pointer dereference)"))
                    break
    return out


# ---- file names from outside data
C_FILE_CALLS = {"fopen": 0, "freopen": 0, "open": 0, "openat": 1, "creat": 0, "remove": 0, "unlink": 0,
                "rename": 0, "opendir": 0, "stat": 0, "lstat": 0, "chmod": 0, "chown": 0, "truncate": 0,
                "mkdir": 0, "rmdir": 0, "fopen64": 0, "open64": 0}
C_PATH_CHECKS = r"\brealpath\s*\(|\bbasename\s*\(|\"\.\.\"|'\.'|'/'|\"/\"\s*\)|\bstrpbrk\s*\(|\bisalnum\s*\(|\bisalpha\s*\(|\bstrspn\s*\(|\bcanonicali"


def _c_path(model: CModel) -> list[Finding]:
    out = []
    if re.search(C_PATH_CHECKS, "\n".join(model.raw)):
        return out                            # the program checks names in some way: leave it to the model
    for no, line in enumerate(model.code, start=1):
        func = model.func_of.get(no)
        if not func:
            continue
        for m in re.finditer(r"\b(\w+)\s*\(", line):
            idx = C_FILE_CALLS.get(m.group(1))
            if idx is None:
                continue
            args = call_args(line, m.end() - 1)
            if len(args) <= idx or is_string_literal(args[idx].strip()):
                continue
            src = model.taint_of(args[idx], func)
            if not src:
                continue
            out.append(Finding(no, "check",
                f"{m.group(1)}() opens a path from outside data ({model.where_from(src[0], func)}) with no check "
                f"for '..' or '/' (possible path traversal)", confirmed=True))
    return out


# ---- one struct type used as another through a pointer cast
def _c_type_name(text: str) -> str:
    words = [w for w in text.split() if w not in ("const", "volatile", "signed", "unsigned", "static", "register", "extern")]
    if len(words) > 1 and "int" in words and "struct" not in words:
        words.remove("int")                   # long int -> long, short int -> short
    return " ".join(words) or "int"


def _c_punning(model: CModel) -> list[Finding]:
    out = []
    decl = {}                                 # variable -> (type, pointer level)
    type_re = rf"(?:struct\s+\w+|union\s+\w+|(?:{C_TYPE_WORDS}\s*)+)"
    for f in model.funcs.values():
        for name, ty in f.params:
            m = re.match(rf"\s*((?:const\s+)?{type_re})\s*(\**)", ty)
            if m:
                decl.setdefault(name, (_c_type_name(m.group(1)), len(m.group(2)) + ty.count("[")))
    for t in model.code:
        m = re.match(rf"\s*(?:(?:static|const|volatile|register|extern)\s+)*({type_re})\s+([^;(]+);", t)
        if not m:
            continue
        base = _c_type_name(m.group(1))
        for part in re.split(r",(?![^\[]*\])", re.sub(r"=[^,;]*", "", m.group(2))):
            d = re.match(r"\s*(\**)\s*(\w+)\s*((?:\[[^\]]*\])*)", part)
            if d:
                decl.setdefault(d.group(2), (base, len(d.group(1)) + d.group(3).count("[")))
    cast_re = rf"\(\s*((?:const\s+)?{type_re})\s*(\*+)\s*\)\s*(&?)\s*(\w+)\b(?!\s*[\[(]|\s*(?:->|\.))"
    for no, line in enumerate(model.code, start=1):
        for m in re.finditer(cast_re, line):
            target, level = _c_type_name(m.group(1)), len(m.group(2))
            amp, var = m.group(3), m.group(4)
            if var not in decl or target in ("char", "void") or "int8_t" in target:
                continue
            base, stars = decl[var]
            if base in ("void", "char") or "int8_t" in base or base == target:
                continue
            if not (re.match(r"(struct|union) ", target) and re.match(r"(struct|union) ", base)):
                continue                      # reading a float's bits as an int is a portability bug, not an attack surface
            if "sockaddr" in target and "sockaddr" in base:
                continue                      # the socket API is designed for these casts
            if stars + (1 if amp else 0) != level:
                continue
            shown = f"{base}{' ' + '*' * stars if stars else ''}"
            out.append(Finding(no, "check",
                f"{var} is declared as {shown}, but its memory is used as {target} through a pointer cast "
                f"(possible type confusion)", confirmed=True))
    return out


# ---- free(): copies, swaps, early returns
def _c_free(model: CModel) -> list[Finding]:
    frees_param: dict[str, int] = {}
    swaps: dict[str, tuple[int, int, bool]] = {}      # function -> (i, j, both ways)
    for f in model.funcs.values():
        body = model.body_lines(f)
        for _, t in body:
            fm = re.search(r"\bfree\s*\(\s*(\w+)\s*\)", t)
            if fm and fm.group(1) in f.pnames:
                frees_param.setdefault(f.name, f.pnames.index(fm.group(1)))
        ptrs = [p for p, ty in f.params if ty.count("*") >= 2]
        for a in ptrs:
            for b in ptrs:
                if a != b and any(re.search(rf"\*\s*{a}\s*=\s*\*\s*{b}\b", t) for _, t in body):
                    both = any(re.search(rf"\*\s*{b}\s*=", t) for _, t in body)
                    swaps[f.name] = (f.pnames.index(a), f.pnames.index(b), both)
    out = []
    for no, line in enumerate(model.code, start=1):
        func = model.func_of.get(no)
        if not func:
            continue
        events = []
        for fm in re.finditer(r"\bfree\s*\(\s*(\w+)\s*\)", line):
            events.append((fm.group(1), f"freed on line {no}"))
        for call in re.finditer(r"\b(\w+)\s*\(", line):
            if call.group(1) in frees_param and call.group(1) != func.name:
                args = call_args(line, call.end() - 1)
                idx = frees_param[call.group(1)]
                if idx < len(args) and re.fullmatch(r"\w+", args[idx].strip()):
                    events.append((args[idx].strip(), f"possibly freed by {call.group(1)}() on line {no}"))
        for var, how in events:
            block = model.inner_block(no)
            end = func.end
            if block and any(C_EXIT.search(model.code[n - 1]) for n in range(no, block[1] + 1)):
                end = block[1]              # the block leaves the function/loop after the free
            dangling = {var}
            for n, t in model.body_lines(func, end=no - 1):          # copies made before the free
                for m in re.finditer(r"(?<![\w>.*\]])\b(\w+)\s*=\s*(\w+)\s*;", t):
                    if m.group(2) in dangling:
                        dangling.add(m.group(1))
                    elif m.group(1) in dangling and m.group(1) != var:
                        dangling.discard(m.group(1))
            notes, reported = {}, 0
            for n, t in model.body_lines(func, start=no + 1, end=end):
                if not dangling or reported >= 3:
                    break
                for call in re.finditer(r"\b(\w+)\s*\(", t):
                    if call.group(1) in swaps:
                        i, j, both = swaps[call.group(1)]
                        args = [re.sub(r"[&\s]", "", a) for a in call_args(t, call.end() - 1)]
                        if max(i, j) < len(args):
                            a, b = args[i], args[j]
                            ina, inb = a in dangling, b in dangling
                            if inb and not ina:
                                dangling.add(a)
                                notes[a] = f"{call.group(1)}() on line {n} copies {b} into {a}"
                                if both:
                                    dangling.discard(b)
                            elif ina and not inb:
                                dangling.discard(a)
                                if both:
                                    dangling.add(b)
                                    notes[b] = f"{call.group(1)}() on line {n} exchanges {a} and {b}"
                for x in sorted(dangling):
                    esc = re.escape(x)
                    note = f" ({notes[x]})" if x in notes else ""
                    alias = f"{x} holds the memory of {var}, which was" if x != var else f"{x} was"
                    via = re.search(rf"\b(\w+)\s*\(\s*{esc}\s*[,)]", t)
                    if re.search(rf"\bfree\s*\(\s*{esc}\s*\)", t) or (via and via.group(1) in frees_param):
                        out.append(Finding(n, "check",
                            f"{alias} {how}{note}, and it is freed again here (possible double free)"))
                        dangling.discard(x)
                        reported += 1
                    elif re.search(rf"(?<![\w>.*\]&])\b{esc}\s*=(?!=)", t):
                        dangling.discard(x)                       # gets a new value
                    elif re.search(rf"(?<![\w>.*\]])\b(\w+)\s*=\s*{esc}\s*;", t):
                        dangling.add(re.search(rf"(?<![\w>.*\]])\b(\w+)\s*=\s*{esc}\s*;", t).group(1))
                    else:
                        uses = [mm for mm in re.finditer(rf"\b{esc}\b", t) if not t[:mm.start()].rstrip().endswith("&")]
                        only_test = re.fullmatch(rf"\s*(?:\}}\s*)?(?:else\s+)?(?:if|while)\s*\(\s*!?\s*{esc}\s*(?:[!=]=\s*NULL\s*)?\)\s*\{{?\s*", t)
                        if uses and not only_test and not re.search(rf"\bsizeof\s*\(?\s*{esc}\b", t):
                            out.append(Finding(n, "check",
                                f"{alias} {how}{note}, and it is used again here (possible use-after-free)"))
                            reported += 1
    return out


# ---------------------------------------------------------------
# Python rules
# ---------------------------------------------------------------
SQL_WORDS = r"\b(SELECT|INSERT|UPDATE|DELETE|DROP|WHERE)\b"
STRING_BUILT = r"(\"|')\s*\+|\+\s*(\"|')|\bf\"[^\"]*\{|\bf'[^']*\{|%\s*\(|[\"']\s*%\s*[A-Za-z_]|\.format\("

PY_RULES_INPUT = [
    (r"\binput\s*\(", "input() reads user input"),
    (r"\bsys\.argv\b", "command-line argument (sys.argv)"),
    (r"\brequest\.(args|form|values|json|get_json|data|cookies|files)\b", "HTTP request data"),
    (r"\bos\.environ\b|\bos\.getenv\s*\(", "environment variable"),
    (r"\.recv\s*\(", "data read from a socket"),
]
PY_RULES_CHECK = [
    (r"\bos\.(system|popen)\s*\(", "runs a shell command -> is user data inside? (possible command injection)"),
    (r"\bsubprocess\.\w+\s*\(.*shell\s*=\s*True", "subprocess with shell=True (possible command injection)"),
    (r"(?<![\w.])(eval|exec)\s*\(", "eval/exec runs code -> is user data inside? (possible code injection)"),
    (r"\b(pickle|cPickle|marshal|shelve)\.loads?\s*\(", "deserializes data -> is it trusted? (possible insecure deserialization)"),
    (r"\byaml\.load\s*\((?!.*SafeLoader)", "yaml.load without SafeLoader (possible insecure deserialization)"),
    (r"\bopen\s*\(.*\b(request|input|argv)\b", "file path comes from user data (possible path traversal)"),
]


def scan_python(lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for no, line in enumerate(lines, start=1):
        if is_comment(line):
            continue
        for pattern, msg in PY_RULES_INPUT:
            if re.search(pattern, line):
                out.append(Finding(no, "input", msg))
        for pattern, msg in PY_RULES_CHECK:
            if re.search(pattern, line):
                out.append(Finding(no, "check", msg))
        if re.search(SQL_WORDS, line, re.I) and re.search(STRING_BUILT, line):
            out.append(Finding(no, "check",
                "an SQL query is built with string concatenation or formatting (possible SQL injection)"))
    return out


# ---------------------------------------------------------------
# PHP rules
# ---------------------------------------------------------------
def php_constant_var(arg: str, earlier: list[str]) -> bool:
    """True if arg is one $variable that the code before only sets to fixed strings."""
    m = re.fullmatch(r"\$(\w+)", arg)
    if not m:
        return False
    values = [re.search(rf"\${m.group(1)}\s*=(?!=)\s*(.+?);", l) for l in earlier]
    values = [v.group(1).strip() for v in values if v]
    return bool(values) and all(re.fullmatch(r"'[^']*'|\"[^\"$]*\"", v) for v in values)


def scan_php(lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for no, line in enumerate(lines, start=1):
        if is_comment(line):
            continue
        if re.search(r"\$_(GET|POST|REQUEST|COOKIE|FILES|SERVER)\b|php://input", line):
            out.append(Finding(no, "input", "HTTP request data"))
        var_arg = r"(?:[^'\"\s)]|\"[^\"]*\$\w|['\"][^'\"]*['\"]\s*\.\s*\$)"
        if re.search(r"\b(include|require|include_once|require_once)\s*(?:\(\s*" + var_arg + r"|\$|\"[^\"]*\$\w)", line):
            out.append(Finding(no, "check",
                "a PHP file is included from a variable path -> can the user control it? (possible PHP file inclusion)"))
        elif re.search(r"\b(file_get_contents|fopen|readfile|file|unlink|file_put_contents)\s*\(\s*" + var_arg, line):
            out.append(Finding(no, "check",
                "a file is opened with a variable path -> can the user control it? (possible path traversal)"))
        if re.search(r"\$\w*(path|file|dir|name)\w*\s*=.*\.\s*\$", line, re.I):
            out.append(Finding(no, "check",
                "a file path is built by concatenating a variable (possible path traversal)"))
        cmd = re.search(r"\b(system|exec|shell_exec|passthru|popen|proc_open)\s*\(", line)
        if cmd:
            args = call_args(line, cmd.end() - 1)
            first = args[0].strip() if args else ""
            if "$" in first and not php_constant_var(first, lines[:no]):
                out.append(Finding(no, "check", "runs a shell command with a variable (possible command injection)"))
        elif re.search(r"`[^`]*\$", line):
            out.append(Finding(no, "check", "runs a shell command with a variable (possible command injection)"))
        if re.search(SQL_WORDS, line, re.I) and re.search(r"\.\s*\$|\"[^\"]*\$\w", line):
            out.append(Finding(no, "check",
                "an SQL query is built with a variable (possible SQL injection)"))
        if re.search(r"(\b(echo|print)\s+|<\?=\s*)\$\w+\s*(;|\?>|$)", line):
            out.append(Finding(no, "check", "a variable is printed into the page -> is it escaped? (possible XSS)"))
        elif re.search(r"\b(echo|print)\b.*\$_(GET|POST|REQUEST|COOKIE)", line):
            out.append(Finding(no, "check", "request data is printed directly (possible XSS)"))
        if re.search(r"\b(eval|create_function)\s*\(|\bassert\s*\(\s*\$", line):
            out.append(Finding(no, "check", "runs a string as PHP code -> is user data inside? (possible code injection)"))
        ldap = re.search(r"\bldap_(search|list|read)\s*\(", line)
        if ldap:
            args = call_args(line, ldap.end() - 1)
            if len(args) >= 3 and args[2].strip().startswith("$"):
                out.append(Finding(no, "check",
                    "an LDAP search uses a filter held in a variable -> is user data inside? (possible LDAP injection)"))
        if re.search(r"\bunserialize\s*\(", line):
            out.append(Finding(no, "check", "unserialize on data (possible insecure deserialization)"))
    return out


# ---------------------------------------------------------------
# Java rules
# ---------------------------------------------------------------
def scan_java(lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for no, line in enumerate(lines, start=1):
        if is_comment(line):
            continue
        if re.search(r"\bget(?:Parameter\w*|Header\w*|Cookies|QueryString|Reader|Part\w*|InputStream)\s*\(|"
                     r"\breadLine\s*\(|\bSystem\.getenv\s*\(|new\s+Scanner\s*\(\s*System\.in",
                     re.sub(STRING_LITERAL, " ", line)):           # not inside a text like "getQueryString() failed"
            out.append(Finding(no, "input", "external input (request, stream or environment)"))
        if re.search(r"new\s+(?:[\w$]+\.)*ObjectInputStream\s*\(|\.readObject\s*\(", line):
            out.append(Finding(no, "check",
                "Java deserialization -> is the data trusted? (possible insecure deserialization)"))
        # Runtime.getRuntime().exec(...), r.exec(...) on a saved Runtime, new ProcessBuilder(...)
        if re.search(r"\.exec\s*\(|new\s+(?:[\w$]+\.)*ProcessBuilder\s*\(", line):
            out.append(Finding(no, "check", "runs an OS command -> is user data inside? (possible command injection)"))
        if re.search(SQL_WORDS, line, re.I) and re.search(r"\"\s*\+|\+\s*\"", line):
            out.append(Finding(no, "check",
                "an SQL query is built with string concatenation (possible SQL injection)"))
    return out


# ---------------------------------------------------------------
# JavaScript rules
# ---------------------------------------------------------------
def scan_js(lines: list[str]) -> list[Finding]:
    out: list[Finding] = []
    for no, line in enumerate(lines, start=1):
        if is_comment(line):
            continue
        if re.search(r"\breq\.(query|body|params|cookies|headers)\b|\bprocess\.argv\b|"
                     r"\blocation\.(hash|search|href)\b|\bdocument\.URL\b", line):
            out.append(Finding(no, "input", "external input (request, URL or arguments)"))
        if re.search(r"\$\{[^}]+\}", line) and re.search(r"<[a-zA-Z][\w-]*(\s[^<>]*)?/?>(?!\s*\()", line):
            out.append(Finding(no, "check",
                "a value is inserted into HTML without escaping (possible XSS)"))
        res = re.search(r"\bres\.(send|write|end)\s*\(", line)
        if res:
            args = call_args(line, res.end() - 1)
            if args and args[0] and not is_string_literal(args[0]):
                out.append(Finding(no, "check",
                    f"a variable ({args[0]}) is sent as the HTTP response -> is it escaped? (possible XSS)"))
        if re.search(r"\.innerHTML\s*=|\bdocument\.write\s*\(|insertAdjacentHTML\s*\(", line):
            out.append(Finding(no, "check", "HTML is written from a variable (possible XSS)"))
        if re.search(r"\bbypassSecurityTrust(Html|Script|Style|Url|ResourceUrl)\s*\(", line):
            out.append(Finding(no, "check",
                "Angular's HTML sanitizer is switched off for this value -> can it hold user data? (possible XSS)"))
        if re.search(r"\bserveIndex\s*\(", line):
            out.append(Finding(no, "check",
                "a folder's file list is shown to visitors -> can it reveal logs, keys or backups? (possible directory listing)"))
        if re.search(r"[{,]\s*[\w$'\"]+\s*:\s*req\.(body|query|params)\.[\w.]+\s*[},]", line):
            near = " ".join(lines[max(0, no - 3):no])
            if re.search(r"\.(find\w*|update\w*|delete\w*|remove|count\w*|aggregate|replaceOne)\s*\(", near) \
                    or re.search(r"[{,]\s*['\"]?_id['\"]?\s*:", line):
                out.append(Finding(no, "check",
                    "a request value goes into a database query object unchanged -> can it be an object like "
                    "{\"$ne\": null}? (possible NoSQL injection)"))
        if re.search(r"(?<![\w.])eval\s*\(|new\s+Function\s*\(", line):
            out.append(Finding(no, "check", "runs a string as code (possible code injection)"))
        if re.search(r"\b(exec|execSync|spawn)\s*\(.*(\$\{|\+)", line):
            out.append(Finding(no, "check", "runs a shell command built from a variable (possible command injection)"))
        if re.search(SQL_WORDS, line, re.I) and re.search(r"\$\{|\"\s*\+|'\s*\+", line):
            out.append(Finding(no, "check", "an SQL query is built from a variable (possible SQL injection)"))
    return out


# ---------------------------------------------------------------
# Rules for every language: secrets, crypto, randomness, logging,
# errors, redirects, SSRF, XXE, uploads, cookies, resources, races,
# mass assignment, IDOR, plus a few per-language gaps.
# Patterns follow well-known rule sets: Bandit (Python), Semgrep rules,
# FindSecBugs (Java), eslint-plugin-security (JS), Flawfinder (C) and
# the "Look for" lists of the knowledge base.
# ---------------------------------------------------------------
SECRET_NAME = r"\b\w*(password|passwd|pwd|secret|token|api_?key|apikey|access_?key|private_?key|client_?secret)\w*"
PLACEHOLDER = r"(?i)^(changeme|change_me|xxx+|\*+|todo|none|null|example|test|dummy|your[_-].*|<.*>|\$\{.*\}|%\(.*\)s|\{\{.*\}\})$"
SENSITIVE_WORD = r"(?i)(password|passwd|pwd|secret|token|api_?key|apikey|bearer|auth|login|session|card|payment)"
STRING_LITERAL = r"\"(?:\\.|[^\"\\])*\"|'(?:\\.|[^'\\])*'|`(?:\\.|[^`\\])*`"


def _py_in_handler(lines: list[str], no: int) -> bool:
    """True if line `no` is inside a Python web handler (a route decorator, or a view taking `request`)."""
    indent = len(lines[no - 1]) - len(lines[no - 1].lstrip())
    for k in range(no - 2, -1, -1):
        text = lines[k]
        if not text.strip():
            continue
        ind = len(text) - len(text.lstrip())
        m = re.match(r"\s*(?:async\s+)?def\s+\w+\s*\(([^)]*)", text)
        if m and ind < indent:
            if re.search(r"\brequest\b", m.group(1)):
                return True
            j = k - 1
            while j >= 0 and lines[j].strip().startswith("@"):
                if re.search(r"\.(route|get|post|put|delete|patch|api_route)\s*\(|api_view|view_config", lines[j]):
                    return True
                j -= 1
            return False
    return False


def outside_strings(line: str) -> str:
    """The line without string literals, plus the {expressions} of f-strings/templates."""
    exprs = re.findall(r"\{([^{}]+)\}", line)
    return re.sub(STRING_LITERAL, " ", line) + " " + " ".join(exprs)


def hardcoded_secret(line: str) -> bool:
    m = re.search(SECRET_NAME + r"[\"']?\s*(:|==|=>|=)\s*[\"']([^\"']{4,})[\"']", line, re.I)
    if not m:
        return False
    value = m.group(3)
    if re.match(PLACEHOLDER, value) or re.search(r"\s", value):
        return False                       # placeholders and normal sentences
    if value.lower().startswith(("http", "/", "./")) or value.lower() == m.group(1).lower():
        return False                       # URLs, paths, field names such as "password"
    return True


# (languages or None for all, pattern, message)
COMMON_CHECKS = [
    # weak hashes, ciphers, key sizes
    (None, r"hashlib\.(md5|sha1)\s*\(|MessageDigest\.getInstance\s*\(\s*\"(MD5|SHA-?1)\"|createHash\s*\(\s*['\"](md5|sha1)['\"]"
           r"|\b(md5|sha1)\s*\(|\bMD5_?(Init|Update)?\s*\(|DigestUtils\.(md5|sha1)",
     "MD5/SHA-1 hash -> is it used for passwords, signatures or tokens? (possible weak hash)"),
    (None, r"(?i)(cipher|crypt|\.new\s*\().*\b(DES|DESede|3DES|TripleDES|RC4|ARC4|Blowfish)\b|/ECB/|MODE_ECB|['\"]aes-\d+-ecb['\"]"
           r"|Cipher\.getInstance\s*\(\s*\"AES\"\s*\)",
     "weak cipher or ECB mode (possible broken or risky cryptography)"),
    (None, r"\.initialize\s*\(\s*(512|768|1024)\b|key_size\s*=\s*(512|768|1024)\b|RSA\.generate\s*\(\s*(512|768|1024)\b",
     "short cryptographic key (possible inadequate encryption strength)"),
    # randomness
    (None, r"\brandom\.(?!SystemRandom)\w+\s*\(|Math\.random\s*\(|new\s+(?:[\w$]+\.)*Random\s*\("
           r"|\b(rand|srand|mt_rand|mt_srand|uniqid|lcg_value)\s*\(",
     "non-cryptographic random number -> is it used for a token, password, key or ID? (possible weak randomness)"),
    # TLS
    (None, r"verify\s*=\s*False|rejectUnauthorized\s*:\s*false|NODE_TLS_REJECT_UNAUTHORIZED|CURLOPT_SSL_VERIFY(PEER|HOST)\s*,\s*(0|false)"
           r"|_create_unverified_context|InsecureSkipVerify\s*:\s*true|ALLOW_ALL_HOSTNAME_VERIFIER|TrustAll",
     "certificate checks are disabled (possible improper certificate validation)"),
    # permissions and temp files
    (None, r"\bchmod\s*\(.*\b0?o?(777|666|776|766)\b|\bumask\s*\(\s*0+\s*\)",
     "file permissions open to everyone (possible incorrect permission assignment)"),
    (None, r"\b(mktemp|tmpnam|tempnam)\s*\(|tempfile\.mktemp\s*\(",
     "predictable temporary file name (possible insecure temporary file / race)"),
    (["c"], r"\baccess\s*\(", "access() check before using a file (possible TOCTOU race)"),
    (["python"], r"\bos\.access\s*\(", "os.access() check before using a file (possible TOCTOU race)"),
    # errors and debug output
    (["python"], r"return\s+.*traceback\.format_exc\s*\(|return\s+str\s*\(\s*(e|err|ex|exc)\s*\)|jsonify\s*\(.*str\s*\(\s*(e|err|ex|exc)\s*\)",
     "exception details are returned to the client (possible error message information exposure)"),
    (["python"], r"\.run\s*\(.*debug\s*=\s*True|^\s*DEBUG\s*=\s*True",
     "debug mode is enabled (possible information exposure / active debug code)"),
    (["js"], r"\.(send|json|end)\s*\(.*\b(err|error|e)\.(stack|message)\b|res\.(send|json)\s*\(\s*(err|error)\s*\)",
     "error details are sent to the client (possible error message information exposure)"),
    (["java"], r"printStackTrace\s*\(\s*\w+\.getWriter|getWriter\(\)\.\w+\(.*\.(getMessage|toString)\s*\(",
     "exception details are written to the response (possible error message information exposure)"),
    (["php"], r"\bdie\s*\(.*(mysqli_error|mysql_error|->error|getMessage)|display_errors['\"]?\s*,\s*['\"]?(1|on|true)",
     "error details are shown to the user (possible error message information exposure)"),
    # regex denial of service
    (None, r"(re\.(compile|match|search|fullmatch|findall|sub)|RegExp|Pattern\.(compile|matches)|preg_match\w*|\.matches)\s*\(.*"
           r"\([^()]*[+*][^()]*\)\s*([+*]|\{\d*,\d*\})",
     "regular expression with nested repetition (possible ReDoS)"),
    (["js"], r"/[^/\n]*\([^()/]*[+*][^()/]*\)\s*[+*][^/\n]*/[gimsuy]*\s*\.(test|exec)|\.(match|replace|search)\s*\(\s*/[^/\n]*\([^()/]*[+*][^()/]*\)\s*[+*]",
     "regular expression with nested repetition (possible ReDoS)"),
    # allocations sized by input
    (["java"], r"new\s+(byte|char|int|long)\s*\[\s*(Integer\.parseInt|Long\.parseLong|request\.)",
     "an array size comes from input -> is there a maximum? (possible resource exhaustion)"),
    (["python"], r"bytearray\s*\(\s*int\s*\(|\[[^\]]*\]\s*\*\s*int\s*\(",
     "a size comes from input -> is there a maximum? (possible resource exhaustion)"),
    (["js"], r"new\s+Array\s*\(\s*(Number|parseInt|req\.)|Buffer\.alloc\s*\(\s*(Number|parseInt|req\.)|\.limit\s*\(\s*(Number|parseInt)\s*\(\s*req\.",
     "a size or count comes from the request -> is there a maximum? (possible resource exhaustion)"),
    # redirects
    (["python"], r"redirect\s*\(\s*request\.", "redirect to a URL from the request (possible open redirect)"),
    (["js"], r"res\.redirect\s*\(\s*req\.|(window\.)?location(\.href)?\s*=\s*.*(searchParams|location\.(search|hash)|params\.get)",
     "redirect to a URL from the request (possible open redirect)"),
    (["java"], r"sendRedirect\s*\(.*getParameter", "redirect to a URL from the request (possible open redirect)"),
    (["php"], r"(?i)header\s*\(\s*['\"]\W*Location\s*:.*\$", "redirect to a URL held in a variable (possible open redirect)"),
    # outgoing requests (SSRF)
    (["python"], r"requests\.(get|post|put|delete|head|patch|request)\s*\(\s*(?![\"'])|urlopen\s*\(\s*(?![\"'])|httpx\.(get|post)\s*\(\s*(?![\"'])",
     "an outgoing request to a URL held in a variable -> can the user choose it? (possible SSRF)"),
    (["js"], r"\bfetch\s*\(\s*(?![\"'`])|axios\.(get|post|request)\s*\(\s*(?![\"'`])|\bhttps?\.get\s*\(\s*(?![\"'`])",
     "an outgoing request to a URL held in a variable -> can the user choose it? (possible SSRF)"),
    (["java"], r"new\s+URL\s*\(\s*(?!\")|URI\.create\s*\(\s*(?!\")|getForObject\s*\(\s*(?!\")|Jsoup\.connect\s*\(\s*(?!\")",
     "an outgoing request to a URL held in a variable -> can the user choose it? (possible SSRF)"),
    (["php", "c"], r"curl_init\s*\(\s*\$|CURLOPT_URL\s*,\s*[^\"'\s]",
     "an outgoing request to a URL held in a variable -> can the user choose it? (possible SSRF)"),
    # XML entities
    (["python"], r"resolve_entities\s*=\s*True|load_dtd\s*=\s*True|feature_external_ges", "XML parser with entities/DTDs enabled (possible XXE)"),
    (["php"], r"LIBXML_NOENT|LIBXML_DTDLOAD", "XML parsed with entity substitution (possible XXE)"),
    (["java", "js"], r"\b(?:getSession\(\s*(?:true|false)?\s*\)|session)\s*\.\s*(?:setAttribute|putValue)\s*\(",
     "a value is stored in the session -> can the user control it? (possible trust boundary violation)"),
    (["python"], r"\bsession\s*\[[^\]]+\]\s*=(?!=)",
     "a value is stored in the session -> can the user control it? (possible trust boundary violation)"),
    (["php"], r"\$_SESSION\s*\[[^\]]*\]\s*=(?!=)",
     "a value is stored in the session -> can the user control it? (possible trust boundary violation)"),
    (None, r"(?i)x[-_]forwarded[-_]for|x[-_]real[-_]ip",
     "this header is set by the client -> is it trusted for a security decision such as a rate limit "
     "or an IP check? (possible use of less trusted source)"),
    (["c"], r"XML_PARSE_NOENT|XML_PARSE_DTDLOAD", "XML parsed with entity substitution (possible XXE)"),
    (["js"], r"noent\s*:\s*true", "XML parsed with entity substitution (possible XXE)"),
    # deserialization and code execution gaps
    (["python"], r"yaml\.unsafe_load\s*\(|jsonpickle\.decode\s*\(|dill\.loads?\s*\(", "deserializes data -> is it trusted? (possible insecure deserialization)"),
    (["python"], r"render_template_string\s*\(|jinja2\.Template\s*\(", "a template is built from a string -> is user data part of it? (possible template injection)"),
    (["java"], r"new\s+(?:[\w$]+\.)*XMLDecoder\s*\(|\.fromXML\s*\(|enableDefaultTyping\s*\(", "deserializes data -> is it trusted? (possible insecure deserialization)"),
    (["java"], r"Class\.forName\s*\(\s*(?!\")|\.parseExpression\s*\(|ScriptEngine\w*\.eval\s*\(", "code or class chosen from a string -> is it user data? (possible code injection)"),
    (["js"], r"\bunserialize\s*\(", "unserialize on data (possible insecure deserialization)"),
    (["js"], r"vm\.run\w*\s*\(|setTimeout\s*\(\s*(?![\w(]*\s*=>)[\"'`]|setInterval\s*\(\s*[\"'`]", "runs a string as code (possible code injection)"),
    # file uploads
    (["php"], r"move_uploaded_file\s*\(", "an uploaded file is stored -> are its type and name checked? (possible unrestricted upload)"),
    (["python"], r"\.save\s*\(.*filename", "an uploaded file is saved with its own name -> are type and name checked? (possible unrestricted upload / path traversal)"),
    (["js"], r"\boriginalname\b", "an uploaded file keeps the user's file name (possible unrestricted upload / path traversal)"),
    (["java"], r"getSubmittedFileName\s*\(", "an uploaded file keeps the user's file name (possible unrestricted upload / path traversal)"),
    # mass assignment and prototype pollution
    (["js"], r"Object\.assign\s*\(\s*\w+\s*,\s*req\.(body|query)|\.\.\.\s*req\.body|\b(create|update|updateOne|insertOne|findOneAndUpdate|findByIdAndUpdate)\s*\(\s*(\{[^}]*\}\s*,\s*)?req\.body\s*[),]"
             r"|_\.(merge|extend|defaultsDeep|set|setWith)\s*\(.*req\.(body|query)|__proto__",
     "request data is copied into an object -> which fields can the user set? (possible mass assignment / prototype pollution)"),
    (["js"], r"\w+\[\s*\w+\s*\]\s*=\s*\w+\[\s*\w+\s*\]",
     "object keys are copied dynamically -> can a key be __proto__? (possible prototype pollution)"),
    (["python"], r"setattr\s*\(\s*\w+\s*,\s*\w+\s*,|__dict__\.update\s*\(|\*\*\s*request\.(json|form|get_json|values)",
     "attributes are set from data -> which fields can the user set? (possible mass assignment)"),
    (["php"], r"->fill\s*\(\s*\$_(POST|GET|REQUEST)|::create\s*\(\s*\$request->all\s*\(|\bextract\s*\(\s*\$_(POST|GET|REQUEST)",
     "request data is copied into an object or variables (possible mass assignment)"),
    # path traversal gaps
    (["python"], r"send_file\s*\(\s*(?![\"'])|send_from_directory\s*\(.*,\s*(?![\"'])\w+|open\s*\(\s*os\.path\.join\s*\(|\.extractall\s*\(",
     "a file path is built from a variable (possible path traversal)"),
    (["js"], r"\b(sendFile|readFile|readFileSync|createReadStream|writeFile|writeFileSync|unlink)\s*\(\s*(?![\"'`])",
     "a file path is built from a variable (possible path traversal)"),
    # XSS gaps
    (["php"], r"\b(echo|print)\b(?!.*htmlspecialchars|.*htmlentities).*(\.\s*\$\w+|\"[^\"]*\$\w+)",
     "a variable is printed into the page -> is it escaped? (possible XSS)"),
    # authorization decided by client data, unverified tokens
    (None, r"(?i)(\$_(GET|POST|REQUEST|COOKIE)|request\.|req\.(body|query|cookies|headers)|getParameter|getHeader).*(role|admin|permission|is_?admin)\w*['\"]?\]?\)?\s*(===?|==|\.equals\s*\()\s*['\"]?(admin|true|1|root)",
     "an access decision uses a value the user sends (possible incorrect authorization)"),
    (None, r"verify_signature['\"]?\s*:\s*False|algorithms\s*=\s*\[?\s*['\"]none|\bjwt\.decode\s*\(|verify\s*=\s*False\s*\).*jwt",
     "a token is decoded without verifying its signature (possible improper authentication)"),
    # objects returned whole
    (["js"], r"res\.(json|send)\s*\(\s*\w*[uU]ser\w*\s*\)", "a whole user object is returned -> does it include password hashes or tokens? (possible information exposure)"),
    (["python"], r"jsonify\s*\(.*__dict__|return\s+.*\.__dict__", "a whole object is returned -> does it include secrets? (possible information exposure)"),
    # races
    (["python", "js", "php", "java"], r"(?i)\bif\b.*\b\w*\.?(balance|stock|quantity|credit|credits|seats|inventory)\w*\s*>=?",
     "check-then-update of a shared value -> is it atomic (transaction or lock)? (possible race condition)"),
    # open redirect to a variable
    (["js"], r"res\.redirect\s*\(\s*(?![\"'`/])\w+\s*\)", "redirect to a URL held in a variable (possible open redirect)"),
    (["python"], r"\bredirect\s*\(\s*(?![\"']|url_for)\w+\s*\)", "redirect to a URL held in a variable (possible open redirect)"),
    # reflection, LDAP, XPath, XML strings
    (["java"], r"Class\.forName\s*\(.*\+", "a class is chosen from a string built with a variable (possible unsafe reflection)"),
    (None, r"[\"']\(\&?\(?\w+=\s*[\"']\s*(\+|\.)|\"\s*\+\s*\w+\s*\+\s*\"\)\(\w+=",
     "an LDAP filter is built with string concatenation (possible LDAP injection)"),
    (None, r"[\"']//\w+\[.*[\"']\s*(\+|\.)", "an XPath expression is built with string concatenation (possible XPath injection)"),
    (["python", "java", "js", "php"], r"[\"']<\w+>[\"']?\s*(\+|\.)\s*\$?\w+|[\"']<\w+><\w+>[\"']\s*(\+|\.)",
     "XML text is built with string concatenation (possible XML injection)"),
    # resources: array size from a length/size variable
    (["java"], r"new\s+(byte|char|int|long)\s*\[\s*\w*(len|length|size|count|num)\w*\s*\]",
     "an array size comes from a variable -> is there a maximum? (possible resource exhaustion)"),
    # cookies without the Secure flag
    (None, r"setSecure\s*\(\s*false\s*\)|secure\s*=\s*False|secure\s*:\s*false",
     "a cookie is sent without the Secure flag -> does it hold a session or token? (possible insecure cookie)"),
    # XPath compiled or evaluated from a variable
    (["java"], r"\.(compile|evaluate)\s*\(\s*(?![\"'])[a-z]\w*\s*[,)]", "an XPath/expression is compiled or evaluated from a variable -> is user data inside? (possible XPath injection)"),
    # fixed passwords compared in code
    (None, r"(?i)\b(strcmp|strncmp|strcasecmp|equals|equalsIgnoreCase|compare)\s*\(.*\b\w*(pass|pwd|pin|secret|token|key)\w*\b.*[\"'][^\"'\s]{4,}[\"']",
     "a secret is compared with a fixed string (possible hard-coded credentials)"),
    # loops that cannot end
    (["c", "java", "js"], r"\bfor\s*\(.*;\s*(\w+)\s*(>\s*-1|>=\s*0)\s*;\s*\1\s*\+\+", "loop condition can never become false (possible infinite loop)"),
    (["c"], r"\bsignal\s*\(\s*SIG\w+\s*,\s*\w+\s*\)", "a signal handler is installed -> does it touch data shared with other code? (possible race condition)"),
    # per-language gaps
    (["java"], r"getWriter\s*\(\s*\)\s*\.\s*(print|println|write|printf)\s*\(.*\+",
     "a value is written into the HTTP response -> is it escaped? (possible XSS)"),
    (["java"], r"new\s+(?:[\w$]+\.)*File(InputStream|OutputStream|Reader|Writer)?\s*\(.*\+|Paths\.get\s*\(.*\+|new\s+(?:[\w$]+\.)*File\s*\(\s*[\w.$]+\s*,\s*\w+\s*\)",
     "a file path is built from a variable (possible path traversal)"),
    (["c"], r"\bstrcat\s*\(.*(SELECT|INSERT|UPDATE|DELETE|WHERE)|\b(s|sn)printf\s*\(.*(SELECT|INSERT|UPDATE|DELETE|WHERE).*%s",
     "an SQL query is built with sprintf/strcat (possible SQL injection)"),
]

XPATH_FROM_VARIABLE = {
    "python": r"\.xpath\s*\(\s*(?:f[\"']|(?![\"'])[A-Za-z_])|etree\.XPath\s*\(\s*(?![\"'])",
    "js": r"\.evaluate\s*\(\s*(?![\"'`])\w+\s*,|\bxpath\.select1?\s*\(\s*(?![\"'`])",
    "php": r"->(xpath|query|evaluate)\s*\(\s*\$\w+\s*[,)]",
}

ID_LOOKUP = r"\b(findById|findByPk|get_or_404|getById|find_by_id|deleteById|findOneAndDelete|findByIdAndDelete|findOne|objects\.get|query\.get)\s*\("
ID_SOURCE = r"req\.(params|query|body)|request\.|getParameter|\$_(GET|POST|REQUEST)|@PathVariable|\b\w*_id\b|\b\w*Id\b"
CURRENT_USER = r"(?i)user|owner|current|session|auth|principal"
WEB_PY = r"\bfrom\s+(flask|django|fastapi|starlette|bottle)\b|@app\.(route|get|post)|\bHttpResponse\b"


def scan_common(lines: list[str], lang: str, code: str) -> list[Finding]:
    out: list[Finding] = []
    web_python = lang == "python" and re.search(WEB_PY, code)
    path_vars = []                      # Python names that hold a pathlib.Path ("base / name" builds a path)
    if lang == "python" and "pathlib" in code:
        path_vars = sorted(set(re.findall(r"^\s*(\w+)\s*=\s*(?:pathlib\.)?Path\s*\(", code, re.M))) or ["__none__"]
    has_httponly = re.search(r"(?i)httponly", code)
    has_ldap = re.search(r"(?i)\bldap", code)
    has_xxe_guard = re.search(r"disallow-doctype-decl|external-general-entities|SUPPORT_DTD|defusedxml", code)
    for no, line in enumerate(lines, start=1):
        if is_comment(line):
            continue
        for langs, pattern, msg in COMMON_CHECKS:
            if (langs is None or lang in langs) and re.search(pattern, line):
                out.append(Finding(no, "check", msg))
        if hardcoded_secret(line):
            out.append(Finding(no, "check", "a password, key or token is written in the code (possible hard-coded credentials)"))
        if re.search(r"[\"']http://(?!localhost|127\.|0\.0\.0\.0|\[::1\])", line) and re.search(SENSITIVE_WORD, line):
            out.append(Finding(no, "check", "sensitive data sent to a plain http:// URL (possible cleartext transmission)"))
        if re.search(SECRET_NAME, outside_strings(line), re.I):
            if lang == "c" and re.search(r"\bfprintf\s*\(\s*(?!stdout\b|stderr\b)\w+|\b(fputs|fwrite)\s*\(", line):
                out.append(Finding(no, "check",
                    "a password or secret is written to a file as plain text (possible cleartext storage)"))
            elif re.search(r"\b(log|logger|logging|console|syslog|LOG|LOGGER|print|printf|fprintf|System\.out)\b[\w.]*\s*\(", line):
                out.append(Finding(no, "check", "a secret appears in a log or print statement (possible sensitive data in logs)"))
        if (re.search(r"(?i)\b(hashlib\.sha(224|256|384|512)|sha(256|512)\s*\(|MessageDigest\.getInstance)", line)
                and re.search(r"(?i)pass(word|wd)?\b|\bpwd\b", outside_strings(line))):
            out.append(Finding(no, "check", "a password is hashed with a fast hash -> use bcrypt/argon2/scrypt/PBKDF2 (possible weak password hash)"))
        if re.search(r"(set_cookie|setcookie|res\.cookie|new\s+(?:[\w$]+\.)*Cookie|addCookie)\s*\(", line) and not has_httponly:
            out.append(Finding(no, "check", "a cookie is set without HttpOnly -> does it hold a session or token? (possible insecure cookie)"))
        if has_ldap and re.search(r"f\"\([^\"]*\w+='?\{|f'\([^']*\w+=\{|\"\([^\"]*\w+='?(%s|\{\}|\$\w+|\{\$)|'\([^']*\w+=(%s|\{\})|`\([^`]*\w+='?\$\{", line):
            out.append(Finding(no, "check", "an LDAP filter is built from a variable (possible LDAP injection)"))
        if re.search(XPATH_FROM_VARIABLE.get(lang, r"(?!x)x"), line) and (lang != "php" or "DOMXPath" in code or "->xpath" in code):
            out.append(Finding(no, "check",
                "an XPath expression is evaluated from a variable -> is user data inside? (possible XPath injection)"))
        if lang == "java" and not has_xxe_guard and re.search(
                r"(DocumentBuilderFactory|SAXParserFactory|XMLInputFactory|TransformerFactory|SchemaFactory)\.newInstance\s*\(", line):
            out.append(Finding(no, "check", "XML parser created without disabling DOCTYPE/external entities (possible XXE)"))
        if lang == "python" and re.search(
                r"\b(?:minidom|pulldom|sax|ElementTree|ET|cElementTree|expatbuilder|etree|defusedxml\.\w+)\."
                r"(?:parse|parseString|fromstring|XML|iterparse|make_parser)\s*\(", line) \
                and not (re.search(r"\blxml\b", code) and re.search(r"\betree\.", line)) \
                and not re.search(r"feature_external_ges|feature_external_pes|resolve_entities\s*=\s*True|"
                                  r"load_dtd\s*=\s*True|XMLParser\s*\([^)]*resolve", code):
            out.append(Finding(no, "safe", "XML is parsed with the Python standard library, which does not load "
                               "external entities by default (nothing in this file turns them on) -> protected against XXE"))
        if lang == "python" and path_vars and not re.match(r"\s*(#|import|from)\b", line):
            pm = re.search(r"(?:\bPath\s*\([^()]*\)|\b(" + "|".join(path_vars) + r"))\s*/\s*(?![\"'\d])[A-Za-z_]", line)
            if pm:
                out.append(Finding(no, "check", "a file path is built from a variable (possible path traversal)"))
        code_part = re.sub(r"\s(#|//).*$", "", line)          # without a trailing comment
        if re.search(ID_LOOKUP, code_part) and re.search(ID_SOURCE, code_part) and not re.search(CURRENT_USER, code_part):
            out.append(Finding(no, "check",
                "a record is loaded or changed by an ID -> does the code check that it belongs to the current user? (possible IDOR / missing authorization)"))
        returns_fstring = re.search(r"\breturn\s+f[\"']|make_response\s*\(\s*f[\"']|HttpResponse\s*\(\s*f[\"']", line) \
            and re.search(r"\{\w", line) \
            and (not re.search(r"\breturn\s+f[\"']", line) or re.search(r"<\w|</", line) or _py_in_handler(lines, no))
        returns_concat = re.search(r"\breturn\s+[\"'][^\"']*[\"']\s*\+|HttpResponse\s*\(.*\+\s*\w", line)
        appended_fstring = re.search(r"^\s*(\w+\s*\+=\s*\(?\s*)?f[\"'].*\{(?!\s*(escape|html\.escape|markupsafe))[a-zA-Z_]", line) \
            and not re.search(r"open\s*\(|path|\.join\s*\(", line) \
            and (re.search(r"(?i)^\s*\w*(resp|html|out|page|body|content|result)\w*\s*\+=", line)
                 or re.search(r"<\w|<br|</", line)
                 or (no > 1 and re.search(r"(?i)^\s*\w*(resp|html|out|page|body|content|result)\w*\s*\+=\s*\(\s*$", lines[no - 2])))
        if web_python and (returns_fstring or returns_concat or appended_fstring):
            out.append(Finding(no, "check",
                "a value is put into the HTTP response without escaping -> is it user data? (possible XSS)"))
        if lang == "c":
            if re.search(r"\b(malloc|calloc|realloc|strdup)\s*\(", line) and not re.search(r"\bfree\s*\(", code):
                out.append(Finding(no, "check", "memory is allocated but never freed in this file (possible memory leak)"))
            m = re.search(r"\b(memcpy|memmove|strncpy|strncat)\s*\(", line)
            if m:
                args = call_args(line, m.end() - 1)
                macro = re.fullmatch(r"\s*([A-Z_][A-Z0-9_]*)\s*(-\s*\d+)?\s*", args[2]) if len(args) >= 3 else None
                dest = re.search(r"(\w+)\s*$", args[0]) if args else None
                sized_by_macro = bool(macro and dest and re.search(
                    rf"\b{dest.group(1)}\s*\[\s*{macro.group(1)}\s*\]", code))
                if len(args) >= 3 and "sizeof" not in args[2] and not re.fullmatch(r"\s*\d+\s*", args[2]) \
                        and not sized_by_macro:
                    out.append(Finding(no, "check",
                        f"copy length comes from a variable ({args[2].strip()}) -> is it checked against the destination size? (possible buffer overflow)"))
            if re.search(r"\bfor\s*\(.*;\s*\w+\s*<=\s*[\w>.-]+", line):
                out.append(Finding(no, "check", "loop runs while index <= limit -> can it go one past the end? (possible off-by-one)"))
            am = re.match(r"\s*(?:[\w\s\*]+\s)?(\w+)\s*=\s*([^;=]+);", line)
            if am and "sizeof" not in line:
                var, expr = am.group(1), am.group(2)
                if re.search(r"[A-Za-z_]\w*(->\w+|\.\w+)?\s*\*\s*[A-Za-z_(]", expr) or re.search(r"[A-Za-z_]\w*(->\w+|\.\w+)?\s*-\s*\w", expr):
                    for later_no in range(no + 1, min(no + 16, len(lines) + 1)):
                        later = lines[later_no - 1]
                        if re.search(r"\b(malloc|calloc|realloc|alloca|memcpy|memmove|memset|read|fread|recv)\s*\(.*\b" + re.escape(var) + r"\b", later):
                            kind = "multiplication" if "*" in expr else "subtraction"
                            what = "overflow" if kind == "multiplication" else "go below zero"
                            out.append(Finding(no, "check",
                                f"a size is computed by {kind} -> can it {what}? (possible integer overflow/underflow); "
                                f"{var} is used on line {later_no}"))
                            break
            m = re.search(r"\b(system|popen|execl|execlp)\s*\(", line)
            if m:
                args = call_args(line, m.end() - 1)
                if args and args[0] and not is_string_literal(args[0]):
                    out.append(Finding(no, "check",
                        f"runs a shell command from a variable ({args[0]}) -> is user data inside? (possible command injection)"))
        if lang == "php" and re.search(r"\$_SESSION\s*\[[^\]]+\]\s*=", line) and re.search(r"password_verify|login", code, re.I) \
                and not re.search(r"session_regenerate_id", code):
            out.append(Finding(no, "check", "the user is stored in the session without a new session ID (possible session fixation)"))
        if lang in ("php", "python") and re.search(r"REQUEST_METHOD['\"]?\]\s*===?\s*['\"]POST|methods\s*=\s*\[[^\]]*POST|@app\.post\b", line) \
                and re.search(r"\$_SESSION|session\[|login_required|current_user", code) and not re.search(r"(?i)csrf", code):
            out.append(Finding(no, "check", "a state-changing POST handler uses the session but no CSRF token is checked (possible CSRF)"))
    return out


# ---------------------------------------------------------------
# Public functions
# ---------------------------------------------------------------
SCANNERS = {"c": scan_c, "python": scan_python, "php": scan_php, "java": scan_java, "js": scan_js}


# ---------------------------------------------------------------
# Value tracking: before a flagged line goes to the model, follow the
# variables used on it back through the code. If the value there is only
# a constant, or outside data that was turned into a number, checked
# against an allow-list or escaped in a way that fits that use, the line
# is reported as "protected" instead of "to check".
# Supported: Java, PHP and Python (one small interpreter for straight-line
# code with if/else, ternaries, switch/match, maps and lists).
# ---------------------------------------------------------------
@dataclass
class Val:
    kind: str                       # "const", "data" (may hold outside data) or "other" (objects, connections)
    prot: frozenset = frozenset()   # protections applied to the data
    why: str = ""                   # short reason, shown in the report
    value: object = None            # value of a constant: int, float, str, dict (map) or list
    src: object = False             # where outside data comes from: True (user or request), "llm" (a language model's
                                    # answer), "tool" (an agent tool's argument), "read" (file, database); False: unknown


DATA = Val("data")
SRC = Val("data", src=True)
LLM = Val("data", src="llm")
TOOL = Val("data", src="tool")
OTHER = Val("other")


def _src(vals):
    """The most direct source among some values."""
    found = [v.src for v in vals]
    return next((s for s in (True, "llm", "tool", "read") if any(f is s or f == s for f in found)), False)

# kind of use at a flagged line, from the "(possible ...)" text of the finding
SINK_OF_KIND = {
    "SQL injection": "sql", "command injection": "cmd", "code injection": "code",
    "template injection": "code", "LDAP injection": "ldap", "XPath injection": "xpath",
    "XML injection": "xml", "XSS": "xss", "path traversal": "path", "PHP file inclusion": "path",
    "unrestricted upload / path traversal": "path", "open redirect": "redirect",
    "NoSQL injection": "nosql", "SSRF": "url", "trust boundary violation": "trust",
    "HTTP header injection": "header", "log injection": "log",
}
ALL_SINKS = frozenset(SINK_OF_KIND.values())
# which protection makes which use safe
PROTECTS = {
    "number": ALL_SINKS, "allow-list": ALL_SINKS, "letters/digits only": ALL_SINKS,
    "HTML escaping": frozenset({"xss", "xml"}),
    "quote escaping": frozenset({"sql", "code"}),          # only inside a quoted string
    "shell escaping": frozenset({"cmd"}),
    "LDAP escaping": frozenset({"ldap"}),
    "XPath escaping": frozenset({"xpath"}),
    "file name only": frozenset({"path"}),
    "string type": frozenset({"nosql"}),
    "line breaks removed": frozenset({"header", "log"}),
}

NUMBER_CALL = re.compile(
    r"^(?:intval|floatval|boolval|int|float|abs|round|Integer\.parseInt|Integer\.valueOf|Long\.parseLong|"
    r"Long\.valueOf|Double\.parseDouble|Double\.valueOf|Float\.parseFloat|Short\.parseShort|"
    r"parseInt|parseFloat|Number|Math\.\w+)\s*\(")
NUMBER_CAST = re.compile(r"^\(\s*(int|integer|float|double|bool|boolean|long|short)\s*\)\s*")
SANITIZERS = [   # (call pattern at the start of the expression, protection)
    (r"(?:htmlspecialchars|htmlentities|esc_html|esc_attr|html\.escape|cgi\.escape|markupsafe\.escape|"
     r"escape_for_html|\w*escape_?html\w*|\w*html_?escape\w*|escape|bleach\.clean|"
     r"(?:[\w.]*\.)?(?:encodeForHTML|encodeForHTMLAttribute|escapeHtml\d?|escapeXml\d*|htmlEscape|forHtml\w*)|"
     r"he\.encode|DOMPurify\.sanitize|_\.escape)\s*\(", "HTML escaping"),
    (r"(?:mysqli?_real_escape_string|addslashes|pg_escape_string|pg_escape_literal|sqlite_escape_string|"
     r"\$\w+->quote|(?:[\w.]*\.)?encodeForSQL)\s*\(", "quote escaping"),
    (r"(?:escapeshellarg|escapeshellcmd|shlex\.quote|pipes\.quote|(?:[\w.]*\.)?encodeForOS)\s*\(", "shell escaping"),
    (r"(?:ldap_escape|escape_filter_chars|escape_dn_chars|(?:[\w.]*\.)?(?:encodeForLDAP|encodeForDN)|"
     r"LdapEncoder\.\w+)\s*\(", "LDAP escaping"),
    (r"(?:[\w.]*\.)?encodeForXPath\s*\(", "XPath escaping"),
    (r"(?:basename|os\.path\.basename|FilenameUtils\.getName|path\.basename)\s*\(", "file name only"),
    (r"(?:String|str)\s*\(", "string type"),
]
FILTER_PROT = {
    "FILTER_VALIDATE_INT": "number", "FILTER_VALIDATE_FLOAT": "number", "FILTER_SANITIZE_NUMBER_INT": "number",
    "FILTER_SANITIZE_SPECIAL_CHARS": "HTML escaping", "FILTER_SANITIZE_FULL_SPECIAL_CHARS": "HTML escaping",
    "FILTER_SANITIZE_MAGIC_QUOTES": "quote escaping", "FILTER_SANITIZE_ADD_SLASHES": "quote escaping",
}
READERS = re.compile(   # calls that bring outside data in
    r"\b(?:shell_exec|exec|system|passthru|popen|proc_open|fopen|fgets|fread|fgetc|file|file_get_contents|"
    r"stream_get_contents|unserialize|readline|readlines|getenv|input|raw_input|urlopen|recv|recvfrom|read|"
    r"readLine|readAllBytes|readObject|readUTF|nextLine|getParameter\w*|getHeader\w*|getCookies|"
    r"getQueryString|getInputStream|getReader|getPart\w*|getAttribute|nextElement|"
    r"fetch\w*|mysqli?_fetch_\w+|pg_fetch_\w+|json_decode|json\.loads?|loads?|yaml\.\w*load)\s*\(")
INPUT_WORDS = re.compile(
    r"\$_(?:GET|POST|REQUEST|COOKIE|SESSION|SERVER|FILES|ENV)\b|\brequest\b|\breq\.|\bsys\.argv\b|\bargv\b|"
    r"\bos\.environ\b|`")
# values a user sends directly (READERS also brings in files and database rows)
USER_INPUT = re.compile(
    r"\$_(?:GET|POST|REQUEST|COOKIE|SERVER|FILES)\b|php://input|\brequest\b|\breq\.|\bargv\b|\binput\s*\(|"
    r"\bgetParameter\w*\s*\(|\bgetHeader\w*\s*\(|\bgetCookies\s*\(|\bgetQueryString\s*\(|\brecv(?:from)?\s*\(|"
    r"\bparse_qsl?\s*\(|\bself\.rfile\b")

WEB_INPUT = re.compile(USER_INPUT.pattern.replace(r"\bargv\b|\binput\s*\(|", ""))
# --- language models: a file counts as an LLM program when it imports a known library or calls a model's HTTP address
LLM_URL = r"/(?:api/(?:chat|generate)|v1/(?:chat/completions|completions|messages|responses))\b"
LLM_LIB = re.compile(
    r"(?m)^\s*(?:from|import)\s+(?:[\w.]+(?:\s+as\s+\w+)?\s*,\s*)*(?:openai|anthropic|ollama|litellm|langchain\w*|langgraph|llama_index|llama_cpp|"
    r"transformers|google\.(?:generativeai|genai)|mistralai|cohere|groq|huggingface_hub|vllm|together|autogen\w*|"
    r"crewai|smolagents|pydantic_ai|agents|mcp|fastmcp)\b|^\s*from\s+google\s+import\s+genai\b|"
    r"[\"'](?:https?://[^\"'\s]*|\{[^}\"']*\})" + LLM_URL + r"|\+\s*[\"']" + LLM_URL)
LLM_CALL = re.compile(          # calls that return a model's answer (only looked at in LLM programs)
    r"\b(?:completions|responses|messages)\.(?:create|parse|stream)\s*\(|\bChatCompletion\.a?create\s*\(|"
    r"\.(?:a?invoke|generate_content\w*|chat_completion|create_chat_completion|text_generation|a?generate|chat|complete)\s*\(|"
    r"(?<!\w)a?completion\s*\(|\btokenizer\.(?:batch_)?decode\s*\(")
LINE_BREAK_CALL = re.compile(   # results that cannot contain a raw line break
    r"^(?:repr|ascii|json\.dumps|json_encode|JSON\.stringify|encodeURIComponent|rawurlencode|urlencode|"
    r"(?:urllib\.parse\.)?quote(?:_plus)?|(?:[\w.]*\.)?URLEncoder\.encode)\s*\(")
LINE_BREAK_REMOVED = re.compile(  # x.replace("\r", "").replace("\n", ""), x.replaceAll("[\r\n]", "_"), ...
    r"^(.+?)\s*\.replace\s*\(\s*['\"]\\[rn]['\"].*\.replace\s*\(\s*['\"]\\[rn]['\"]|"
    r"^(.+?)\s*\.replace(?:All)?\s*\(\s*[\"'/]\[?\^?[^\"'/]*\\{1,2}[rn][^\"'/]*[\"'/]|"
    r"^(?:re\.sub|preg_replace)\s*\(\s*r?['\"]/?\[?[^'\"]*\\[rn][^'\"]*['\"]\s*,\s*[^,]+,\s*(.+)\)$|"
    r"^str_replace\s*\(\s*(?:array\s*\(|\[)[^)\]]*\\[rn][^)\]]*[)\]]\s*,\s*[^,]+,\s*(.+)\)$", re.S)
KEYWORDS = {
    "if", "else", "elif", "and", "or", "not", "in", "is", "None", "True", "False", "null", "true", "false",
    "new", "return", "this", "self", "instanceof", "lambda", "for", "while", "case", "default", "class",
    "String", "Integer", "Object", "int", "long", "char", "boolean", "double", "float", "var", "let", "const",
}


def _split_top(text: str, seps: tuple[str, ...]):
    """Positions of separators that are outside strings and brackets."""
    out, depth, quote, i = [], 0, None, 0
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 2
                continue
            if ch == quote:
                quote = None
        elif ch in "\"'":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
        elif depth == 0:
            for s in seps:
                if text.startswith(s, i):
                    out.append((i, s))
                    break
        i += 1
    return out


def _strip_parens(text: str) -> str:
    text = text.strip().rstrip(";").strip()
    while text.startswith("(") and text.endswith(")"):
        depth = 0
        for i, ch in enumerate(text):
            depth += ch == "("
            depth -= ch == ")"
            if depth == 0 and i < len(text) - 1:
                return text
        text = text[1:-1].strip()
    return text


def _literal(text: str, lang: str):
    """The Python value of a literal, or raises ValueError."""
    t = text.strip()
    if lang == "php" and t.startswith('"') and re.search(r"\$[A-Za-z_{]", t):
        raise ValueError
    if lang == "python" and re.match(r"^[fF]['\"]", t):
        if "{" in t:
            raise ValueError
        t = t[1:]
    if re.fullmatch(r"'(?:[^'\\]|\\.)*'|\"(?:[^\"\\]|\\.)*\"", t, re.S):
        return t[1:-1]
    if re.fullmatch(r"-?\d+(\.\d+)?[lLfFdD]?", t):
        t = t.rstrip("lLfFdD")
        return float(t) if "." in t else int(t)
    if t in ("true", "True", "TRUE"):
        return True
    if t in ("false", "False", "FALSE"):
        return False
    if t in ("null", "None", "NULL"):
        return None
    raise ValueError


def _safe_eval(expr: str):
    """Evaluates arithmetic and comparisons of numbers only."""
    tree = ast.parse(expr, mode="eval")
    allowed = (ast.Expression, ast.BinOp, ast.UnaryOp, ast.Compare, ast.BoolOp, ast.Constant,
               ast.Add, ast.Sub, ast.Mult, ast.Div, ast.FloorDiv, ast.Mod, ast.USub, ast.UAdd, ast.Not,
               ast.Gt, ast.GtE, ast.Lt, ast.LtE, ast.Eq, ast.NotEq, ast.And, ast.Or)
    for node in ast.walk(tree):
        if not isinstance(node, allowed) or (isinstance(node, ast.Constant) and not isinstance(node.value, (int, float, str))):
            raise ValueError
    return eval(compile(tree, "<cond>", "eval"), {"__builtins__": {}}, {})


def _merge(a: Val, b: Val) -> Val:
    if a.kind == "const" and b.kind == "const":
        return Val("const", value=a.value if a.value == b.value else None, why=a.why or b.why)
    if a.kind == "data" and b.kind == "data":
        prot = a.prot & b.prot
        return Val("data", prot, a.why if prot else "", src=_src((a, b)))
    if a.kind == "data" or b.kind == "data":
        return a if a.kind == "data" else b          # the constant branch adds no risk
    return OTHER


def _merge_env(e1: dict, e2: dict) -> dict:
    out = {}
    for k in set(e1) | set(e2):
        if k in e1 and k in e2:
            out[k] = _merge(e1[k], e2[k])
        else:
            out[k] = e1.get(k) or e2.get(k)
    return out


class Tracker:
    """Runs a very small abstract interpreter over Java, PHP or Python code."""

    def __init__(self, lang: str, code: str):
        self.lang = lang
        self.code = code
        self.snapshots: dict[int, dict] = {}
        self.funcs: dict[str, tuple] = {}
        self.depth = 0
        self.known_calls: dict = {}
        self.llm = lang == "python" and bool(LLM_LIB.search(code))
        # exact steps added in 0.6.4 (early exits, containers, with/for): on in LLM programs and for the new
        # rules (class Flow); the older rules keep their measured behaviour everywhere else
        self.precise = self.llm
        self.llm_urls = re.findall(r"(?m)^\s*(\w+)\s*=\s*f?[\"'][^\"'\n]*" + LLM_URL, code) if self.llm else []

    # ----- variables -------------------------------------------------
    def without_strings(self, text: str) -> str:
        """Code with string contents removed; keeps PHP "...$x..." and Python f"{x}" references."""
        out, i = [], 0
        while i < len(text):
            ch = text[i]
            if ch in "\"'`":
                j = i + 1
                while j < len(text) and text[j] != ch:
                    j += 2 if text[j] == "\\" else 1
                body = text[i + 1:j]
                if self.lang == "php" and ch == '"':
                    out.append(" " + body + " ")
                elif self.lang == "python" and re.search(r"[fF][rR]?$|[rR][fF]$", text[max(0, i - 2):i]):
                    out.append(" " + " ".join(re.findall(r"\{([^{}]*)\}", body)) + " ")
                elif ch == "`":
                    out.append(" " + " ".join(re.findall(r"\$\{([^{}]*)\}", body)) + " ")
                else:
                    out.append(' "" ')
                i = j + 1
            else:
                out.append(ch)
                i += 1
        return "".join(out)

    def var_refs(self, text: str) -> list[str]:
        text = self.without_strings(text)
        if self.lang == "php":
            return re.findall(r"\$(\w+)(?!\s*\()", text)
        names = re.findall(r"(?<![\w.$])([A-Za-z_]\w*)\b(?!\s*\()", text)
        skip = {"java", "javax", "jakarta", "org", "com", "net", "android", "sun", "os", "sys", "re", "math", "json"} \
            if self.lang in ("java", "python") else set()
        return [n for n in names if n not in KEYWORDS and n not in skip and not re.fullmatch(r"[A-Z][A-Z0-9_]+", n)]

    def lookup(self, name: str, env: dict) -> Val:
        if name in env:
            return env[name]
        if self.lang != "php" and re.fullmatch(r"[A-Z][A-Z0-9_]+", name):
            return Val("const")                          # an ALL_CAPS name the file never assigns: a constant
        if self.lang != "php" and name[:1].isupper():
            return OTHER                                 # class or type name
        if name in ("request", "req", "argv", "_GET", "_POST", "_REQUEST", "_COOKIE", "_SERVER", "_FILES"):
            return SRC
        return DATA                                      # unknown names may hold outside data

    def is_llm(self, text: str) -> bool:
        """The expression asks a language model or reads its answer."""
        if not self.llm:
            return False
        if re.search(r"\[\s*[\"']generated_text[\"']\s*\]", text) or LLM_CALL.search(self.without_strings(text)):
            return True
        return bool(re.search(r"\b(?:post|request|stream|urlopen|Request)\s*\(", text)
                    and (re.search(LLM_URL, text) or any(re.search(rf"\b{u}\b", text) for u in self.llm_urls)))

    # ----- expressions -----------------------------------------------
    def eval_cond(self, cond: str, env: dict):
        """True / False if the condition only uses known numbers, else None."""
        text = _strip_parens(cond)
        def repl(m):
            name = m.group(1) or m.group(2)
            v = env.get(name)
            if v is not None and v.kind == "const" and isinstance(v.value, (int, float)) and not isinstance(v.value, bool):
                return str(v.value)
            raise ValueError
        try:
            expr = re.sub(r"\$(\w+)|\b([A-Za-z_]\w*)\b", repl, text)
            expr = expr.replace("&&", " and ").replace("||", " or ").replace("!=", "≠").replace("!", " not ").replace("≠", "!=")
            if self.lang == "java":
                expr = re.sub(r"(?<![/])/(?![/])", "//", expr)
            return bool(_safe_eval(expr))
        except Exception:
            return None

    def guard(self, cond: str, env: dict):
        """(variable, protection, negated) when the condition lets only safe values through."""
        g = self._guard(cond, env)
        if g and self.precise and re.search(r"\band\b|&&" if g[2] else r"\bor\b|\|\|", self.without_strings(cond)):
            return None                                 # "x not in OK and y": passing the test does not prove x
        return g

    def _guard(self, cond: str, env: dict):
        c = cond
        found = None
        for pattern, prot in (
                (r"in_array\s*\(\s*\$(\w+)\s*,", "allow-list"),
                (r"\b(\w+)\s+(?:not\s+)?in\s+[\[(\w]", "allow-list"),
                (r"\w+\.contains\s*\(\s*(\w+)\s*\)", "allow-list"),
                (r"(?:is_numeric|ctype_digit|is_int|is_float)\s*\(\s*\$(\w+)", "number"),
                (r"\b(\w+)\.isdigit\(\)", "number"),
                (r"(?:ctype_alnum|ctype_alpha)\s*\(\s*\$(\w+)", "letters/digits only"),
                (r"\b(\w+)\.(?:isalnum|isalpha)\(\)", "letters/digits only")):
            m = re.search(pattern, c)
            if m:
                found = (m, m.group(1), prot)
                break
        if not found:
            m = re.search(r"preg_match\s*\(\s*(\$\w+|['\"][^'\"]*['\"])\s*,\s*\$(\w+)", c) \
                or re.search(r"re\.(?:full)?match\s*\(\s*(r?['\"][^'\"]*['\"])\s*,\s*(\w+)", c)
            m2 = re.search(r"(\w+)\.matches\s*\(\s*(\"[^\"]*\")", c)
            pattern, var = (m.group(1), m.group(2)) if m else ((m2.group(2), m2.group(1)) if m2 else (None, None))
            if pattern:
                if pattern.startswith("$"):
                    pv = env.get(pattern[1:])
                    pattern = pv.value if pv is not None and isinstance(pv.value, str) else ""
                body = re.sub(r"^r?['\"]|['\"]$", "", pattern).strip("/")
                body = re.sub(r"/[imsxuU]*$", "", body)
                if self.precise and re.search(r"re\.fullmatch|\.matches", c):
                    body = "^" + body.lstrip("^").rstrip("$") + "$"      # these match the whole text anyway
                if re.fullmatch(r"\^?\[[\w\-\\]*\][*+]?(\{\d+(,\d*)?\})?\$?|\^?\\[dw][*+]?\$?|\^\[0-9\][*+]\$", body) \
                        and body.startswith("^") and body.endswith("$"):
                    found = (m or m2, var.lstrip("$"), "letters/digits only")
        if not found:
            m = re.search(r"\$?(\w+)\s*===?\s*['\"]", c) or re.search(r"['\"]\s*===?\s*\$?(\w+)", c)
            if m and "||" not in c and " or " not in c:
                found = (m, m.group(1), "allow-list")
        if not found:
            return None
        m, var, prot = found
        before, after = c[:m.start()], c[m.end():]
        negated = bool(re.search(r"(!|\bnot)\s*\(?\s*$", before)) or " not in " in m.group(0) \
            or bool(re.match(r"[^()]*\)?\s*(===?\s*(0|false|FALSE)|!==?\s*(1|true|TRUE))", after))
        return var, prot, negated

    def context_ok(self, prot: str, expr: str, name: str) -> bool:
        """Quote escaping works only inside quotes, HTML escaping only in HTML text or quoted attributes."""
        token = ("$" + name) if self.lang == "php" else name
        positions = [m.start() for m in re.finditer(re.escape(token) + r"\b", expr)]
        if not positions:
            return True
        for pos in positions:
            before, after = expr[:pos], expr[pos + len(token):]
            if prot == "quote escaping":
                b = re.sub(r"[\s.+{]*[\"']?[\s.+]*$", "", before) if not re.search(r"'\{?$", before) else "'"
                a = re.sub(r"^[\s.+}]*[\"']?[\s.+]*", "", after) if not re.match(r"^\}?'", after) else "'"
                fmt = re.search(r"sprintf\s*\(\s*([\"'])(.*?)\1", expr)
                if fmt and pos > fmt.end():
                    if not re.search(r"'%[sd]'", fmt.group(2)) or re.search(r"(?<!')%s(?!')", fmt.group(2)):
                        return False
                    continue
                if not (b.endswith("'") and a.startswith("'")) and not (b.endswith('"') and a.startswith('"')):
                    return False
            elif prot == "HTML escaping":
                if not html_text_context(before):
                    return False
        return True

    def eval_expr(self, text: str, env: dict) -> Val:
        t = _strip_parens(text)
        if self.precise and self.lang == "python":
            t = re.sub(r"^await\s+", "", t)
        if not t:
            return Val("const", value="")
        # ternary
        if self.lang == "python":
            parts = _split_top(t, (" if ", " else "))
            if len(parts) == 2 and parts[0][1] == " if " and parts[1][1] == " else ":
                a, cond, b = t[:parts[0][0]], t[parts[0][0] + 4:parts[1][0]], t[parts[1][0] + 6:]
                return self.choose(cond, a, b, env)
        else:
            q = [p for p in _split_top(t, ("?", ":")) if not t.startswith("::", p[0]) and not t.startswith("?:", p[0])
                 and not (p[1] == ":" and p[0] > 0 and t[p[0] - 1] == ":")]
            if len(q) >= 2 and q[0][1] == "?" and ":" in [s for _, s in q[1:]]:
                colon = next(p for p, s in q[1:] if s == ":")
                return self.choose(t[:q[0][0]], t[q[0][0] + 1:colon], t[colon + 1:], env)
        try:
            return Val("const", value=_literal(t, self.lang))
        except ValueError:
            pass
        if self.lang != "php" and re.fullmatch(r"(?:[A-Za-z_]\w*\.)+[A-Z][A-Z0-9_]+", t):
            return Val("const")                          # Utils.TESTFILES_DIR, settings.UPLOAD_DIR: configuration
        bare_name = re.fullmatch(r"\$?([A-Za-z_]\w*)", t)
        if bare_name and bare_name.group(1) not in KEYWORDS:
            return self.lookup(bare_name.group(1), env)
        # casts and number conversions
        m = NUMBER_CAST.match(t)
        if m:
            inner = self.eval_expr(t[m.end():], env)
            return inner if inner.kind != "data" else Val("data", inner.prot | {"number"}, f"cast to {m.group(1)}", src=inner.src)
        if self.lang == "java":
            t2 = re.sub(r"^\(\s*[A-Z]\w*(?:\[\])?\s*\)\s*", "", t)
            if t2 != t:
                return self.eval_expr(t2, env)
        m = NUMBER_CALL.match(t)
        if m and t.endswith(")"):
            inner = self.eval_expr(t[m.end():-1].split(",")[0], env)
            return inner if inner.kind != "data" else Val("data", inner.prot | {"number"}, f"{m.group(0).rstrip('( ')}() makes it a number", src=inner.src)
        m = re.match(r"^filter_var\s*\((.*),\s*(FILTER_\w+)", t)
        if m:
            inner = self.eval_expr(m.group(1), env)
            p = FILTER_PROT.get(m.group(2))
            if inner.kind == "data" and p:
                return Val("data", inner.prot | {p}, f"filter_var(..., {m.group(2)})", src=inner.src)
            return inner if inner.kind != "data" else Val("data", frozenset(), "", src=inner.src)
        m = re.match(r"^sprintf\s*\(\s*([\"'])(.*?)\1\s*,(.*)\)$", t, re.S)
        if m and re.fullmatch(r"[^%]*(?:%[dfu][^%]*)+", m.group(2)) and "%s" not in m.group(2):
            inner = self.eval_expr(m.group(3), env)
            return inner if inner.kind != "data" else Val("data", inner.prot | {"number"}, "sprintf %d makes it a number", src=inner.src)
        for pattern, prot in SANITIZERS:
            m = re.match(r"(?:[\w$]+(?:\(\s*\))?\s*(?:\.|->|::)\s*)*" + pattern, t)
            if m and t.endswith(")"):
                args = call_args(t, m.end() - 1)
                inner = self.eval_expr(args[0] if args else "", env)
                if inner.kind != "data":
                    return inner
                if prot == "string type" and self.lang != "js":
                    return inner
                name = re.match(r"[\w.$>-]+", t).group(0)
                return Val("data", inner.prot | {prot}, f"{name.split('.')[-1]}()", src=inner.src)
        if self.precise:
            if re.fullmatch(r"(?:len|strlen|count)\s*\([^()]*(?:\([^()]*\))?[^()]*\)|[\w$.]+\.(?:length|size|hashCode)(?:\(\s*\))?", t):
                return OTHER                            # a length is a number, whatever the text holds
            m = LINE_BREAK_REMOVED.match(t)
            inner = next((g for g in m.groups() if g), "") if m else \
                (call_args(t, t.index("("))[:1] or [""])[0] if LINE_BREAK_CALL.match(t) and t.endswith(")") else ""
            if inner:
                v = self.eval_expr(inner, env)
                return v if v.kind != "data" else Val("data", v.prot | {"line breaks removed"}, "line breaks are removed or encoded", src=v.src)
        m = re.match(r"^str_replace\s*\(", t)
        if m:
            args = call_args(t, m.end() - 1)
            if len(args) >= 3:
                inner = self.eval_expr(args[2], env)
                if inner.kind == "data" and all(re.search(re.escape(ch), self.code) for ch in ("'*'", "'('", "')'")):
                    return Val("data", inner.prot | {"LDAP escaping"}, "str_replace() escapes the LDAP characters", src=inner.src)
                return inner
        m = re.match(r"^preg_replace\s*\(\s*(['\"])(.*?)\1\s*,\s*['\"]['\"]\s*,(.*)\)$", t)
        if m:
            inner = self.eval_expr(m.group(3), env)
            if inner.kind == "data" and re.fullmatch(r"/\\W/\w*|/\[\^a-zA-Z0-9_?\]\+?/\w*", m.group(2)):
                return Val("data", inner.prot | {"letters/digits only"}, "preg_replace removes all but letters and digits", src=inner.src)
            return inner
        if self.lang == "php":
            m = re.fullmatch(r"\$(\w+)\s*[+*-]\s*[\d.]+|[\d.]+\s*[+*]\s*\$(\w+)", t)
            if m:
                inner = self.lookup(m.group(1) or m.group(2), env)
                return inner if inner.kind != "data" else Val("data", inner.prot | {"number"}, "arithmetic makes it a number", src=inner.src)
        # maps, lists and characters
        m = re.fullmatch(r"(\w+)\.get\(\s*(\"[^\"]*\"|\d+)\s*\)|\$?(\w+)\[\s*('[^']*'|\"[^\"]*\"|-?\d+)\s*\]", t)
        if m:
            name, key = (m.group(1), m.group(2)) if m.group(1) else (m.group(3), m.group(4))
            box = self.lookup(name, env)
            k = _literal(key, "java")
            if box.kind == "const" and isinstance(box.value, dict) and k in box.value:
                return box.value[k]
            if box.kind == "const" and isinstance(box.value, (list, str)) and isinstance(k, int) and -len(box.value) <= k < len(box.value):
                item = box.value[k]
                return item if isinstance(item, Val) else Val("const", value=item)
            return box if box.kind == "data" else (DATA if box.kind == "const" else box)
        m = re.fullmatch(r"(\w+)\.charAt\((\d+)\)", t)
        if m:
            s = self.lookup(m.group(1), env)
            if s.kind == "const" and isinstance(s.value, str) and int(m.group(2)) < len(s.value):
                return Val("const", value=s.value[int(m.group(2))])
            return s
        # calls of functions defined in the same file
        m = re.fullmatch(r"(?:new\s+\w+\(\)\.|this\.|self\.)?(\w+)\s*\((.*)\)", t, re.S)
        if m and m.group(1) in self.funcs and self.depth < 3:
            return self.call(m.group(1), call_args(t, t.index("(", m.start(1))), env)
        if re.match(r"^\[\s*\]$|^new\s+[\w.]*(?:List|Vector|Stack)\b", t):
            return Val("const", value=[])
        if re.match(r"^\{\s*\}$|^new\s+[\w.]*Map\b|^array\(\s*\)$|^dict\(\s*\)$", t):
            return Val("const", value={})
        # concatenation, interpolation and formatting: judge each piece in its place
        pieces = self.pieces(t)
        if pieces is not None:
            return self.join_pieces(pieces, env)
        if self.precise:
            m = re.fullmatch(r"\$?([A-Za-z_]\w*)\s*(?:\[[^\[\]]+\]|\.get\s*\([^()]*\))", t, re.S)
            if m and not INPUT_WORDS.search(m.group(1)):    # TABLE[name]: the value is the table's, not the name's
                box = self.lookup(m.group(1), env)
                return Val("const") if box.kind == "const" else box
        if self.is_llm(t):
            return LLM
        # anything else
        if INPUT_WORDS.search(t) or READERS.search(t) or (self.precise and USER_INPUT.search(t)):
            if not self.precise or USER_INPUT.search(t):
                return SRC
            return Val("data", src=_src([self.lookup(n, env) for n in self.var_refs(t)]) or "read")
        bare = self.without_strings(t)
        mcall = re.search(r"(?:->|\.)\s*(\w+)\s*\(", t)
        if mcall and mcall.group(1) in self.funcs and self.depth < 3 and t.rstrip().endswith(")"):
            return self.call(mcall.group(1), call_args(t, mcall.end() - 1), env)
        refs = self.var_refs(t)
        vals = [self.lookup(r, env) for r in refs]
        method = re.search(r"(->|\.)\s*\w+\s*\(", bare)
        free = re.search(r"(?<![\w.>$])[A-Za-z_]\w*\s*\(", bare)
        if not refs:
            if method or free:
                return OTHER
            try:
                return Val("const", value=_safe_eval(t))
            except Exception:
                words = [w for w in re.findall(r"[A-Za-z_]\w*", bare) if w not in KEYWORDS]
                return DATA if words else Val("const")
        datas = [v for v in vals if v.kind == "data"]
        if not datas:
            return Val("const") if all(v.kind == "const" for v in vals) else OTHER
        if method or free:
            return Val("data", src=_src(datas))   # unknown call: protection is not kept
        prot = datas[0].prot
        for v in datas[1:]:
            prot = prot & v.prot
        return Val("data", prot, datas[0].why if prot else "", src=_src(datas))

    def pieces(self, t: str):
        """Splits a string-building expression into [("lit", text) | ("expr", code)], or None."""
        m = re.match(r"^sprintf\s*\(\s*([\"'])(.*?)\1\s*,(.*)\)$", t, re.S)
        if m:
            args = call_args("(" + m.group(3) + ")", 0)
            out, k = [], 0
            for part in re.split(r"(%[-+ 0#]*\d*(?:\.\d+)?[sdfu])", m.group(2)):
                if re.fullmatch(r"%[-+ 0#]*\d*(?:\.\d+)?[sdfu]", part):
                    arg = args[k] if k < len(args) else ""
                    out.append(("num", arg) if part[-1] in "dfu" else ("expr", arg))
                    k += 1
                elif part:
                    out.append(("lit", part))
            return out
        ops = (".",) if self.lang == "php" else ("+",)
        cuts = []
        for pos, op in _split_top(t, ops):
            if op == "." and (re.match(r"\d", t[pos + 1:pos + 2]) and re.match(r"\d", t[pos - 1:pos]) or t.startswith(".=", pos)
                              or t.startswith("..", pos) or t[pos - 1:pos] == "."):
                continue
            if op == "+" and (t.startswith("++", pos) or t.startswith("+=", pos) or t[pos - 1:pos] == "+"):
                continue
            cuts.append(pos)
        parts, last = [], 0
        for c in cuts:
            parts.append(t[last:c])
            last = c + 1
        parts.append(t[last:])
        parts = [x.strip() for x in parts if x.strip()]
        out = []
        for part in parts:
            q = re.match(r"^([fF]?[rR]?|[rR]?[fF]?)([\"'`])(.*)\2$", part, re.S)
            if not q or (len(parts) == 1 and not re.search(r"\$[A-Za-z_{]|\{|\$\{", q.group(3))):
                if len(parts) == 1:
                    return None
                out.append(("expr", part))
                continue
            prefix, quote, body = q.groups()
            if self.lang == "php" and quote == '"':
                for piece in re.split(r"(\{?\$\w+(?:\[[^\]]*\]|->\w+)?\}?)", body):
                    if piece.startswith(("$", "{$")):
                        out.append(("expr", piece.strip("{}")))
                    elif piece:
                        out.append(("lit", piece))
            elif self.lang == "python" and "f" in prefix.lower():
                for piece in re.split(r"(\{[^{}]*\})", body):
                    if piece.startswith("{") and piece.endswith("}"):
                        out.append(("expr", piece[1:-1].split("!")[0].split(":")[0]))
                    elif piece:
                        out.append(("lit", piece))
            elif quote == "`":
                for piece in re.split(r"(\$\{[^{}]*\})", body):
                    if piece.startswith("${"):
                        out.append(("expr", piece[2:-1]))
                    elif piece:
                        out.append(("lit", piece))
            else:
                out.append(("lit", body))
        return out if len(out) > 1 or (out and out[0][0] != "lit") else None

    def join_pieces(self, pieces: list, env: dict, html_prefix: str = "") -> Val:
        content, datas, consts_only = "", [], True
        for typ, text in pieces:
            if typ == "lit":
                content += text
                continue
            v = self.eval_expr(text, env)
            if typ == "num" and v.kind == "data":
                v = Val("data", v.prot | {"number"}, "a %d format makes it a number", src=v.src)
            if v.kind == "data":
                prot = set(v.prot)
                if "quote escaping" in prot:
                    plain = re.sub(r"\\.", "", content)
                    if plain.count("'") % 2 == 0 and plain.count('"') % 2 == 0:
                        prot.discard("quote escaping")
                if "HTML escaping" in prot and not html_text_context(html_prefix + content):
                    prot.discard("HTML escaping")
                datas.append(Val("data", frozenset(prot), v.why, src=v.src))
                consts_only = False
            elif v.kind == "other":
                consts_only = False
            content += "\x00"
        if not datas:
            return Val("const") if consts_only else OTHER
        prot = datas[0].prot
        for v in datas[1:]:
            prot = prot & v.prot
        why = next((v.why for v in datas if v.why), "")
        return Val("data", prot, why if prot else "", src=_src(datas))

    def choose(self, cond: str, a: str, b: str, env: dict) -> Val:
        res = self.eval_cond(cond, env)
        if res is True:
            return self.eval_expr(a, env)
        if res is False:
            return self.eval_expr(b, env)
        va, vb = self.eval_expr(a, env), self.eval_expr(b, env)
        g = self.guard(cond, env)
        if g:
            var, prot, negated = g
            side, val = (b, vb) if negated else (a, va)
            if val.kind == "data" and re.fullmatch(r"\s*\$?" + re.escape(var) + r"\s*", side):
                val = Val("data", val.prot | {prot}, f"checked against an {prot}" if prot == "allow-list" else f"checked: {prot}", src=val.src)
                va, vb = (va, val) if negated else (val, vb)
        return _merge(va, vb)

    def call(self, name: str, args: list[str], env: dict) -> Val:
        params, body = self.funcs[name]
        inner = {p: self.eval_expr(a, env) for p, a in zip(params, args)}
        key = (name, self.depth, repr(inner)) if self.precise else None      # same call, same answer: saves time
        if key in self.known_calls:
            return self.known_calls[key]
        self.depth += 1
        ret = self.run(body, inner, record=False)
        self.depth -= 1
        ret = ret if ret is not None else DATA
        if key:
            self.known_calls[key] = ret
        return ret

    # ----- statements ------------------------------------------------
    def assign(self, stmt: str, env: dict):
        s = stmt.strip().rstrip(";").strip()
        if self.lang == "php":
            m = re.match(r"^\$(\w+)\s*(=|\+=|-=|\*=|\.=)(?!=)\s*(.+)$", s, re.S)
            m2 = re.match(r"^\$(\w+)\s*\[\s*(['\"][^'\"]*['\"]|\d*)\s*\]\s*=(?!=)\s*(.+)$", s, re.S)
            m3 = re.match(r"^settype\s*\(\s*\$(\w+)\s*,\s*['\"](int|integer|float|double)['\"]", s)
            m4 = re.match(r"^(?:exec|system)\s*\([^,]+,\s*\$(\w+)", s)
        else:
            m = re.match(r"^(?:final\s+)?(?:[\w.$]+(?:<[^=]*?>)?(?:\[\])*\s+)?(\w+)\s*(=|\+=|-=|\*=)(?!=)\s*(.+)$", s, re.S)
            m2 = re.match(r"^(\w+)\s*\[\s*(['\"][^'\"]*['\"]|\d+)\s*\]\s*=(?!=)\s*(.+)$", s, re.S)
            m3 = m4 = None
        if m3:
            v = self.lookup(m3.group(1), env)
            env[m3.group(1)] = v if v.kind != "data" else Val("data", v.prot | {"number"}, "settype() makes it a number", src=v.src)
            return
        if m4:
            env[m4.group(1)] = SRC
        if m2:
            box = env.get(m2.group(1))
            if box is not None and box.kind == "const" and isinstance(box.value, dict):
                key = m2.group(2).strip()
                if key:
                    box.value[_literal(key, "java")] = self.eval_expr(m2.group(3), env)
                else:
                    ints = [k for k in box.value if isinstance(k, int)]
                    box.value[max(ints) + 1 if ints else 0] = self.eval_expr(m2.group(3), env)
            elif box is not None and box.kind == "const" and isinstance(box.value, list) and m2.group(2).strip().isdigit():
                idx = int(m2.group(2))
                if idx < len(box.value):
                    box.value[idx] = self.eval_expr(m2.group(3), env)
            return
        if m:
            name, op, rhs = m.group(1), m.group(2), m.group(3)
            if name in KEYWORDS:
                return
            v = self.eval_expr(rhs, env)
            if op != "=":
                old = self.lookup(name, env)
                if op in ("+=", "-=", "*=") and self.lang == "php" and re.fullmatch(r"\s*[\d.]+\s*", rhs):
                    v = old if old.kind != "data" else Val("data", old.prot | {"number"}, "arithmetic makes it a number", src=old.src)
                else:
                    v = _merge(old, v) if old.kind == v.kind == "const" else (old if v.kind != "data" else Val("data", src=_src((v, old))))
            env[name] = Val(v.kind, v.prot, v.why, src=v.src, value=dict(v.value) if isinstance(v.value, dict) else
                            (list(v.value) if isinstance(v.value, list) else v.value))
            return
        # container methods
        m = re.match(r"^(\w+)\.(put|add|append|pop|remove|clear)\s*\((.*)\)$", s, re.S)
        if m:
            box = env.get(m.group(1))
            if box is None or box.kind != "const" or not isinstance(box.value, (dict, list)):
                return
            args = call_args(s, s.index("(", m.start(2)))
            op = m.group(2)
            try:
                if op == "put" and isinstance(box.value, dict) and len(args) == 2:
                    box.value[_literal(args[0], "java")] = self.eval_expr(args[1], env)
                elif op in ("add", "append") and isinstance(box.value, list) and len(args) == 1:
                    box.value.append(self.eval_expr(args[0], env))
                elif op in ("pop", "remove") and isinstance(box.value, list):
                    idx = int(args[0]) if args and args[0].strip() else -1
                    box.value.pop(idx)
                elif op == "clear":
                    box.value.clear()
            except (ValueError, IndexError, TypeError):
                env[m.group(1)] = DATA

    def unknown_assignments(self, header: str, env: dict):
        """Variables set inside a condition or loop header become unknown (may hold outside data)."""
        h = self.without_strings(header or "")
        if self.lang == "php":
            names = re.findall(r"\$(\w+)\s*(?:=(?!=)|:=)", h) + re.findall(r"\bas\s+(?:\$\w+\s*=>\s*)?\$(\w+)", h) \
                + re.findall(r"=>\s*\$(\w+)", h)
        else:
            names = re.findall(r"(?<![=!<>])\b(\w+)\s*(?::=|=(?!=))", h) + re.findall(r"\b(\w+)\s*:(?!:)", h) \
                + re.findall(r"^\s*for\s+([\w, ]+?)\s+in\b", h) + re.findall(r"\bas\s+(\w+)", h)
        unknown = SRC if (INPUT_WORDS.search(header or "") or READERS.search(header or "")) else DATA
        if self.precise and self.lang == "python":
            m = re.match(r"^\s*(?:async\s+)?(?:for\s+[\w, ()]+?\s+in\s+(.+)|with\s+(.+)\s+as\s+\w+)\s*:\s*$", header or "", re.S)
            if m:
                v = self.eval_expr(m.group(1) or m.group(2), env)
                unknown = Val("data", src=v.src) if v.kind == "data" else OTHER
        for group in names:
            for n in re.split(r"[,\s]+", group):
                if n and n not in KEYWORDS:
                    env[n] = unknown

    def by_reference(self, text: str, env: dict):
        """PHP calls that write into their arguments, and other assignments we do not model."""
        t = self.without_strings(text)
        if self.lang == "php":
            for m in re.finditer(r"\b(?:preg_match(?:_all)?|exec|parse_str|sscanf|openssl_\w+|mb_parse_str|"
                                 r"proc_open|stream_select|getimagesize|list)\s*\(", t):
                for n in re.findall(r"\$(\w+)", t[m.end():]):
                    if n not in env or env[n].kind != "data":
                        env[n] = DATA if n not in ("handle", "pipes") else env.get(n, DATA)
            if re.search(r"\b(extract|parse_str)\s*\(\s*[^,()]*\)", t):
                for n in list(env):
                    env[n] = DATA
        elif self.lang == "python":
            m = re.match(r"^\s*\(?\s*(\w+\s*,[\w\s,]*)\)?\s*=(?!=)", t)
            if m:
                for n in re.findall(r"\w+", m.group(1)):
                    env[n] = DATA

    def run(self, stmts: list, env: dict, record: bool = True):
        """Executes a statement list; returns the merged return value (or None)."""
        ret = None
        for st in stmts:
            typ, line = st[0], st[1]
            if record and line not in self.snapshots:
                self.snapshots[line] = {k: v for k, v in env.items()}
            if typ == "simple":
                text = st[2]
                m = re.match(r"^return\b\s*(.*)$", text.strip(), re.S)
                if m:
                    v = self.eval_expr(m.group(1), env) if m.group(1).strip().rstrip(";") else OTHER
                    ret = v if ret is None else _merge(ret, v)
                    continue
                self.assign(text, env)
                self.by_reference(text, env)
            elif typ == "if":
                cond, then, other = st[2], st[3], st[4]
                self.unknown_assignments(cond, env)
                res = self.eval_cond(cond, env)
                g = self.guard(cond, env)
                e1, e2 = dict(env), dict(env)
                if g:
                    target = e2 if g[2] else e1
                    if target.get(g[0]) is not None and target[g[0]].kind == "data":
                        old = target[g[0]]
                        target[g[0]] = Val("data", old.prot | {g[1]}, src=old.src, why=
                                           f"checked against an {g[1]}" if g[1] == "allow-list" else f"checked: {g[1]}")
                r1 = self.run(then, e1, record) if res is not False else None
                r2 = self.run(other, e2, record) if res is not True else None
                new = e1 if res is True else e2 if res is False else _merge_env(e1, e2)
                if self.precise and res is None and _exits(then) != _exits(other):
                    new = e2 if _exits(then) else e1        # "if name not in ALLOWED: return": only checked values go on
                if g and g[0] in new and res is None:
                    # the guarded name keeps its old (unprotected) value after the if, unless both branches set it
                    pass
                env.clear()
                env.update(new)
                for r in (r1, r2):
                    if r is not None:
                        ret = r if ret is None else _merge(ret, r)
            elif typ == "switch":
                sel = self.eval_expr(st[2], env)
                chosen = None
                if sel.kind == "const" and sel.value is not None:
                    for labels, body in st[3]:
                        if any(l == "default" for l in labels):
                            continue
                        try:
                            if any(_literal(l, "java") == sel.value for l in labels):
                                chosen = [i for i, (ls, _) in enumerate(st[3]) if ls is labels][0]
                                break
                        except ValueError:
                            pass
                    if chosen is None:
                        chosen = next((i for i, (ls, _) in enumerate(st[3]) if "default" in ls), None)
                envs = []
                order = [chosen] if chosen is not None else range(len(st[3]))
                for i in order:
                    e = dict(env)
                    # fall through until a break
                    for labels, body in st[3][i:]:
                        r = self.run(body, e, record)
                        if r is not None:
                            ret = r if ret is None else _merge(ret, r)
                        if any(b[0] == "simple" and b[2].strip().rstrip(";") == "break" for b in body) or self.lang == "python":
                            break
                    envs.append(e)
                if envs:
                    merged = envs[0]
                    for e in envs[1:]:
                        merged = _merge_env(merged, e)
                    if chosen is None and not any("default" in ls for ls, _ in st[3]):
                        merged = _merge_env(merged, env)
                    env.clear()
                    env.update(merged)
            elif typ in ("block", "loop"):
                if typ == "loop":
                    self.unknown_assignments(st[3] if len(st) > 3 else "", env)
                r = self.run(st[2], env, record)
                if r is not None:
                    ret = r if ret is None else _merge(ret, r)
            elif typ == "func":
                pass
        return ret


def _exits(stmts: list) -> bool:
    """The statement list always leaves the function or the loop."""
    return bool(stmts) and stmts[-1][0] == "simple" and bool(re.match(
        r"\s*(?:return|raise|throw|continue|break|(?:sys\.|os\.)?_?exit|die|quit|abort)\b", stmts[-1][2]))


def html_text_context(before: str) -> bool:
    """True if text written after `before` lands in HTML text or a quoted attribute value."""
    low = before.lower()
    for tag in ("script", "style", "textarea", "title"):
        o, c = low.rfind("<" + tag), low.rfind("</" + tag)
        if o > c:
            return tag in ("textarea", "title")       # RCDATA: escaping still works there
    o, c = low.rfind("<!--"), low.rfind("-->")
    if o > c:
        return False
    lt, gt = low.rfind("<"), low.rfind(">")
    if lt > gt:                                       # inside a tag
        tail = low[lt:]
        if re.search(r"\s(on\w+|style|href|src|action|formaction|data|background|srcdoc|xlink:href)\s*=\s*[\"']?[^\"'>]*$", tail):
            return False
        if re.search(r"=\s*$", tail):
            return False                              # unquoted attribute value
        if not re.search(r"=\s*[\"'][^\"']*$", tail):
            return False                              # tag or attribute name
    return True


def _php_only(code: str) -> str:
    """Blanks everything outside <?php ... ?> (keeps line numbers)."""
    out, i = [], 0
    for m in re.finditer(r"<\?(?:php|=)?(.*?)(?:\?>|$)", code, re.S):
        out.append(re.sub(r"[^\n]", " ", code[i:m.start()]))
        out.append("      " + m.group(1) + ("  " if m.group(0).endswith("?>") else ""))
        i = m.end()
    out.append(re.sub(r"[^\n]", " ", code[i:]))
    text = "".join(out)
    return text if text.count("\n") == code.count("\n") else code


class _BraceParser:
    """Turns Java / PHP code into nested statements: simple, if, switch, loop, block, func."""

    CONTROL = re.compile(r"(else\s+if|elseif|if|for|foreach|while|switch|catch|synchronized|try|finally|do|else)\b")

    def __init__(self, code: str, lang: str):
        self.s, self.lang, self.i = code, lang, 0
        self.nl = [k for k, ch in enumerate(code) if ch == "\n"]

    def line(self, pos: int) -> int:
        import bisect
        return bisect.bisect_right(self.nl, pos - 1) + 1

    def skip(self):
        s = self.s
        while self.i < len(s):
            if s[self.i].isspace():
                self.i += 1
            elif s.startswith("//", self.i) or (self.lang == "php" and s[self.i] == "#"):
                j = s.find("\n", self.i)
                self.i = len(s) if j < 0 else j
            elif s.startswith("/*", self.i):
                j = s.find("*/", self.i + 2)
                self.i = len(s) if j < 0 else j + 2
            else:
                break

    def scan_to(self, stops: str, start: int) -> int:
        """Index of the first stop character at depth 0 (strings skipped)."""
        s, depth, quote, k = self.s, 0, None, start
        while k < len(s):
            ch = s[k]
            if quote:
                if ch == "\\":
                    k += 2
                    continue
                if ch == quote:
                    quote = None
            elif ch in "\"'`":
                quote = ch
            elif s.startswith("//", k) or (self.lang == "php" and ch == "#"):
                j = s.find("\n", k)
                k = len(s) if j < 0 else j
                continue
            elif s.startswith("/*", k):
                j = s.find("*/", k + 2)
                k = len(s) if j < 0 else j + 2
                continue
            elif depth == 0 and (ch in stops or ch == "}"):
                return k
            elif ch in "([{":
                depth += 1
            elif ch in ")]}":
                depth -= 1
            k += 1
        return len(s)

    def balanced(self) -> str:
        """Reads '( ... )' starting at self.i, returns the inside."""
        self.skip()
        if self.i >= len(self.s) or self.s[self.i] != "(":
            return ""
        end = self.scan_to(")", self.i + 1)
        inner = self.s[self.i + 1:end]
        self.i = end + 1
        return inner

    def block(self) -> list:
        self.skip()
        if self.i < len(self.s) and self.s[self.i] == "{":
            self.i += 1
            body = self.stmts()
            self.skip()
            if self.i < len(self.s) and self.s[self.i] == "}":
                self.i += 1
            return body
        st = self.stmt()
        return [st] if st else []

    def stmts(self) -> list:
        out = []
        while True:
            self.skip()
            if self.i >= len(self.s) or self.s[self.i] == "}":
                return out
            before = self.i
            st = self.stmt()
            if st:
                out.append(st)
            if self.i == before:
                self.i += 1

    def stmt(self):
        self.skip()
        s, start = self.s, self.i
        ln = self.line(start)
        if s[start] == "{":
            return ("block", ln, self.block())
        if s[start] == ";":
            self.i += 1
            return None
        m = self.CONTROL.match(s, start)
        if m and not re.match(r"\w", s[m.end():m.end() + 1] or " "):
            word = re.sub(r"\s+", " ", m.group(1))
            self.i = m.end()
            if word in ("if", "else if", "elseif"):
                cond = self.balanced()
                then = self.block()
                self.skip()
                other = []
                m2 = re.match(r"(else\s+if|elseif)\b", s[self.i:])
                if m2:
                    other = [self.stmt()]
                elif re.match(r"else\b", s[self.i:]):
                    self.i += 4
                    other = self.block()
                return ("if", ln, cond, then, other)
            if word == "switch":
                expr = self.balanced()
                self.skip()
                cases = []
                if self.i < len(s) and s[self.i] == "{":
                    self.i += 1
                    while True:
                        self.skip()
                        if self.i >= len(s) or s[self.i] == "}":
                            self.i += 1
                            break
                        labels = []
                        while True:
                            self.skip()
                            mc = re.match(r"case\s+(.+?)\s*:(?!:)|default\s*:", s[self.i:], re.S)
                            if not mc:
                                break
                            labels.append(mc.group(1) if mc.group(1) else "default")
                            self.i += mc.end()
                        body = []
                        while True:
                            self.skip()
                            if self.i >= len(s) or s[self.i] == "}" or re.match(r"(case\s|default\s*:)", s[self.i:]):
                                break
                            before = self.i
                            st = self.stmt()
                            if st:
                                body.append(st)
                            if self.i == before:
                                self.i += 1
                        if not labels and not body:
                            self.i += 1
                            continue
                        cases.append((labels or ["default"], body))
                return ("switch", ln, expr, cases)
            if word in ("for", "foreach", "while", "catch", "synchronized"):
                header = self.balanced()
                return ("loop", ln, self.block(), header)
            if word == "do":
                body = self.block()
                self.skip()
                if s.startswith("while", self.i):
                    self.i += 5
                    self.balanced()
                return ("loop", ln, body)
            if word in ("try", "finally", "else"):
                self.skip()
                if self.i < len(s) and s[self.i] == "(":
                    self.balanced()
                return ("block", ln, self.block())
        end = self.scan_to(";{", start)
        header = s[start:end]
        if end < len(s) and s[end] == "{":
            h = re.sub(r"@\w+(\([^)]*\))?", " ", header)
            if re.search(r"\b(class|interface|enum|trait|namespace)\b", h) and "=" not in h.split("{")[0].split("(")[0]:
                self.i = end
                return ("block", ln, self.block())
            mf = re.search(r"\b(\w+)\s*\(([^()]*)\)\s*(?::\s*\??[\w\\]+\s*)?(?:throws\s+[\w.,\s]+)?$", h)
            if mf and "=" not in h and not re.match(r"\s*(return|new)\b", h):
                self.i = end
                params = [re.findall(r"\$?(\w+)", p.split("=")[0])[-1] for p in mf.group(2).split(",") if re.findall(r"\w+", p)]
                return ("func", ln, mf.group(1), params, self.block())
            # '{' inside an expression (array initializer, anonymous class): read to ';'
            end = self.scan_to(";", start)
        text = s[start:end]
        self.i = end + 1 if end < len(s) and s[end] == ";" else end
        return ("simple", ln, text)


def _parse_python(lines: list[str], precise: bool = False) -> list:
    """Indentation-based statements for Python. precise: also reads async def / for / with."""
    logical, i = [], 0
    while i < len(lines):
        raw = lines[i]
        if not raw.strip() or raw.strip().startswith("#"):
            i += 1
            continue
        start, text, depth = i, raw, 0
        while True:
            clean = re.sub(r"(['\"]).*?\1", "", lines[i])
            depth += clean.count("(") + clean.count("[") + clean.count("{") - clean.count(")") - clean.count("]") - clean.count("}")
            if (depth > 0 or lines[i].rstrip().endswith("\\")) and i + 1 < len(lines):
                i += 1
                text += "\n" + lines[i]
            else:
                break
        indent = len(raw) - len(raw.lstrip(" \t").replace("\t", "    ")) if False else len(raw.expandtabs(4)) - len(raw.expandtabs(4).lstrip())
        if precise:
            text = re.sub(r"^(\s*)async\s+(?=(?:def|for|with)\b)", r"\1", text)
        logical.append((start + 1, indent, text.strip()))
        i += 1

    def block(k: int, indent: int):
        out = []
        while k < len(logical) and logical[k][1] >= indent:
            ln, ind, text = logical[k]
            if ind > indent:
                k += 1
                continue
            m = re.match(r"^(if|elif)\s+(.*):\s*(.*)$", text, re.S)
            if m and text.startswith("if"):
                k, st = if_chain(k, indent)
                out.append(st)
                continue
            m = re.match(r"^match\s+(.*):$", text)
            if m:
                k += 1
                cases = []
                case_indent = logical[k][1] if k < len(logical) else indent + 1
                while k < len(logical) and logical[k][1] == case_indent and logical[k][2].startswith("case "):
                    labels = [l.strip() for l in logical[k][2][5:].rstrip(":").split("|")]
                    labels = ["default" if l == "_" else l for l in labels]
                    inline = ""
                    k += 1
                    body, k = block(k, logical[k][1] if k < len(logical) and logical[k][1] > case_indent else case_indent + 1)
                    cases.append((labels, body))
                out.append(("switch", ln, m.group(1), cases))
                continue
            m = re.match(r"^def\s+(\w+)\s*\((.*)\)\s*(->.*)?:$", text, re.S)
            if m:
                params = [re.match(r"\*{0,2}(\w+)", p.strip()).group(1) for p in m.group(2).split(",") if re.match(r"\s*\*{0,2}\w", p)]
                body, k = block(k + 1, logical[k + 1][1] if k + 1 < len(logical) and logical[k + 1][1] > indent else indent + 1)
                out.append(("func", ln, m.group(1), [p for p in params if p != "self"], body))
                continue
            m = re.match(r"^(for|while|with|try|except|finally|else|class)\b.*:\s*(.*)$", text, re.S)
            if m:
                if m.group(2):
                    out.append(("block", ln, [("simple", ln, m.group(2))]))
                    k += 1
                    continue
                body, k = block(k + 1, logical[k + 1][1] if k + 1 < len(logical) and logical[k + 1][1] > indent else indent + 1)
                out.append(("loop" if m.group(1) in ("for", "while", "with", "except") else "block", ln, body, text))
                continue
            if text.startswith("@"):
                k += 1
                continue
            out.append(("simple", ln, text))
            k += 1
        return out, k

    def if_chain(k: int, indent: int):
        ln, _, text = logical[k]
        m = re.match(r"^(?:if|elif)\s+(.*?):\s*(.*)$", text, re.S)
        cond, inline = m.group(1), m.group(2)
        if inline:
            then, k = [("simple", ln, inline)], k + 1
        else:
            then, k = block(k + 1, logical[k + 1][1] if k + 1 < len(logical) and logical[k + 1][1] > indent else indent + 1)
        other = []
        if k < len(logical) and logical[k][1] == indent:
            nxt = logical[k][2]
            if nxt.startswith("elif"):
                k, st = if_chain(k, indent)
                other = [st]
            elif re.match(r"^else\s*:", nxt):
                inline2 = nxt.split(":", 1)[1].strip()
                if inline2:
                    other, k = [("simple", logical[k][0], inline2)], k + 1
                else:
                    other, k = block(k + 1, logical[k + 1][1] if k + 1 < len(logical) and logical[k + 1][1] > indent else indent + 1)
        return k, ("if", ln, cond, then, other)

    stmts, _ = block(0, 0)
    return stmts


def _walk_funcs(stmts: list, out: dict):
    for st in stmts:
        if st[0] == "func":
            out.setdefault(st[2], (st[3], st[4]))
            _walk_funcs(st[4], out)
        elif st[0] in ("block", "loop"):
            _walk_funcs(st[2], out)
        elif st[0] == "if":
            _walk_funcs(st[3], out)
            _walk_funcs(st[4], out)
        elif st[0] == "switch":
            for _, body in st[3]:
                _walk_funcs(body, out)


def _sink_class(message: str):
    m = re.search(r"\(possible ([^),]*)", message)
    return SINK_OF_KIND.get(m.group(1)) if m else None


def _strip_lhs(lang: str, text: str) -> str:
    t = text.strip()
    if lang == "php":
        return re.sub(r"^\$\w+\s*(\[[^\]]*\])?\s*=(?!=)", "", t)
    return re.sub(r"^(?:final\s+)?(?:[\w.$]+(?:<[^=]*?>)?(?:\[\])*\s+)?\w+\s*=(?!=)", "", t)


def protect_findings(lang: str, lines: list[str], findings: list) -> None:
    """Turns 'check' findings into 'safe' ones when the value there is constant or protected for that use."""
    try:
        _protect(lang, lines, findings)
    except Exception:          # the analysis must never break the pre-scan
        for f in findings:
            if f.kind == "safe":
                f.kind = "check"


def _protect(lang: str, lines: list[str], findings: list) -> None:
    checks = [f for f in findings if f.kind == "check" and _sink_class(f.message)]
    if lang not in ("java", "php", "python") or not checks:
        return
    code = "\n".join(lines)
    try:
        tr = Tracker(lang, code)
        tree = _parse_python(lines, tr.precise) if lang == "python" else _BraceParser(_php_only(code) if lang == "php" else code, lang).stmts()
        _walk_funcs(tree, tr.funcs)
        tr.run(tree, {})
        for name, (params, body) in tr.funcs.items():
            tr.run(body, {p: DATA for p in params})
    except Exception:
        return
    for f in checks:
        sink = _sink_class(f.message)
        keys = [l for l in tr.snapshots if l <= f.line]
        if not keys or not 0 < f.line <= len(lines):
            continue
        env = tr.snapshots[max(keys)]
        rhs = _strip_lhs(lang, lines[f.line - 1]).strip().rstrip(";").strip()
        rhs = re.sub(r"^(return|echo|print)\b\s*", "", rhs)
        html_prefix = ""
        if lang == "php" and sink == "xss":
            upto = "\n".join(lines[:f.line - 1]) + "\n" + lines[f.line - 1][:lines[f.line - 1].find("<?")] \
                if "<?" in lines[f.line - 1] else "\n".join(lines[:f.line - 1])
            html_prefix = re.sub(r"<\?(?:php|=)?.*?(\?>|$)", " ", upto, flags=re.S)
        vals = []
        exprs = _sink_exprs(rhs)
        if lang == "python" and sink == "path":
            parts = re.findall(r"/\s*((?![\"'\d])[A-Za-z_][\w.]*(?:\[[^\]]*\])?)", rhs)
            if parts:
                exprs = parts
        if sink == "trust":
            m = re.search(r"session\s*\[(.+?)\]\s*=(?!=)\s*(.+)$|\$_SESSION\s*\[(.*?)\]\s*=(?!=)\s*(.+)$",
                          lines[f.line - 1].strip().rstrip(";"))
            if m:
                exprs = [x for x in m.groups() if x and x.strip()]
        for e in exprs:
            pcs = tr.pieces(e)
            v = tr.join_pieces(pcs, env, html_prefix) if pcs is not None else tr.eval_expr(e, env)
            if pcs is None and v.kind == "data" and "HTML escaping" in v.prot and html_prefix \
                    and not html_text_context(html_prefix):
                v = Val("data", v.prot - {"HTML escaping"}, v.why, src=v.src)
            vals.append(v)
        datas = [v for v in vals if v.kind == "data"]
        if not datas:
            if any(v.kind == "const" for v in vals):
                f.kind = "safe"
                f.message = _without_hint(f.message) + " -> the value used here is a constant, not outside data"
            continue
        reasons = []
        for v in datas:
            fits = [p for p in v.prot if sink in PROTECTS.get(p, ())]
            if not fits:
                if any(d.src and not [p for p in d.prot if sink in PROTECTS.get(p, ())] for d in datas):
                    f.confirmed = True
                break
            reasons.append(v.why or fits[0])
        else:
            f.kind = "safe"
            f.message = _without_hint(f.message) + " -> protected: " + "; ".join(dict.fromkeys(reasons))


def _without_hint(message: str) -> str:
    return re.sub(r"\s*\(possible [^)]*\)", "", message).rstrip()


def _sink_exprs(rhs: str) -> list[str]:
    """Arguments of the call that ends the line (the dangerous call), or the whole expression."""
    t = rhs.strip()
    if t.endswith(")"):
        depth, quote = 0, None
        for i in range(len(t) - 1, -1, -1):
            ch = t[i]
            if quote:
                if ch == quote:
                    quote = None
                continue
            if ch in "\"'":
                quote = ch
            elif ch == ")":
                depth += 1
            elif ch == "(":
                depth -= 1
                if depth == 0:
                    if i > 0 and re.match(r"[\w$]", t[i - 1]):
                        return [a for a in call_args(t, i) if a.strip()] or [t]
                    break
    return [t]


# ---------------------------------------------------------------
# Rules added in 0.6.4
#   AI programs (Python): the model's answer as outside data, unsafe model files,
#   agent tools with too much power, user text inside the system prompt
#   Access control: one route without the login check that the other routes have
#   Small additions: HTTP header and log injection, timing-safe comparison, CORS, zip slip
# They run after the older rules and only add to their findings (or make one more exact).
# ---------------------------------------------------------------
DEBUG = False          # tests set this to True: an error inside a new rule is raised instead of skipped


def _split_args(text: str, open_paren: int) -> list[str]:
    """Like call_args, but commas inside [ ] and { } do not split: f([a, b], c) -> ['[a, b]', 'c']"""
    depth, quote, i, start, out = 0, None, open_paren, open_paren + 1, []
    while i < len(text):
        ch = text[i]
        if quote:
            if ch == "\\":
                i += 1
            elif ch == quote:
                quote = None
        elif ch in "\"'`":
            quote = ch
        elif ch in "([{":
            depth += 1
        elif ch in ")]}":
            depth -= 1
            if depth == 0:
                break
        elif ch == "," and depth == 1:
            out.append(text[start:i].strip())
            start = i + 1
        i += 1
    last = text[start:i].strip()
    return out + [last] if last else out


def _statements(stmts: list):
    """(line, text) of every statement and condition, functions included."""
    for st in stmts:
        if st[0] in ("simple", "if"):
            yield st[1], st[2]
        if st[0] == "if":
            yield from _statements(st[3])
            yield from _statements(st[4])
        elif st[0] in ("block", "loop"):
            if len(st) > 3:
                yield st[1], st[3]
            yield from _statements(st[2])
        elif st[0] == "func":
            yield from _statements(st[4])
        elif st[0] == "switch":
            for _, body in st[3]:
                yield from _statements(body)


class Flow:
    """Value tracking for a whole file: runs the Tracker over every function and passes outside data
    on through the file's own function calls. starts: (function, parameter) -> value it arrives with."""

    def __init__(self, lang: str, lines: list[str], starts: dict | None = None):
        code = "\n".join(lines)
        self.tr = tr = Tracker(lang, code)
        tr.precise = True
        tree = _parse_python(lines, True) if lang == "python" else \
            _BraceParser(_php_only(code) if lang == "php" else code, lang).stmts()
        _walk_funcs(tree, tr.funcs)
        stmts = list(_statements(tree))
        self.params = {name: {p: (starts or {}).get((name, p), DATA) for p in params}
                       for name, (params, _) in tr.funcs.items()}
        for _ in range(4):
            tr.snapshots, top = {}, {}
            tr.run(tree, top)
            for name, (_, body) in tr.funcs.items():
                tr.run(body, {**top, **self.params[name]})
            if not self._pass_on(stmts):
                break
        self.keys = sorted(tr.snapshots)

    def _pass_on(self, stmts: list) -> bool:
        """Outside data in a call's arguments reaches the called function's parameters."""
        changed = False
        for line, text in stmts:
            env = self.tr.snapshots.get(line)
            if env is None:
                continue
            for m in re.finditer(r"(?<![\w$])(\w+)\s*\(", text):
                params = self.params.get(m.group(1))
                if not params:
                    continue
                names = list(params)
                for i, arg in enumerate(_split_args(text, m.end() - 1)):
                    kw = re.match(r"(\w+)\s*=(?!=)\s*(.+)$", arg, re.S) if self.tr.lang == "python" else None
                    star = arg.startswith("*")
                    targets = names if star else [kw.group(1)] if kw else names[i:i + 1]
                    v = self.tr.eval_expr(kw.group(2) if kw else arg.lstrip("*"), env)
                    for p in targets:
                        old = params.get(p)
                        if old is not None and v.kind == "data" and v.src and (not old.src or v.prot < old.prot):
                            params[p] = Val("data", v.prot, v.why, src=v.src)
                            changed = True
        return changed

    def value(self, expr: str, line: int) -> Val:
        """The value of an expression as it is used on that line."""
        import bisect
        k = bisect.bisect_right(self.keys, line)
        return self.tr.eval_expr(expr, self.tr.snapshots[self.keys[k - 1]] if k else {})


def _reaches(v: Val, sink: str, sources=(True, "llm", "tool")) -> bool:
    """Known outside data without a protection that fits this kind of use."""
    return v.kind == "data" and any(v.src is s or v.src == s for s in sources) \
        and not any(sink in PROTECTS.get(p, ()) for p in v.prot)


def _add_finding(findings: list, line: int, message: str, confirmed: bool = False) -> None:
    """Adds a finding; an older one of the same kind on the same line gets the more exact text instead."""
    kind = re.search(r"\(possible ([^)]*)\)", message).group(1)
    sink = SINK_OF_KIND.get(kind)
    for f in findings:
        if f.line != line or f.kind == "input":
            continue
        if f.kind == "safe" and sink and sink in _SAFE_WORDS(f.message, fallback=False):
            return                                # already traced and found protected
        if f.kind == "check" and (f"(possible {kind})" in f.message or (sink and _sink_class(f.message) == sink)):
            f.message, f.confirmed = message, confirmed
            return
    findings.append(Finding(line, "check", message, confirmed=confirmed))


def _mark_safe(findings: list, line: int, sink: str, why: str) -> None:
    """An older finding on this line turns out to be protected."""
    for f in findings:
        if f.line == line and f.kind == "check" and _sink_class(f.message) == sink:
            f.kind, f.confirmed = "safe", False
            f.message = _without_hint(f.message) + " -> protected: " + why


# ---- Python: read with Python's own parser (a file it cannot parse only gets the older rules)
PY_ROUTE = r"\.(?:route|get|post|put|delete|patch|api_route|websocket)\s*\("
PY_ROUTE_LINE = r"(?m:^)\s*@[\w.]+" + PY_ROUTE
PY_TOOL = r"(?:^|\.)(?:tool|function_tool|kernel_function|tool_plain|register_tool|register_for_llm|ai_function)$"
PY_NUMBER_TYPES = {"int", "float", "bool", "UUID", "uuid.UUID", "date", "datetime", "Decimal"}


class PyFile:
    """The syntax tree of a Python file plus the value tracking (Flow)."""

    def __init__(self, lines: list[str]):
        self.code = "\n".join(lines)
        self.tree = ast.parse(self.code)
        self.names = {}                           # local name -> full name: sp -> subprocess, run -> subprocess.run
        self.funcs = [n for n in ast.walk(self.tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
        self.calls = [n for n in ast.walk(self.tree) if isinstance(n, ast.Call)]
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Import):
                self.names.update({a.asname: a.name for a in n.names if a.asname})
            elif isinstance(n, ast.ImportFrom) and n.module:
                self.names.update({a.asname or a.name: f"{n.module}.{a.name}" for a in n.names})
        self.modules = {n.module.split(".")[0] for n in ast.walk(self.tree) if isinstance(n, ast.ImportFrom) and n.module} \
            | {a.name.split(".")[0] for n in ast.walk(self.tree) if isinstance(n, ast.Import) for a in n.names}
        self.tools = self._tools()
        self.flow = Flow("python", lines, self._starts())
        self.llm = self.flow.tr.llm

    def full_name(self, node) -> str:
        text = ast.unparse(node)
        head, dot, rest = text.partition(".")
        return self.names.get(head, head) + dot + rest

    def func_at(self, line: int):
        inside = [f for f in self.funcs if f.lineno <= line <= f.end_lineno]
        return max(inside, key=lambda f: f.lineno) if inside else None

    def value(self, node, line: int) -> Val:
        return self.flow.value(node if isinstance(node, str) else ast.unparse(node), line)

    def is_route(self, func) -> bool:
        return any(re.search(PY_ROUTE, ast.unparse(d)) for d in func.decorator_list)

    def _tools(self) -> set:
        """Functions that a language model can call: @tool, a function-calling schema, tools=[f], Tool(func=f)."""
        out = {f.name for f in self.funcs for d in f.decorator_list
               if re.search(PY_TOOL, ast.unparse(d.func if isinstance(d, ast.Call) else d))}
        if not LLM_LIB.search(self.code):
            return out
        named = set()
        for n in ast.walk(self.tree):
            if isinstance(n, ast.Dict):
                keys = {k.value: v for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant)}
                if "name" in keys and ("parameters" in keys or "input_schema" in keys) and isinstance(keys["name"], ast.Constant):
                    named.add(keys["name"].value)
            elif isinstance(n, ast.Call):
                for k in n.keywords:
                    if k.arg == "tools" and isinstance(k.value, (ast.List, ast.Tuple)):
                        named |= {e.id for e in k.value.elts if isinstance(e, ast.Name)}
                    if k.arg in ("func", "coroutine") and isinstance(k.value, ast.Name) and "Tool" in ast.unparse(n.func):
                        named.add(k.value.id)
        return out | {f.name for f in self.funcs if f.name in named}

    def _starts(self) -> dict:
        """Parameters that arrive with outside data: arguments of routes and of agent tools."""
        out = {}
        for f in self.funcs:
            tool = f.name in self.tools
            if not tool and not self.is_route(f):
                continue
            args = f.args.posonlyargs + f.args.args
            defaults = dict(zip([a.arg for a in args][::-1], f.args.defaults[::-1]))
            decorators = " ".join(ast.unparse(d) for d in f.decorator_list)
            for a in args + f.args.kwonlyargs:
                kind = ast.unparse(a.annotation) if a.annotation else ""
                default = ast.unparse(defaults[a.arg]) if a.arg in defaults else ""
                if a.arg in ("self", "request", "ctx", "context") or re.search(r"\b(Depends|Security)\(", default + kind) \
                        or re.search(r"\b(Request|Response|Session|BackgroundTasks|Context|RunContext)\b", kind):
                    continue
                number = kind in PY_NUMBER_TYPES or re.search(rf"<(int|float|uuid):{a.arg}>", decorators)
                out[(f.name, a.arg)] = Val("data", frozenset({"number"}) if number else frozenset(),
                                           "a number type" if number else "", src="tool" if tool else True)
        return out


def _keyword(call, name: str):
    return next((k.value for k in call.keywords if k.arg == name), None)


def _is_const(node, value) -> bool:
    return isinstance(node, ast.Constant) and node.value is value


def _asks_person(py: PyFile, line: int) -> bool:
    """An if before the line tests a person's answer: confirm(...), input(...) == "y"."""
    func = py.func_at(line)
    scope = func or py.tree
    ask = r"\b(?:confirm\w*|ask_(?:user|human|permission|approval)\w*|(?:get|request|require)_approval|is_approved|approved)\b"
    asked = {t.id for n in ast.walk(scope) if isinstance(n, ast.Assign) and re.search(r"\binput\(|" + ask, ast.unparse(n.value))
             for t in n.targets if isinstance(t, ast.Name)}
    for n in ast.walk(scope):
        if isinstance(n, ast.If) and n.lineno <= line:
            test = ast.unparse(n.test)
            if re.search(ask, test) or (re.search(r"(?i)['\"](y|yes|n|no|ok|e|evet|h|hayır)['\"]", test) and (
                    "input(" in test or any(re.search(rf"\b{a}\b", test) for a in asked))):
                return True
    return False


COMMAND_CALLS = {"os.system", "os.popen", "subprocess.run", "subprocess.call", "subprocess.Popen", "subprocess.check_output",
                 "subprocess.check_call", "subprocess.getoutput", "subprocess.getstatusoutput",
                 "asyncio.create_subprocess_shell"}
DELETE_CALLS = {"os.remove", "os.unlink", "os.rmdir", "os.removedirs", "shutil.rmtree"}
SQL_LIBS = {"sqlite3", "psycopg", "psycopg2", "pymysql", "MySQLdb", "mysql", "sqlalchemy", "pyodbc", "duckdb", "asyncpg",
            "aiosqlite", "cx_Oracle", "oracledb", "pandas", "django", "flask_sqlalchemy"}
SHELLS = r"(?:.*/)?(?:sh|bash|zsh|dash|cmd|cmd\.exe|powershell|pwsh|python3?)"
STAYS_INSIDE = r"\bis_relative_to\s*\(|\bcommonpath\s*\(|\.startswith\s*\("


def _command_part(node):
    """The part of a command argument that decides what runs: ["git", "log", x] has a fixed program (None)."""
    if not isinstance(node, (ast.List, ast.Tuple)) or not node.elts:
        return node
    first = node.elts[0]
    if not isinstance(first, ast.Constant):
        return first.value if isinstance(first, ast.Starred) else first
    if re.fullmatch(SHELLS, str(first.value)):
        for i, e in enumerate(node.elts[:-1]):
            if isinstance(e, ast.Constant) and str(e.value).lower() in ("-c", "-lc", "/c", "-command"):
                return node.elts[i + 1]
    return None


def _ai_answer_rules(py: PyFile, findings: list) -> None:
    """CWE-94 / 78 / 89 / 79 / 862: a language model's answer, or the arguments it gives to a tool, decides what runs."""
    steers = "a hidden instruction in its input (prompt injection) can steer it"

    def report(line, v, what, kind):
        asked = _asks_person(py, line)
        if v.src == "tool":
            if not asked:
                _add_finding(findings, line, f"an agent tool {what} that the language model chooses, with no allow-list and no "
                                             f"approval step; {steers} (possible {kind})")
        else:
            _add_finding(findings, line, f"{what} taken from a language model's answer; {steers} (possible {kind})",
                         confirmed=not asked)

    ai = ("llm", "tool")
    for call in py.calls:
        name, line = py.full_name(call.func), call.func.end_lineno
        last, arg = name.split(".")[-1], call.args[0] if call.args else None
        if name in DELETE_CALLS or (last in ("unlink", "rmdir") and isinstance(call.func, ast.Attribute)):
            target = arg if name in DELETE_CALLS else call.func.value
            func = py.func_at(line)
            before = "\n".join(py.code.split("\n")[(func.lineno if func else 1) - 1:line])
            if target is not None and not re.search(STAYS_INSIDE, before):
                v = py.value(target, line)
                if _reaches(v, "path", ai):
                    report(line, v, "deletes a file or folder", "excessive agency")
            continue
        if name in COMMAND_CALLS:
            arg = _command_part(arg if arg is not None else _keyword(call, "args"))
            what, kind = "runs a command", "command injection"
        elif name in ("eval", "exec", "builtins.eval", "builtins.exec"):
            what, kind = "runs code", "code injection"
        elif last in ("execute", "executemany", "executescript", "read_sql", "read_sql_query", "raw") and py.modules & SQL_LIBS:
            what, kind = "runs an SQL query", "SQL injection"
        else:
            continue
        if arg is None:
            continue
        v = py.value(arg, line)
        if _reaches(v, SINK_OF_KIND[kind], ai):
            report(line, v, what, kind)
        elif v.kind == "const" or (v.src in ai and v.prot):
            _mark_safe(findings, line, SINK_OF_KIND[kind], v.why or "the value comes from a fixed table or constant")
    _ai_html_rule(py, report)


NOT_HTML_RETURN = r"(?:jsonify|render_template|redirect|send_file|send_from_directory|stream_with_context|json\.dumps|abort|" \
                  r"JSONResponse|JsonResponse|PlainTextResponse|StreamingResponse|TemplateResponse|render)$"
HTML_CALLS = {"HttpResponse", "HTMLResponse", "make_response", "Markup", "mark_safe", "SafeString"}


def _ai_html_rule(py: PyFile, report) -> None:
    def not_html(nodes) -> bool:
        """a content type that is not HTML, as an argument or in a headers dict"""
        text = " ".join(ast.unparse(n) for n in nodes if n is not None)
        return bool(re.search(r"(?:application|text|audio|image)/(?!html)", text))

    def check(node, line):
        v = py.value(node, line)
        if _reaches(v, "xss", ("llm",)):
            report(line, v, "writes text into the HTML page without escaping,", "XSS")

    for call in py.calls:
        last = py.full_name(call.func).split(".")[-1]
        if (last in HTML_CALLS or (last == "Response" and "flask" in py.modules)) and call.args \
                and not not_html(call.args[1:] + [k.value for k in call.keywords]):
            check(call.args[0], call.args[0].lineno)
    if not py.modules & {"flask", "bottle"}:
        return                                    # FastAPI and others turn a returned str into JSON
    for func in py.funcs:
        if not py.is_route(func):
            continue
        made = {t.id: n.value for n in ast.walk(func) if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}
        for ret in ast.walk(func):
            if not isinstance(ret, ast.Return) or ret.value is None:
                continue
            value, rest = ret.value, []
            if isinstance(value, ast.Tuple) and value.elts:
                value, rest = value.elts[0], value.elts[1:]
            origin = made.get(value.id) if isinstance(value, ast.Name) else value
            if isinstance(origin, (ast.Dict, ast.List, ast.DictComp, ast.ListComp)) or not_html(rest) or (
                    isinstance(origin, ast.Call) and (re.search(NOT_HTML_RETURN, py.full_name(origin.func))
                                                      or py.full_name(origin.func).split(".")[-1] in HTML_CALLS | {"Response"})):
                continue
            check(value, ret.lineno)


# loaders that rebuild Python objects (pickle inside): what makes them safe, what they need to be unsafe
MODEL_LOADERS = {"torch.load": "weights_only=True", "joblib.load": "", "cloudpickle.load": "", "cloudpickle.loads": "",
                 "pandas.read_pickle": "", "numpy.load": "", "keras.models.load_model": "", "keras.saving.load_model": "",
                 "tensorflow.keras.models.load_model": ""}


def _model_file_rules(py: PyFile, findings: list) -> None:
    """CWE-502: a model file is unpickled. CWE-494: a model's own Python code is downloaded and run."""
    uploads = set()                               # paths that an uploaded file was saved to
    for call in py.calls:
        if isinstance(call.func, ast.Attribute) and call.func.attr == "save" and call.args \
                and _reaches(py.value(call.func.value, call.lineno), "", (True,)):
            uploads.add(ast.unparse(call.args[0]))
    for call in py.calls:
        name, line = py.full_name(call.func), call.func.end_lineno
        remote = _keyword(call, "trust_remote_code")
        if _is_const(remote, True):
            repo = call.args[0] if call.args else _keyword(call, "model") or _keyword(call, "path")
            repo_text = repo.value if isinstance(repo, ast.Constant) and isinstance(repo.value, str) else ""
            pinned = any(isinstance(r, ast.Constant) and re.fullmatch(r"[0-9a-f]{40}", str(r.value))
                         for r in (_keyword(call, "code_revision"), _keyword(call, "revision")))
            if not pinned and not repo_text.startswith((".", "/", "~")):
                known = bool(repo_text) or (repo is not None and _reaches(py.value(repo, line), "", (True, "llm", "tool")))
                _add_finding(findings, remote.lineno,
                             "trust_remote_code=True downloads Python code from the model's repository and runs it, and no fixed "
                             "revision (commit hash) is given (possible download of code without integrity check)", confirmed=known)
            continue
        if name not in MODEL_LOADERS or not (call.args or call.keywords):
            continue
        short = ".".join(name.split(".")[-2:])
        if name == "torch.load" and _is_const(_keyword(call, "weights_only"), True):
            continue
        if name == "numpy.load" and not _is_const(_keyword(call, "allow_pickle"), True):
            continue
        if name.endswith("load_model") and not _is_const(_keyword(call, "safe_mode"), False):
            continue
        source = call.args[0] if call.args else call.keywords[0].value
        v = py.value(source, line)
        outside = ast.unparse(source) in uploads or _reaches(v, "", (True, "llm", "tool"))
        if v.kind != "data" and not outside:
            continue                              # a fixed file that belongs to the program
        _add_finding(findings, line,
                     f"{short}() {'without weights_only=True ' if name == 'torch.load' else ''}unpickles the model file, and "
                     f"unpickling can run code -> " + ("the file comes from outside" if outside else "can an attacker supply this file?")
                     + " (possible unsafe model file)", confirmed=outside)


def _system_prompt_rule(py: PyFile, findings: list) -> None:
    """CWE-1427: a user's text becomes part of the system message, where the model takes it as the developer's order."""
    parts = []                                    # (expression, line)
    for n in ast.walk(py.tree):
        if isinstance(n, ast.Dict):
            keys = {k.value: v for k, v in zip(n.keys, n.values) if isinstance(k, ast.Constant)}
            role = keys.get("role")
            if isinstance(role, ast.Constant) and role.value in ("system", "developer") and "content" in keys:
                parts.append(keys["content"])
        elif isinstance(n, ast.Tuple) and len(n.elts) == 2 and isinstance(n.elts[0], ast.Constant) and n.elts[0].value == "system":
            parts.append(n.elts[1])               # LangChain: ("system", "...")
        elif isinstance(n, ast.Call):
            last = py.full_name(n.func).split(".")[-1]
            if last == "SystemMessage":
                parts += n.args[:1] + [k.value for k in n.keywords if k.arg == "content"]
            elif LLM_CALL.search(ast.unparse(n.func) + "(") or last in ("Agent", "GenerativeModel"):
                parts += [k.value for k in n.keywords if k.arg in ("system", "system_instruction", "instructions", "system_prompt")]
    user_name = r"(?i)(?:user|customer|visitor)_?(?:\w*)|(?:question|query|message|user_?input)"
    for node in parts:
        v = py.value(node, node.lineno)
        hit = v.kind == "data" and v.src is True and not v.prot & {"number", "allow-list", "letters/digits only"}
        if not hit and isinstance(node, (ast.JoinedStr, ast.BinOp)):     # a helper function: judge the parameter by its name
            func = py.func_at(node.lineno)
            params = {a.arg for a in func.args.args} if func else set()
            hit = any(isinstance(x, ast.Name) and x.id in params and re.fullmatch(user_name, x.id)
                      and not py.value(x, node.lineno).prot for x in ast.walk(node))
        if hit:
            _add_finding(findings, node.lineno,
                         "text from the user is pasted into the system message, so the model cannot tell it from the developer's "
                         "instructions -> send it as a separate message with the role user (possible prompt injection)")


def _ai_inputs(py: PyFile, findings: list) -> None:
    seen = {f.line for f in findings if f.kind == "input"}
    for call in py.calls:
        line = call.func.end_lineno
        if line not in seen and py.flow.tr.is_llm(ast.unparse(call.func) + "(" + (ast.unparse(call.args[0]) if call.args else "") + ")"):
            seen.add(line)
            findings.append(Finding(line, "input", "a language model's answer enters here (a prompt injection can control its text)"))


# ---- access control: compare the routes of one file with each other (CWE-306 / CWE-862)
@dataclass
class Route:
    line: int
    name: str                    # path + function name
    methods: set
    level: int = 0               # 0: no check seen, 1: login needed, 2: a role or permission needed
    guard: str = ""              # the check, as written in the code
    body: str = ""
    open: bool = False           # marked as public on purpose
    owner: str = ""              # the app / router / blueprint object


AUTH_NAME = re.compile(r"(?i)auth(?!or(?!i[sz]))|login|logged_?in|jwt|token|permission|role|admin|staff|superuser|protected|"
                       r"guard|\b(?:deny|forbid|block|reject|disallow)\w*|requires?_?user|current_?user|active_?user|verify_?user|credential|principal|api_?key|oauth|scopes?\b")
NOT_AUTH_NAME = re.compile(r"(?i)csrf|limiter|rate_?limit|throttle|router\b|routes\b|controller|service|repo(?:sitory)?\b|"
                           r"optional|allow_?any|permit_?all|anonymous|initialize|session\s*\(")
ROLE_NAME = re.compile(r"(?i)admin|role|permission|authority|staff|superuser|scope|\bcan[A-Z_(]")
# the handler checks the user itself
AUTH_IN_BODY = re.compile(
    r"(?i)current_?user|\bsession\s*(?:\[|\.get\s*\(\s*[\"'])|(?:req|request)\.(?:session|user|auth)|getSession\s*\(|\bg\.user\b|"
    r"is_?(?:admin|authenticated|staff|owner|user_?in_?role)|has_?(?:role|permission|authority|perm)|\b40[13]\b|"
    r"unauthorized|forbidden|permission_?denied|SecurityContext|\bprincipal\b|getRemoteUser|"
    r"(?:check|require|ensure|verify|assert|validate)_?\w*(?:auth|access|perm|user|admin|owner|login|password|token|role|signature)|"
    r"\b(?:authenticate|authorize|login)\w*\s*\(|compare_digest|\bjwt\b|api_?key|\btoken\b|signature")
PUBLIC_ROUTE = {"login", "logout", "signin", "signout", "signup", "register", "registration", "forgot", "reset", "webhook",
                "webhooks", "callback", "health", "public", "verify", "confirm", "activate", "unsubscribe", "token", "oauth",
                "refresh", "contact", "cart", "basket"}
ADMIN_WORDS = {"admin", "administrator", "administration"}
CRITICAL_WORDS = ADMIN_WORDS | {"delete", "remove", "destroy", "purge", "wipe", "drop", "grant", "revoke", "promote", "backup",
                                "restore", "impersonate"}
CHANGE_WORDS = CRITICAL_WORDS | {"update", "edit", "modify", "disable", "enable", "ban", "approve", "refund", "role", "roles",
                                 "settings", "config"}


def _words(text: str) -> set:
    return {w.lower() for w in re.findall(r"[A-Z]?[a-z]+|[A-Z]+(?![a-z])", text)}


def _is_critical(r: Route) -> bool:
    """Deletes, changes or administers something (the method says so, or the path / function name does)."""
    words = _words(r.name)
    if words & PUBLIC_ROUTE:
        return False
    return bool(r.methods & {"DELETE", "PUT", "PATCH"} or words & CRITICAL_WORDS
                or (r.methods & {"POST", "ANY"} and words & CHANGE_WORDS))


def _guard_level(texts: list[str]) -> tuple[int, str]:
    """(level, text) of the strongest check among decorators / middleware / annotations."""
    best = (0, "")
    for t in texts:
        if AUTH_NAME.search(t) and not NOT_AUTH_NAME.search(t):
            level = 2 if ROLE_NAME.search(t) else 1
            if level > best[0]:
                best = (level, t if len(t) <= 40 else t[:37] + "...")
    return best


def _compare_routes(routes: list[Route], findings: list) -> None:
    guarded = [r for r in routes if r.level]
    critical = [r for r in routes if not r.open and _is_critical(r) and not AUTH_IN_BODY.search(r.body)]
    odd = [r for r in critical if r.level == 0]
    if len(odd) > len(guarded):
        odd = []                                  # most routes have no check here: it is probably done in another file
    for r in critical:
        if r in odd:
            g = guarded[0]
            _add_finding(findings, r.line, f"this route deletes, changes or administers data but has no login check, while the "
                                           f"route on line {g.line} has one ({g.guard}) (possible missing authentication)")
        elif r.level == 1 and _words(r.name) & ADMIN_WORDS:
            g = next((x for x in guarded if x.level == 2 and _words(x.name) & ADMIN_WORDS), None)
            if g:
                _add_finding(findings, r.line, f"this admin route only checks that the user is logged in ({r.guard}), while the "
                                               f"admin route on line {g.line} also checks the role ({g.guard}) "
                                               f"(possible missing authorization)")


def _python_routes(py: PyFile) -> list[Route]:
    """Flask, FastAPI and similar route decorators; Django views with decorators."""
    def depends(node) -> list[str]:               # Depends(get_current_user) -> get_current_user
        return re.findall(r"\b(?:Depends|Security)\(([\w.]+(?:\([^()]*\))?)", ast.unparse(node)) if node is not None else []

    django = "django" in py.modules or "rest_framework" in py.modules
    guarded_objects = {}                          # router / blueprint / app protected as a whole
    for n in ast.walk(py.tree):
        if isinstance(n, ast.Assign) and isinstance(n.value, ast.Call) and isinstance(n.targets[0], ast.Name):
            level = _guard_level(depends(_keyword(n.value, "dependencies")))
            if level[0]:
                guarded_objects[n.targets[0].id] = level
        elif isinstance(n, ast.Call) and isinstance(n.func, ast.Attribute):
            if n.func.attr == "include_router" and n.args and isinstance(n.args[0], ast.Name):
                level = _guard_level(depends(_keyword(n, "dependencies")))
                if level[0]:
                    guarded_objects[n.args[0].id] = level
            elif n.func.attr == "add_middleware" and n.args and AUTH_NAME.search(ast.unparse(n.args[0])):
                return []                         # every request passes the check
            elif n.func.attr == "before_request" and n.args and isinstance(n.args[0], ast.Name) and AUTH_NAME.search(n.args[0].id):
                guarded_objects[ast.unparse(n.func.value)] = (1, n.args[0].id)
    routes = []
    for f in py.funcs:
        body = "\n".join(ast.unparse(s) for s in f.body)
        texts, route, public = [], None, False
        for d in f.decorator_list:
            text = ast.unparse(d)
            m = re.match(r"([\w.]+)\.(route|get|post|put|delete|patch|api_route)\(", text)
            if re.search(r"\.(?:before_request|before_app_request|middleware)\b", text):
                if (AUTH_IN_BODY.search(body) or AUTH_NAME.search(f.name)) \
                        and re.search(r"\b(abort|redirect|raise|return)\b", body):
                    guarded_objects[text.split(".")[0]] = (1, f.name)
            elif m and isinstance(d, ast.Call):
                path = next((str(a.value) for a in d.args[:1] if isinstance(a, ast.Constant)), "")
                verbs = _keyword(d, "methods")
                methods = {m.group(2).upper()} if m.group(2) not in ("route", "api_route") else \
                    {str(e.value).upper() for e in getattr(verbs, "elts", []) if isinstance(e, ast.Constant)} or {"GET"}
                line = min(d.lineno, route.line) if route else d.lineno
                route = Route(line, path + " " + f.name, methods | (route.methods if route else set()), body=body)
                route.owner = m.group(1)
                texts += depends(_keyword(d, "dependencies"))
            elif text.startswith("api_view("):
                route = Route(d.lineno, f.name, set(re.findall(r"[A-Z]+", text)), body=body)
            elif re.search(r"(?i)allow_?any|permit_?all|\bpublic\b|login_exempt|anonymous", text):
                public = True
            else:
                name = ast.unparse(d.func) if isinstance(d, ast.Call) else text
                texts.append(text if name == "permission_classes" else name)
        if route is None and django and f.args.args and f.args.args[0].arg == "request":
            route = Route(f.lineno, f.name, {"ANY"}, body=body)
        if route is None:
            continue
        a = f.args
        for default in a.defaults + [d for d in a.kw_defaults if d is not None]:
            texts += depends(default)
        for arg in a.args + a.kwonlyargs:
            if arg.annotation is not None:
                note = ast.unparse(arg.annotation)
                texts += depends(arg.annotation) or (
                    [note] if re.fullmatch(r"(?i)\w*(?:current|admin|authenticated)_?user\w*", note) else [])
        (route.level, route.guard), route.open = _guard_level(texts), public
        routes.append(route)
    for r in routes:
        if not r.level and r.owner in guarded_objects:
            r.level, r.guard = guarded_objects[r.owner]
    if any(o in ("app", "application") for o in guarded_objects):
        return []
    return sorted(routes, key=lambda r: r.line)


def _closing(text: str, open_pos: int) -> int:
    """Index of the bracket that closes the one at open_pos (strings and comments skipped)."""
    return _BraceParser(text, "js").scan_to(")]}", open_pos + 1)


def _js_routes(code: str) -> list[Route]:
    """Express style: router.delete("/path", middleware, handler)."""
    objects = set(re.findall(r"(\w+)\s*(?::\s*[\w.]+\s*)?=\s*(?:new\s+)?(?:express(?:\.Router)?|Router|fastify|Fastify|Hono)\s*\(", code)) \
        | {"app", "router"}
    line_at = lambda pos: code.count("\n", 0, pos) + 1
    routes, guards = [], []                       # guards: (position, object, path, level)
    for m in re.finditer(r"(?<![\w.])(\w+)\s*\.\s*(use|all|get|post|put|delete|patch)\s*\(", code):
        if m.group(1) not in objects or is_comment(code[code.rfind("\n", 0, m.start()) + 1:m.end()]):
            continue
        end = _closing(code, m.end() - 1)
        args = _split_args(code[:end + 1], m.end() - 1)
        path = args[0].strip("\"'`") if args and args[0][:1] in "\"'`" else ""
        rest = args[1:] if path or (args and args[0][:1] in "\"'`") else args
        first = next((i for i, a in enumerate(rest) if re.match(r"(?:async\s+)?function\b|(?:async\s*)?(?:\([^)]*\)|\w+)\s*(?::\s*[\w<>]+\s*)?=>", a)), None)
        verb = m.group(2)
        if verb in ("use", "all"):
            inline = rest[first] if first is not None else ""
            level = _guard_level(rest[:first] if first is not None else rest)
            if not level[0] and AUTH_IN_BODY.search(inline) and re.search(r"\b40[13]\b|redirect", inline):
                level = (1, "middleware on line " + str(line_at(m.start())))
            if level[0]:
                guards.append((m.start(), m.group(1), path.rstrip("*").rstrip("/"), level))
            if verb == "use":
                continue
        if not rest:
            continue                              # app.get("setting")
        middle = rest[:first] if first is not None else rest[:-1]
        body = " ".join(rest[first:]) if first is not None else ""
        if first is None:                         # a named handler: its body when it is in this file
            name = re.search(r"(\w+)\s*\)*$", rest[-1])
            d = re.search(rf"(?:function\s+{name.group(1)}\s*\(|\b{name.group(1)}\s*=\s*(?:async\s*)?(?:function\b|\())", code) if name else None
            if d and code.find("{", d.end()) >= 0:
                b = code.find("{", d.end())
                body = code[b:_closing(code, b) + 1]
        level = _guard_level(middle)
        handler = rest[-1] if first is None else ""
        if not level[0] and re.match(r"(?:\w+\.)*(?:deny|forbid|block|reject|disallow|is_?auth|require_?auth)\w*", handler, re.I):
            level = _guard_level([handler])       # app.delete("/x", denyAll()): the handler is the check
        r = Route(line_at(m.start()), path + " " + handler, {"ANY" if verb == "all" else verb.upper()}, level[0], level[1], body,
                  open=any(re.search(r"(?i)user", a) for a in middle)        # loadUser, setUserId: may check the login
                  or bool(re.match(r"(?i)(?:\w+\.)*(?:append|load|set|attach|populate)\w*user\w*\(\s*\)$", handler)))
        for pos, obj, prefix, g in guards:
            if not r.level and pos <= m.start() and obj == m.group(1) and path.startswith(prefix):
                r.level, r.guard = g
        routes.append(r)
    return routes


JAVA_GUARDS = r"@(?:PreAuthorize|PostAuthorize|Secured|RolesAllowed|RequiresPermissions|RequiresRoles|RequiresAuthentication|RequiresUser|Authenticated)\b"


def _java_routes(code: str) -> list[Route]:
    """Spring and JAX-RS controllers with annotations on classes and methods."""
    if re.search(r"SecurityFilterChain|HttpSecurity|authorizeHttpRequests|authorizeRequests|WebSecurityConfigurerAdapter", code):
        return []                                 # the rules for every path are in this file
    routes, class_level, i = [], (0, ""), 0
    start_re = re.compile(r"(?m)^[ \t]*(?=@\w)")
    while True:
        m = start_re.search(code, i)
        if not m:
            return routes
        i, notes, first_line = m.end(), [], None
        while True:                               # all annotations in front of one class or method
            a = re.compile(r"\s*(?:(?://[^\n]*|/\*.*?\*/)\s*)*@([\w.]+)\s*", re.S).match(code, i)
            if not a or a.group(1) == "interface":
                break
            i = a.end()
            text = "@" + a.group(1)
            if code[i:i + 1] == "(":
                end = _closing(code, i)
                text += code[i:end + 1]
                i = end + 1
            notes.append((code.count("\n", 0, a.start(1)) + 1, text))
        ends = [p for p in (code.find("{", i), code.find(";", i)) if p >= 0]
        if not ends or not notes:
            i = max(i, m.end() + 1)
            continue
        end = min(ends)
        head = code[i:end]
        joined = " ".join(t for _, t in notes)
        guard = next((t for _, t in notes if re.match(JAVA_GUARDS, t)), "")
        if guard and re.search(r"permitAll", guard):
            guard, joined = "", joined + " @PermitAll"
        level = (0, "") if not guard else (1 if re.search(r"isAuthenticated|RequiresAuthentication|RequiresUser|Authenticated", guard) else 2,
                                           guard if len(guard) <= 40 else guard[:37] + "...")
        i = end
        if re.search(r"\b(?:class|interface|record)\s+\w+", head):
            class_level = level
            continue
        name = re.search(r"(\w+)\s*\(", head)
        mapping = next(((n, t) for n, t in notes if re.match(
            r"@(?:(?:Get|Post|Put|Delete|Patch|Request)Mapping|GET|POST|PUT|DELETE|PATCH)\b", t)), None)
        if not name or not mapping or code[end] != "{":
            continue
        methods = {w.upper() for w in re.findall(r"@(Get|Post|Put|Delete|Patch)Mapping|RequestMethod\.(\w+)|@(GET|POST|PUT|DELETE|PATCH)\b",
                                                 joined) for w in w if w} or {"ANY"}
        body_end = _closing(code, end)
        paths = " ".join(re.findall(r"\"([^\"]*)\"", " ".join(t for _, t in notes if not re.match(JAVA_GUARDS, t))))
        level = max(level, class_level)
        routes.append(Route(mapping[0], paths + " " + name.group(1), methods, level[0], level[1], head + code[end:body_end + 1],
                            open="@PermitAll" in joined))
        i = body_end


def _access_rule(lang: str, code: str, py, findings: list) -> None:
    routes = _python_routes(py) if lang == "python" else _js_routes(code) if lang == "js" else _java_routes(code)
    _compare_routes(routes, findings)


# ---- small additions: CWE-113, CWE-117, CWE-208, CWE-942, zip slip (CWE-22)
HEADER_MESSAGE = ("a value from the request is written into an HTTP header; a line break in it can add new headers or a new body "
                  "(possible HTTP header injection)")
LOG_MESSAGE = ("a value from the request is written into a log line as it is; a line break in it can add fake log lines "
               "(possible log injection)")
TIMING_MESSAGE = ("a secret or signature is compared with an ordinary comparison that stops at the first different character, so the "
                  "response time gives hints -> use {} (possible timing attack)")
CORS_MESSAGE = ("every website is allowed to call this program with the visitor's cookies (any origin together with credentials) -> "
                "allow only known origins (possible permissive CORS policy)")
SECRET_VALUE = re.compile(r"(?i)(?:api_?key|secret|signature|hmac|token)$")
SAFE_COMPARE = {"python": "hmac.compare_digest", "java": "MessageDigest.isEqual", "php": "hash_equals", "js": "crypto.timingSafeEqual"}
MAKES_MAC = {"python": r"\bhmac\.(?:new|digest)\s*\(", "java": r"\.doFinal\s*\(|\bHmacUtils\b|\b\w*[hH]mac\w*\s*\(",
             "php": r"\bhash_hmac\s*\(", "js": r"\bcreateHmac\s*\("}
# the program compares the origin with something before it answers
ORIGIN_CHECK = re.compile(
    r"(?i)(?:includes|contains|has|indexOf|in_array|test|matches|equals\w*|endsWith|isAllowed\w*)\s*\([^;\n]*origin|"
    r"origin\w*\.(?:matches|endsWith|equals\w*)\s*\(|origin\w*[\"'\])]*\s*[!=]==?\s*[\"']|\borigin\w*\s+(?:not\s+)?in\b")
ALLOWS_CREDENTIALS = re.compile(r"(?i)Access-Control-Allow-Credentials[\"']?\s*(?:\]\s*=|,|:)\s*[\"']?true")


def _mac_names(assignments: list, makes_mac: str) -> set:
    """Variables that hold an HMAC: made by it directly, or from such a variable."""
    names: set = set()
    for _ in range(2):
        for name, value in assignments:
            if not re.search(r"compare_digest|isEqual|hash_equals|timingSafeEqual", value) and (
                    re.search(makes_mac, value) or any(re.search(rf"(?<![\w.]){re.escape(n)}\b", value) for n in names)):
                names.add(name)
    return names


def _python_small_rules(py: PyFile, findings: list) -> None:
    # log lines matter when someone else writes them (a request, not the user's own command line);
    # JSON formatters encode line breaks
    logs = re.search(WEB_INPUT.pattern + "|" + PY_ROUTE_LINE, py.code) and not re.search(r"JsonFormatter|jsonlogger|JSONRenderer", py.code)
    for call in py.calls:
        if not isinstance(call.func, ast.Attribute):
            continue
        method, line, owner = call.func.attr, call.func.end_lineno, ast.unparse(call.func.value)
        if method == "send_header" and len(call.args) > 1:         # http.server writes the header as it is
            if _reaches(py.value(call.args[1], line), "header", (True,)):
                _add_finding(findings, line, HEADER_MESSAGE, confirmed=True)
        elif method in ("debug", "info", "warning", "warn", "error", "critical", "exception", "log") and logs \
                and re.search(r"(?i)(?:^|\.)_?\w*log(?:ger|ging)?$|getLogger\(.*\)$", owner):
            args = call.args[1:] if method == "log" else list(call.args)
            if len(args) > 1 and isinstance(args[0], ast.Constant):
                kinds = re.findall(r"%[-+ #0-9.]*([a-zA-Z])", str(args[0].value))
                args = [a for i, a in enumerate(args[1:]) if i >= len(kinds) or kinds[i] == "s"]    # %r and %d cannot break the line
            for a in args:
                if isinstance(a, ast.BinOp) and isinstance(a.op, ast.Mod) and isinstance(a.left, ast.Constant) \
                        and not re.search(r"%[-+ #0-9.]*s", str(a.left.value)):
                    continue                      # "name: %r" % name
                text = re.sub(r"\{[^{}]*![ra](?::[^{}]*)?\}", "", ast.unparse(a)) if isinstance(a, ast.JoinedStr) else ast.unparse(a)
                if _reaches(py.value(text, line), "log", (True,)):
                    _add_finding(findings, line, LOG_MESSAGE)
                    break
    _python_timing_rule(py, findings)
    _python_cors_rule(py, findings)


def _python_timing_rule(py: PyFile, findings: list) -> None:
    makes = MAKES_MAC["python"]
    pairs: dict = {}                              # function -> its assignments
    for n in ast.walk(py.tree):
        if isinstance(n, ast.Assign):
            pairs.setdefault(py.func_at(n.lineno), []).extend(
                (t.id, ast.unparse(n.value)) for t in n.targets if isinstance(t, ast.Name))
    makers = [f.name for f in py.funcs if re.search(makes, ast.unparse(f)) and "compare_digest" not in ast.unparse(f)
              and any(isinstance(n, ast.Return) and n.value is not None for n in ast.walk(f))]
    if makers:                                    # def sign(body): return hmac.new(...).hexdigest()
        makes += r"|\b(?:" + "|".join(map(re.escape, makers)) + r")\s*\("
    mac_names = {f: _mac_names(p, makes) for f, p in pairs.items()}

    def is_mac(n) -> bool:
        if isinstance(n, ast.Call) and ast.unparse(n.func) in ("len", "type", "int", "bool"):
            return False
        macs = mac_names.get(py.func_at(n.lineno), set()) | mac_names.get(None, set())
        return bool(re.search(makes, ast.unparse(n))) or any(isinstance(x, ast.Name) and x.id in macs for x in ast.walk(n))

    def label(n) -> str:                          # the name a value goes by: token, config.api_key, os.environ["API_KEY"]
        if isinstance(n, ast.Name):
            return n.id
        if isinstance(n, ast.Attribute):
            return n.attr
        key = n.slice if isinstance(n, ast.Subscript) else n.args[0] if isinstance(n, ast.Call) and n.args else None
        return str(key.value) if isinstance(key, ast.Constant) else ""

    for n in ast.walk(py.tree):
        if not isinstance(n, ast.Compare) or len(n.ops) != 1 or not isinstance(n.ops[0], (ast.Eq, ast.NotEq)):
            continue
        a, b = n.left, n.comparators[0]
        if isinstance(a, ast.Constant) or isinstance(b, ast.Constant):
            continue
        hit = is_mac(a) or is_mac(b)
        if not hit and (SECRET_VALUE.search(label(a)) or SECRET_VALUE.search(label(b))):
            sent = [_reaches(py.value(x, n.lineno), "", (True,)) for x in (a, b)]
            hit = sent[0] != sent[1] and bool(SECRET_VALUE.search(label(b if sent[0] else a)))
        if hit:
            _add_finding(findings, n.lineno, TIMING_MESSAGE.format(SAFE_COMPARE["python"]), confirmed=True)


def _python_cors_rule(py: PyFile, findings: list) -> None:
    values = {t.id: n.value for n in ast.walk(py.tree) if isinstance(n, ast.Assign) for t in n.targets if isinstance(t, ast.Name)}

    def any_origin(node) -> bool:                 # "*", ["*"], ".*" or a variable that holds one of them
        node = values.get(node.id, node) if isinstance(node, ast.Name) else node
        items = node.elts if isinstance(node, (ast.List, ast.Tuple, ast.Set)) else [node]
        return any(isinstance(i, ast.Constant) and i.value in ("*", ".*") for i in items)

    for call in py.calls:
        name = ast.unparse(call.func).split(".")[-1]
        if name == "CORSMiddleware" or (name in ("add_middleware", "Middleware") and call.args
                                        and "CORSMiddleware" in ast.unparse(call.args[0])):
            origins = [k for k in (_keyword(call, "allow_origins"), _keyword(call, "allow_origin_regex")) if k is not None and any_origin(k)]
            if origins and _is_const(_keyword(call, "allow_credentials"), True):
                _add_finding(findings, origins[0].lineno, CORS_MESSAGE, confirmed=True)
        elif name in ("CORS", "cross_origin") and "flask_cors" in py.modules and _is_const(_keyword(call, "supports_credentials"), True):
            origins = [k.value for k in call.keywords if k.arg in ("origins", "origin")] + \
                [v for d in ast.walk(call) if isinstance(d, ast.Dict) for k, v in zip(d.keys, d.values)
                 if isinstance(k, ast.Constant) and k.value == "origins"]
            wide = [o for o in origins if any_origin(o)]
            if wide or not origins:               # flask-cors allows every origin when none is given
                _add_finding(findings, wide[0].lineno if wide else call.lineno, CORS_MESSAGE, confirmed=True)
    on = {k for k, v in values.items() if _is_const(v, True)}
    if "CORS_ALLOW_CREDENTIALS" in on and on & {"CORS_ALLOW_ALL_ORIGINS", "CORS_ORIGIN_ALLOW_ALL"}:       # django-cors-headers
        for no, text in enumerate(py.code.split("\n"), 1):
            if re.match(r"CORS_(?:ALLOW_ALL_ORIGINS|ORIGIN_ALLOW_ALL)\s*=", text):
                _add_finding(findings, no, CORS_MESSAGE, confirmed=True)
    if ALLOWS_CREDENTIALS.search(py.code) and not ORIGIN_CHECK.search(py.code):
        for no, text in enumerate(py.code.split("\n"), 1):
            m = re.search(r"\[\s*[\"']Access-Control-Allow-Origin[\"']\s*\]\s*=\s*(.+)$", text)
            if m and not is_comment(text) and _reaches(py.value(m.group(1), no), "header", (True,)):
                _add_finding(findings, no, CORS_MESSAGE, confirmed=True)


class _JsNames:
    """JavaScript has no value tracking yet: names that are filled from the request anywhere in the file."""
    INPUT = re.compile(r"\breq(?:uest)?\.(?:query|body|params|headers|cookies|originalUrl|url)\b|\breq(?:uest)?\.(?:get|header|param)\s*\(")
    CLEAN = re.compile(r"JSON\.stringify|encodeURIComponent|\bNumber\s*\(|\bparse(?:Int|Float)\s*\(|\.length\b|"
                       r"\.replace(?:All)?\s*\(\s*/[^/\n]*(?:\\[rnsWx]|\[\^)")

    def __init__(self, code: str):
        self.plain = Tracker("js", code).without_strings
        self.names: set = set()
        for _ in range(2):
            for m in re.finditer(r"(?:\b(?:const|let|var)\s+)?(?:\{([^{}=]*)\}|\b(\w+))(?:\s*:\s*\w+)?\s*=(?![=>])\s*([^;\n]+)", code):
                if self.reaches(m.group(3)):
                    self.names |= {m.group(2)} if m.group(2) else \
                        {p.split(":")[-1].split("=")[0].strip() for p in m.group(1).split(",") if p.strip()}

    def reaches(self, expr: str) -> bool:
        text = self.plain(expr)
        return not self.CLEAN.search(expr) and bool(
            self.INPUT.search(text) or any(n in self.names for n in re.findall(r"(?<![\w.$])[A-Za-z_$][\w$]*", text)))


OPERAND = r"[\w$](?:[\w$.]|->|::|\?\.|\[[^\]\n]*\]|\([^()\n]*\))*"
LOG_CALLS = {"java": r"\b\w*(?:log|Log|LOG)(?:ger|GER)?\.(?:trace|debug|info|warn|warning|error|fatal|severe|fine|log)\s*\(",
             "php": r"\b(?:error_log|syslog)\s*\(|\$(?:this->)?\w*[lL]og(?:ger)?->(?:debug|info|notice|warning|error|critical)\s*\(",
             "js": r"\b(?:console|\w*[lL]og(?:ger)?|winston)\.(?:log|info|warn|error|debug)\s*\("}


def _text_small_rules(lang: str, lines: list[str], findings: list) -> None:
    """The same five ideas for Java, PHP and JavaScript, on the text of the code."""
    code = "\n".join(lines)
    makes = MAKES_MAC[lang]
    logs = list(re.finditer(LOG_CALLS[lang], code)) if WEB_INPUT.search(code) or "@Request" in code or "@Path" in code else []
    headers = list(re.finditer(r"\.(?:setHeader|addHeader)\s*\(", code)) if lang == "java" else []
    origins = list(re.finditer(r"Access-Control-Allow-Origin", code)) if ALLOWS_CREDENTIALS.search(code) and not ORIGIN_CHECK.search(code) else []
    compares = [(no, m.group(1), m.group(2)) for no, t in enumerate(lines, 1) if not is_comment(t) for m in re.finditer(
        rf"({OPERAND})\s*[!=]==?\s*({OPERAND})" if lang != "java" else
        rf"\bArrays\.equals\s*\(\s*({OPERAND})\s*,\s*({OPERAND})\s*\)|({OPERAND})\.equals(?:IgnoreCase)?\s*\(\s*({OPERAND})\s*\)", t)
        for m in [_Pair(m)] if m.group(1) and m.group(2)]
    compares = [c for c in compares if re.search(makes, code) or SECRET_VALUE.search(_label(c[1])) or SECRET_VALUE.search(_label(c[2]))]
    if lang == "java":
        _zip_slip_rule(code, lines, findings)
    if not (logs or headers or origins or compares) and "cors" not in code.lower() and "CrossOrigin" not in code:
        return
    if lang == "js":
        names = _JsNames(code)
        reaches = lambda expr, line, sink: names.reaches(expr)
    else:
        flow = Flow(lang, lines, _java_starts(code) if lang == "java" else None)
        reaches = lambda expr, line, sink: _reaches(flow.value(expr, line), sink, (True,))
    line_at = lambda pos: code.count("\n", 0, pos) + 1
    for kind, calls in (("log", logs), ("header", headers)):
        for m in calls:
            no = line_at(m.start())
            if is_comment(lines[no - 1]):
                continue
            args = _split_args(code[:_closing(code, m.end() - 1) + 1], m.end() - 1)
            if kind == "header" and (len(args) < 2 or "Access-Control-Allow-Origin" in args[0]):
                continue
            if any(reaches(a, no, kind) for a in (args[1:] if kind == "header" else args)):
                _add_finding(findings, no, HEADER_MESSAGE if kind == "header" else LOG_MESSAGE, confirmed=kind == "header")
    pairs = [(m.group(1), m.group(2)) for m in re.finditer(r"(?<![\w.])\$?(\w+)\s*=(?![=>])\s*([^;\n]+)", code)]
    macs = _mac_names(pairs, makes)
    for no, a, b in compares:
        if any(re.fullmatch(r"\d.*|null|NULL|undefined|true|false|TRUE|FALSE|typeof", x) or re.search(r"\.length(?:\(\))?$|^strlen|^count", x)
               for x in (a, b)):
            continue
        hit = any(re.search(makes, x) or set(re.findall(r"\w+", x)) & macs for x in (a, b))
        if not hit:
            sent = [reaches(x, no, "") for x in (a, b)]
            hit = sent[0] != sent[1] and bool(SECRET_VALUE.search(_label(b if sent[0] else a)))
        if hit:
            _add_finding(findings, no, TIMING_MESSAGE.format(SAFE_COMPARE[lang]), confirmed=True)
    for m in origins:                             # the caller's own origin is sent back unchecked
        no = line_at(m.start())
        rest = lines[no - 1].split("Access-Control-Allow-Origin", 1)[1]
        value = re.search(r"\$\w+(?:\[[^\]]*\])?", rest) if lang == "php" else re.match(r"[\"']\s*,\s*(.+?)\)\s*;?\s*$", rest)
        if value and not is_comment(lines[no - 1]) and reaches(value.group(0) if lang == "php" else value.group(1), no, "header"):
            _add_finding(findings, no, CORS_MESSAGE, confirmed=True)
    _cors_options_rule(lang, code, line_at, findings)


class _Pair:
    """The two sides of a comparison, whichever alternative of the pattern matched."""

    def __init__(self, m):
        self.sides = [g for g in m.groups() if g] + ["", ""]

    def group(self, i: int) -> str:
        return self.sides[i - 1]


def _label(operand: str) -> str:
    """The name a value goes by: $config['api_key'] -> api_key, request.getHeader("X-Token") -> X-Token"""
    m = re.search(r"([\w-]+)[\"']?\s*[\])]*$", operand)
    return m.group(1) if m else ""


def _cors_options_rule(lang: str, code: str, line_at, findings: list) -> None:
    """The CORS settings of the cors package (Express) and of Spring."""
    if lang == "js":
        for m in re.finditer(r"\bcors\s*\(\s*\{", code):
            text = code[m.start():_closing(code, m.end() - 1) + 1]
            origin = re.search(r"\borigin\s*:\s*(true\b|\[?\s*[\"']\*[\"'])", text)
            if origin and re.search(r"\bcredentials\s*:\s*true\b", text):       # origin: true sends every origin back
                _add_finding(findings, line_at(m.start() + origin.start()), CORS_MESSAGE, confirmed=origin.group(1) == "true")
    elif lang == "java":
        for m in re.finditer(r"@CrossOrigin\s*\(", code):
            text = code[m.start():_closing(code, m.end() - 1) + 1]
            if re.search(r"\"\*\"", text) and re.search(r"allowCredentials\s*=\s*\"true\"", text):
                _add_finding(findings, line_at(m.start()), CORS_MESSAGE, confirmed="originPatterns" in text)
        wide = re.search(r"\.(?:allowedOrigin(?:s|Patterns)|(?:add|set)AllowedOrigin(?:s|Pattern|Patterns)?)\s*\([^;)]*\"\*\"", code)
        if wide and re.search(r"\.(?:allowCredentials|setAllowCredentials)\s*\(\s*true\s*\)", code):
            _add_finding(findings, line_at(wide.start()), CORS_MESSAGE, confirmed="Pattern" in wide.group(0))


def _java_starts(code: str) -> dict:
    """Spring / JAX-RS method parameters that are filled from the request."""
    out = {}
    for m in re.finditer(r"@(?:RequestParam|PathVariable|RequestHeader|CookieValue|RequestBody|QueryParam|PathParam|HeaderParam|FormParam)\b"
                         r"(?:\s*\([^()]*\))?\s+(?:final\s+)?([\w.<>\[\]]+)\s+(\w+)", code):
        method = re.findall(r"(\w+)\s*\((?=[^;{}]*$)", code[max(0, m.start() - 600):m.start()])
        name = next((x for x in method if not re.match(r"(?:\w+Mapping|RequestParam|PathVariable|RequestHeader|CookieValue|RequestBody|"
                                                       r"QueryParam|PathParam|HeaderParam|FormParam|Path)$", x)), None)
        if name:
            number = re.fullmatch(r"int|long|double|float|boolean|short|Integer|Long|Double|Boolean|UUID", m.group(1))
            out[(name, m.group(2))] = Val("data", frozenset({"number"}) if number else frozenset(), src=True)
    return out


def _zip_slip_rule(code: str, lines: list[str], findings: list) -> None:
    """CWE-22: the name of an archive entry ("../../x") becomes part of the path that is written."""
    entries = set(re.findall(r"\b(?:Zip|Jar|\w*Archive)Entry\s+(\w+)\b", code))
    if not entries or not re.search(r"FileOutputStream|Files\s*\.\s*(?:copy|write|newOutputStream|createDirector)|transferTo|\.mkdirs?\s*\(|FileUtils", code):
        return
    raw = r"\b(?:" + "|".join(sorted(entries)) + r")\.getName\s*\(\s*\)"
    names = {m.group(1) for m in re.finditer(r"\b(\w+)\s*=\s*" + raw, code)}
    used = raw + "".join(rf"|(?<![\w.\"]){n}\b(?!\s*\()" for n in sorted(names))
    checked = (re.search(r"getCanonical(?:Path|File)|\.normalize\s*\(|\.toRealPath\s*\(", code) and re.search(r"\.startsWith\s*\(", code)) \
        or re.search(r"\.contains\s*\(\s*\"\.\.", code)
    for no, text in enumerate(lines, 1):
        for m in re.finditer(r"\bnew\s+(?:[\w$]+\.)*File(?:OutputStream|Writer)?\s*\(|\.resolve\s*\(|\bPaths\.get\s*\(|\bPath\.of\s*\(", text):
            if is_comment(text) or not re.search(used, " ".join(_split_args(text, m.end() - 1))) or re.search(r"\)\s*\.\s*getName\s*\(\s*\)\s*;", text):
                continue
            if checked:
                _mark_safe(findings, no, "path", "the program checks that the final path stays inside the target folder")
            else:
                _add_finding(findings, no, "the name of an archive entry becomes part of a file path; a name like ../../x writes outside "
                                           "the target folder (possible path traversal)", confirmed=True)
            break


def more_findings(lang: str, lines: list[str], findings: list) -> None:
    """Runs the rules of 0.6.4. An error in one of them never breaks the pre-scan or the other rules."""
    def step(rule, *args):
        try:
            return rule(*args)
        except Exception:
            if DEBUG:
                raise
            return None

    code = "\n".join(lines)
    if lang == "js" and re.search(r"\.\s*(?:delete|put|patch|post|get|all)\s*\(", code) and AUTH_NAME.search(code) \
            or lang == "java" and re.search(JAVA_GUARDS, code):
        step(_access_rule, lang, code, None, findings)
    if lang in LOG_CALLS:
        step(_text_small_rules, lang, lines, findings)
    if lang == "python":
        py = step(PyFile, lines) if _py_wanted(code) else None
        if py is None:
            return
        step(_access_rule, lang, code, py, findings)
        if py.llm or py.tools:
            step(_ai_answer_rules, py, findings)
            step(_system_prompt_rule, py, findings)
            step(_ai_inputs, py, findings)
        step(_model_file_rules, py, findings)
        step(_python_small_rules, py, findings)


def _py_wanted(code: str) -> bool:
    """A quick look before the slower parsing: does the file use anything the new Python rules know?"""
    return bool(LLM_LIB.search(code) or re.search(
        r"trust_remote_code|\btool\b|\btorch\b|\bjoblib\b|cloudpickle|read_pickle|allow_pickle|safe_mode", code)
                or re.search(r"\bsend_header\b|\bhmac\b|\bCORS|Access-Control-Allow-Origin", code)
                or (re.search(USER_INPUT.pattern + "|" + PY_ROUTE_LINE, code) and re.search(r"(?i)\blog\w*\.\w+\s*\(|[!=]=.*(?:key|secret|signature|token)|"
                                                          r"(?:key|secret|signature|token)\b.*[!=]=", code))
                or (re.search(PY_ROUTE + r"|\bapi_view\b|\bdjango\b", code) and AUTH_NAME.search(code)))


def scan(code: str, file_name: str = "") -> tuple[str, list[Finding]]:
    """Returns (language, findings), duplicates removed, sorted by line."""
    lang = detect_language(code, file_name)
    scanner = SCANNERS.get(lang)
    if scanner is None:
        return lang, []
    seen, unique = set(), []
    lines = code.splitlines()
    for f in sorted(scanner(lines) + scan_common(lines, lang, code), key=lambda f: (f.line, f.kind)):
        key = (f.line, f.kind, f.message)
        if key not in seen:
            seen.add(key)
            unique.append(f)
    protect_findings(lang, lines, unique)
    more_findings(lang, lines, unique)
    unique.sort(key=lambda f: (f.line, f.kind))
    return lang, unique


# The usual CWE for each kind of pattern, like the CWE tag on a Semgrep or CodeQL rule.
# The model may still choose a more specific one from the reference material.
POSSIBLE_CWE = {
    "incorrect function arguments": "CWE-628",
    "SQL injection": "CWE-89", "command injection": "CWE-78", "code injection": "CWE-94",
    "template injection": "CWE-1336", "LDAP injection": "CWE-90", "XPath injection": "CWE-643",
    "XML injection": "CWE-91", "XSS": "CWE-79", "path traversal": "CWE-22",
    "unrestricted upload": "CWE-434", "unrestricted upload / path traversal": "CWE-434 or CWE-22",
    "insecure deserialization": "CWE-502", "XXE": "CWE-611", "SSRF": "CWE-918",
    "open redirect": "CWE-601", "unsafe reflection": "CWE-470", "CSRF": "CWE-352",
    "session fixation": "CWE-384", "IDOR / missing authorization": "CWE-639",
    "incorrect authorization": "CWE-863", "improper authentication": "CWE-347",
    "mass assignment": "CWE-915", "prototype pollution": "CWE-1321",
    "mass assignment / prototype pollution": "CWE-915 or CWE-1321",
    "hard-coded credentials": "CWE-798", "cleartext transmission": "CWE-319",
    "sensitive data in logs": "CWE-532", "information exposure": "CWE-200",
    "error message information exposure": "CWE-209",
    "information exposure / active debug code": "CWE-489",
    "weak hash": "CWE-328", "weak password hash": "CWE-916",
    "broken or risky cryptography": "CWE-327", "inadequate encryption strength": "CWE-326",
    "weak randomness": "CWE-330", "improper certificate validation": "CWE-295",
    "incorrect permission assignment": "CWE-732", "ReDoS": "CWE-1333",
    "resource exhaustion": "CWE-770", "infinite loop": "CWE-835",
    "race condition": "CWE-362", "TOCTOU race": "CWE-367",
    "insecure temporary file / race": "CWE-367",
    "buffer overflow": "CWE-120 or CWE-787", "off-by-one": "CWE-125 read or CWE-787 write",
    "integer overflow": "CWE-190", "integer overflow/underflow": "CWE-190 or CWE-191",
    "memory leak": "CWE-401", "use-after-free": "CWE-416", "double free": "CWE-415",
    "format string vulnerability": "CWE-134", "cleartext storage": "CWE-312",
    "divide by zero": "CWE-369", "reachable assertion": "CWE-617",
    "uncontrolled recursion": "CWE-674", "uncontrolled memory allocation": "CWE-770 or CWE-789",
    "unlimited resource allocation": "CWE-770", "type confusion": "CWE-843",
    "free of pointer not at start of buffer": "CWE-761",
    "incorrect check of return value": "CWE-253", "unchecked return value": "CWE-252",
    "NULL pointer dereference": "CWE-476", "PHP file inclusion": "CWE-98",
    "NoSQL injection": "CWE-943", "use of less trusted source": "CWE-348", "directory listing": "CWE-548",
    "trust boundary violation": "CWE-501",
    "unsafe model file": "CWE-502", "download of code without integrity check": "CWE-494",
    "missing authentication": "CWE-306", "missing authorization": "CWE-862",
    "HTTP header injection": "CWE-113", "log injection": "CWE-117", "timing attack": "CWE-208",
    "permissive CORS policy": "CWE-942",
    "excessive agency": "CWE-862", "prompt injection": "CWE-1427",
}


CWE_NAMES = {
    113: "Improper Neutralization of CRLF Sequences in HTTP Headers ('HTTP Request/Response Splitting')",
    117: "Improper Output Neutralization for Logs", 208: "Observable Timing Discrepancy",
    942: "Permissive Cross-domain Security Policy with Untrusted Domains",
    306: "Missing Authentication for Critical Functionality", 494: "Download of Code Without Integrity Check", 862: "Missing Authorization",
    1427: "Improper Neutralization of Input Used for LLM Prompting",
    628: "Function Call with Incorrectly Specified Arguments",
    20: "Improper Input Validation", 22: "Improper Limitation of a Pathname to a Restricted Directory ('Path Traversal')",
    77: "Improper Neutralization of Special Elements used in a Command ('Command Injection')",
    78: "Improper Neutralization of Special Elements used in an OS Command ('OS Command Injection')",
    79: "Improper Neutralization of Input During Web Page Generation ('Cross-site Scripting')",
    89: "Improper Neutralization of Special Elements used in an SQL Command ('SQL Injection')",
    90: "Improper Neutralization of Special Elements used in an LDAP Query ('LDAP Injection')",
    91: "XML Injection (aka Blind XPath Injection)",
    94: "Improper Control of Generation of Code ('Code Injection')",
    95: "Improper Neutralization of Directives in Dynamically Evaluated Code ('Eval Injection')",
    98: "Improper Control of Filename for Include/Require Statement in PHP Program ('PHP Remote File Inclusion')",
    120: "Buffer Copy without Checking Size of Input ('Classic Buffer Overflow')", 125: "Out-of-bounds Read",
    134: "Use of Externally-Controlled Format String", 190: "Integer Overflow or Wraparound",
    191: "Integer Underflow (Wrap or Wraparound)", 200: "Exposure of Sensitive Information to an Unauthorized Actor",
    209: "Generation of Error Message Containing Sensitive Information", 252: "Unchecked Return Value",
    253: "Incorrect Check of Function Return Value", 295: "Improper Certificate Validation",
    312: "Cleartext Storage of Sensitive Information", 319: "Cleartext Transmission of Sensitive Information",
    326: "Inadequate Encryption Strength", 327: "Use of a Broken or Risky Cryptographic Algorithm",
    328: "Use of Weak Hash", 330: "Use of Insufficiently Random Values", 347: "Improper Verification of Cryptographic Signature",
    348: "Use of Less Trusted Source", 352: "Cross-Site Request Forgery (CSRF)",
    362: "Concurrent Execution using Shared Resource with Improper Synchronization ('Race Condition')",
    367: "Time-of-check Time-of-use (TOCTOU) Race Condition", 369: "Divide By Zero", 384: "Session Fixation",
    401: "Missing Release of Memory after Effective Lifetime", 415: "Double Free", 416: "Use After Free",
    434: "Unrestricted Upload of File with Dangerous Type", 476: "NULL Pointer Dereference", 489: "Active Debug Code",
    501: "Trust Boundary Violation", 502: "Deserialization of Untrusted Data", 532: "Insertion of Sensitive Information into Log File",
    548: "Exposure of Information Through Directory Listing", 601: "URL Redirection to Untrusted Site ('Open Redirect')",
    611: "Improper Restriction of XML External Entity Reference", 614: "Sensitive Cookie in HTTPS Session Without 'Secure' Attribute",
    617: "Reachable Assertion", 639: "Authorization Bypass Through User-Controlled Key",
    643: "Improper Neutralization of Data within XPath Expressions ('XPath Injection')",
    732: "Incorrect Permission Assignment for Critical Resource", 761: "Free of Pointer not at Start of Buffer",
    770: "Allocation of Resources Without Limits or Throttling", 787: "Out-of-bounds Write",
    674: "Uncontrolled Recursion", 789: "Memory Allocation with Excessive Size Value", 843: "Access of Resource Using Incompatible Type ('Type Confusion')",
    400: "Uncontrolled Resource Consumption", 824: "Access of Uninitialized Pointer", 832: "Unlock of a Resource that is not Locked",
    798: "Use of Hard-coded Credentials", 835: "Loop with Unreachable Exit Condition ('Infinite Loop')",
    863: "Incorrect Authorization", 915: "Improperly Controlled Modification of Dynamically-Determined Object Attributes",
    916: "Use of Password Hash With Insufficient Computational Effort", 918: "Server-Side Request Forgery (SSRF)",
    943: "Improper Neutralization of Special Elements in Data Query Logic", 1004: "Sensitive Cookie Without 'HttpOnly' Flag",
    1321: "Improperly Controlled Modification of Object Prototype Attributes ('Prototype Pollution')",
    1333: "Inefficient Regular Expression Complexity", 1336: "Improper Neutralization of Special Elements Used in a Template Engine",
}
FIX_HINTS = {
    "header": "Remove carriage return and line feed from the value before putting it into the header.",
    "log": "Remove or encode line breaks in the value before logging it.",
    208: "Compare secrets with a constant-time function (hmac.compare_digest, MessageDigest.isEqual, hash_equals, timingSafeEqual).",
    942: "Allow only a fixed list of origins when credentials are allowed.",
    306: "Put the same login check (decorator, middleware or annotation) on this route as on the others.",
    494: "Leave trust_remote_code off, or pin the reviewed code with revision=<commit hash>.",
    862: "Check that the current user (or agent) is allowed to do this action before doing it.",
    1427: "Keep the system message fixed and send the user's text as a separate message with the role user.",
    628: "Pass the arguments in the order the function expects; never pass a string literal where the function writes.",
    "sql": "Use a parameterized query (prepared statement) instead of building the SQL text.",
    "cmd": "Do not build shell commands from input; pass arguments as a list or escape them (escapeshellarg / shlex.quote).",
    "code": "Never evaluate input as code; use a fixed mapping or a safe parser instead.",
    "ldap": "Escape the value with an LDAP filter escaping function before building the filter.",
    "xpath": "Use parameterized XPath (variables) or escape the value for the XPath string.",
    "xss": "Escape the value for its HTML context (e.g. htmlspecialchars / html.escape) before writing it.",
    "path": "Allow only known file names (or basename()) and check the final path stays inside the folder.",
    "redirect": "Redirect only to an allow-listed URL or a relative path.",
    "nosql": "Convert the value to the expected type (String/Number) before putting it into the query.",
    "url": "Allow only known hosts and schemes before making the request.",
    "trust": "Validate the value before storing it in the session.",
    120: "Check the length against the buffer size (use snprintf / strncpy with sizeof).",
    125: "Check the index against the buffer size before reading.", 787: "Check the index against the buffer size before writing.",
    134: "Use a constant format string: printf(\"%s\", value).", 190: "Check the operands before the arithmetic or use a wider type.",
    401: "Free the memory on every path when it is no longer needed.", 415: "Set the pointer to NULL after free and free it only once.",
    416: "Do not use the pointer after free; set it to NULL after freeing.", 761: "Pass the original pointer returned by malloc to free().",
    835: "Fix the loop condition so that it can become false.", 362: "Protect the shared data with a lock or use atomic operations.",
    367: "Open the file once and check the opened handle instead of the path.", 369: "Check that the divisor is not zero before dividing.",
    253: "Compare the result with the function's documented error value (NULL for pointers).",
    252: "Check the return value and stop on error.", 476: "Check the pointer for NULL before using it.",
    617: "Replace the assertion on input with a normal check.", 798: "Load the secret from configuration or a secret store.",
    674: "Make sure every call moves toward the stopping case, and limit the depth when it comes from input.",
    770: "Put an upper limit on how many processes, threads or bytes one request can use.",
    789: "Check the requested size against a maximum before allocating.",
    843: "Use memcpy or a union to read the bytes as another type, and keep each object at its own type.",
    312: "Store a salted hash or encrypt the secret instead of plain text.", 532: "Do not log secrets; mask them.",
    328: "Use a strong hash (SHA-256 or better; for passwords bcrypt/argon2).", 327: "Use a modern algorithm such as AES-GCM.",
    330: "Use a cryptographically secure random generator (SecureRandom / secrets).", 614: "Set the Secure flag on the cookie.",
    1004: "Set the HttpOnly flag on the cookie.", 502: "Do not deserialize untrusted data; use a safe format such as JSON.",
    611: "Disable DTDs and external entities in the XML parser.", 548: "Turn off directory listing for this path.",
    348: "Use the connection address (or a trusted proxy setting) instead of a client header.", 943: "Convert the value to the expected type before querying.",
}


def _cwe_class(cwe: int) -> set:
    classes = set()
    for cls, ids in {"sql": {89, 943, 564}, "cmd": {77, 78, 88}, "code": {94, 95, 1336, 917, 470},
                     "ldap": {90}, "xpath": {643, 91}, "xml": {91}, "xss": {79, 80, 116},
                     "path": {22, 23, 36, 73, 98, 434, 829}, "redirect": {601}, "nosql": {943},
                     "url": {918}, "trust": {501}, "xxe": {611, 776, 827},
                     "header": {93, 113}, "log": {117}}.items():
        if cwe in ids:
            classes.add(cls)
    return classes


# CWEs the model tends to mix up with each other (memory lifetime, resource use, types)
CWE_FAMILIES = [
    {415, 416, 476, 690, 761, 763, 824, 825},
    {400, 674, 770, 789, 832, 834, 835},
    {588, 704, 843},
    {284, 285, 306, 862},
]

# kinds the safety net does not add back (they are often side issues or noise)
NET_SKIP = {"sensitive data in logs", "error message information exposure", "CSRF", "integer overflow",
            "integer overflow/underflow", "information exposure", "resource exhaustion",
            "uncontrolled memory allocation",
            "missing authentication", "missing authorization"}     # the check may be in another file: the model decides
# kinds it adds back only when outside data is known to reach the line
NET_CONFIRMED = {"unsafe model file", "download of code without integrity check", "excessive agency", "prompt injection",
                 "timing attack", "permissive CORS policy"}


def parse_answer(answer: str) -> list[dict]:
    """The LINE / CWE / REASON / FIX blocks of a model answer."""
    blocks = []
    for part in re.split(r"(?m)^\s*(?=\**\s*LINE\s*\**\s*:)", answer or ""):
        m = re.match(r"\**\s*LINE\s*\**\s*:\s*\**\s*(\d+)", part.strip())
        if not m:
            continue
        cwe = re.search(r"CWE-(\d+)", part)
        blocks.append({"line": int(m.group(1)), "cwe": int(cwe.group(1)) if cwe else None, "text": part.strip()})
    return blocks


# CWE named in words only ("CWE: SQL Injection"): the number it most likely means
NAME_TO_CWE = [
    (r"sql\s*injection", 89), (r"cross[- ]site scripting|\bxss\b", 79), (r"os command|command injection", 78),
    (r"path traversal|directory traversal", 22), (r"buffer overflow|out[- ]of[- ]bounds write", 120),
    (r"format string", 134), (r"use[- ]after[- ]free", 416), (r"double free", 415), (r"deserializ", 502),
    (r"integer overflow", 190), (r"\bxxe\b|external entit", 611), (r"open redirect", 601),
    (r"\bssrf\b|server[- ]side request", 918), (r"ldap injection", 90), (r"xpath injection", 643),
    (r"hard[- ]?coded", 798), (r"null pointer", 476), (r"file inclusion", 98), (r"code injection", 94),
    (r"unrestricted (file )?upload", 434), (r"memory leak", 401), (r"race condition", 362),
    (r"cross[- ]site request|\bcsrf\b", 352), (r"trust boundary", 501),
]
# words that a line must contain to be a place where that kind of use can happen
SINK_WORDS = {
    "sql": r"select|insert|update|delete|query|execute|exec|sql|cursor|prepare",
    "cmd": r"exec|system|popen|spawn|shell|process|subprocess|run|call|passthru|`",
    "code": r"eval|exec|compile|assert|create_function|include|require|import|script",
    "ldap": r"ldap|search|filter", "xpath": r"xpath|evaluate|compile|query|select", "xml": r"xml|<\w",
    "xss": r"echo|print|write|response|render|send|innerhtml|html|return|<\w|\?>|\bres\.|\bout\.",
    "path": r"file|open|path|read|write|include|require|dir|unlink|send|stream|load|save|copy",
    "redirect": r"redirect|location|header|url|navigate", "nosql": r"find|query|where|collection|aggregate",
    "url": r"url|http|request|fetch|open|connect|curl|get\(", "trust": r"session|attribute|setattr",
    "header": r"header|cookie|redirect", "log": r"log|print",
}
CLASS_KIND = {}
for _k, _c in SINK_OF_KIND.items():
    CLASS_KIND.setdefault(_c, _k)


def _model_lines_safe(lang: str, lines: list, wanted: dict) -> set:
    """wanted: line -> class. Returns the lines where the value tracking shows that the values used are
    constants or protected for that class (only lines that really use a variable)."""
    if lang not in ("java", "php", "python") or not lines:
        return set()
    fakes = []
    for line, cls in wanted.items():
        if not 0 < line <= len(lines) or cls not in CLASS_KIND:
            continue
        rhs = re.sub(STRING_LITERAL, '""', _strip_lhs(lang, lines[line - 1]))
        refs = [m.group(0) for m in re.finditer(r"\$?[A-Za-z_][\w.]*", rhs)
                if not re.match(r"\s*\(", rhs[m.end():]) and m.group(0).lstrip("$") not in KEYWORDS
                and (lang != "php" or m.group(0).startswith("$"))]
        if refs:
            fakes.append(Finding(line, "check", f"model report (possible {CLASS_KIND[cls]})"))
    if fakes:
        protect_findings(lang, lines, fakes)
    return {f.line for f in fakes if f.kind == "safe"}


def _field(text: str, name: str) -> str:
    """One field of a model block, without markdown and without the prose that may follow it."""
    m = re.search(rf"(?ims)^[\s>*#-]*\**\s*{name}\s*\**\s*:\s*\**\s*(.+?)"
                  rf"(?=^[\s>*#-]*\**\s*(?:LINE|CWE|REASON|FIX)\s*\**\s*:|\n\s*\n|\Z)", text)
    if not m:
        return ""
    return re.sub(r"\s+", " ", m.group(1).replace("**", "")).strip()


def _clean_block(b: dict) -> str:
    """LINE / CWE / REASON / FIX only: no bold, no numbered lists, no paragraphs after the block."""
    cwe = _field(b["text"], "CWE") or (f"CWE-{b['cwe']} {CWE_NAMES.get(b['cwe'], '')}".strip() if b["cwe"] else "")
    out = [f"LINE: {b['line']}"] + [f"{k}: {v}" for k, v in
                                     (("CWE", cwe), ("REASON", _field(b["text"], "REASON")),
                                      ("FIX", _field(b["text"], "FIX"))) if v]
    return "\n".join(out)


def verify_findings(findings: list, n_lines: int, answer: str, max_blocks: int = 5, net: bool = True,
                    lines: list | None = None, lang: str = "") -> str:
    """The checking step after the model: removes reports on lines the pre-scan proved protected
    (or on lines that only read input), removes repeats and impossible line numbers, keeps at most
    max_blocks, and adds back clear pre-scan findings the model did not mention.
    With the code (lines, lang) it also drops injection-type reports on lines whose values are constants,
    and on non-sink lines when every place of that kind of use in the file is protected."""
    blocks = parse_answer(answer)
    for b in blocks:                              # "CWE: SQL Injection" without a number
        if b["cwe"] is None:
            body = b["text"].split("\n", 1)[1] if "\n" in b["text"] else ""
            guess = next((c for pat, c in NAME_TO_CWE if re.search(pat, body, re.I)), None)
            if guess:
                b["cwe"] = guess
                new_line = f"CWE: CWE-{guess} {CWE_NAMES.get(guess, '')}".rstrip()
                b["text"] = re.sub(r"(?im)^\s*\**\s*CWE\s*\**\s*:.*$", new_line, b["text"], count=1) \
                    if re.search(r"(?im)^\s*\**\s*CWE\s*\**\s*:", b["text"]) else \
                    b["text"].replace("\n", "\n" + new_line + "\n", 1)
    # same family, wrong member: the pre-scan saw the exact mechanism on that line (e.g. "freed again"
    # is a double free, not a use-after-free), so its CWE is the more precise one
    for b in blocks:
        if not b["cwe"]:
            continue
        for f in findings:
            if f.kind != "check" or f.line != b["line"]:
                continue
            m = re.search(r"usually CWE-(\d+)\)", with_cwe(f.message))
            h = int(m.group(1)) if m else None
            if h and h != b["cwe"] and any(h in fam and b["cwe"] in fam for fam in CWE_FAMILIES):
                new_line = f"CWE: CWE-{h} {CWE_NAMES.get(h, '')}".rstrip()
                b["text"] = re.sub(r"(?im)^\s*\**\s*CWE\s*\**\s*:.*$", new_line, b["text"], count=1)
                b["cwe"] = h
                break
    numbered_lines = {b["line"] for b in blocks if b["cwe"]}
    blocks = [b for b in blocks if b["cwe"] or b["line"] not in numbered_lines]
    protected: dict[int, set] = {}
    for f in findings:
        if f.kind == "safe":
            protected.setdefault(f.line, set()).update(_SAFE_WORDS(f.message))
    sinks = {f.line for f in findings if f.kind in ("check", "safe")}
    inputs = {f.line for f in findings if f.kind == "input"} - sinks
    # per class: lines where the pre-scan saw that kind of use, and whether any of them is still open
    class_lines: dict[str, set] = {}
    class_open: set = set()
    for f in findings:
        if f.kind == "check" and _sink_class(f.message):
            class_lines.setdefault(_sink_class(f.message), set()).add(f.line)
            class_open.add(_sink_class(f.message))
        elif f.kind == "safe":
            for c in _SAFE_WORDS(f.message, fallback=False):
                class_lines.setdefault(c, set()).add(f.line)
    # a report a few lines away from the one open place of that kind of use: move it there
    open_lines: dict[str, set] = {}
    for f in findings:
        if f.kind == "check" and _sink_class(f.message):
            open_lines.setdefault(_sink_class(f.message), set()).add(f.line)
    for b in blocks:
        for c in (_cwe_class(b["cwe"]) if b["cwe"] else set()):
            if b["line"] in class_lines.get(c, set()):
                break
            near = sorted(l for l in open_lines.get(c, set()) if 0 < abs(l - b["line"]) <= 5)
            text = lines[b["line"] - 1] if lines and 0 < b["line"] <= len(lines) else ""
            if len(near) == 1 and not (c in SINK_WORDS and re.search(SINK_WORDS[c], text, re.I)):
                b["text"] = re.sub(r"(LINE\s*\**\s*:\s*\**\s*)\d+", rf"\g<1>{near[0]}", b["text"], count=1)
                b["line"] = near[0]
                break
    wanted = {}
    for b in blocks:
        for c in (_cwe_class(b["cwe"]) if b["cwe"] else set()):
            if b["line"] not in class_lines.get(c, set()):
                wanted.setdefault(b["line"], c)
    constant_lines = _model_lines_safe(lang, lines or [], wanted) if lines else set()
    kept, seen = [], set()
    for b in blocks:
        cls = _cwe_class(b["cwe"]) if b["cwe"] else set()
        if not 1 <= b["line"] <= max(n_lines, 1):
            continue
        if b["line"] in protected and cls & protected[b["line"]]:
            continue
        if b["line"] in inputs and cls:
            continue
        if b["line"] in constant_lines and cls:
            continue
        if b["cwe"] == 434 and lines and not re.search(
                r"\$_FILES|move_uploaded_file|request\.files|\.getPart|MultipartFile|transferTo|multer|req\.files|"
                r"upload|FileStorage|formidable|busboy", "\n".join(lines), re.I):
            continue                              # "unrestricted upload" needs an upload in the file
        if lang == "python" and "xss" in cls and lines and 0 < b["line"] <= len(lines) \
                and not _py_in_handler(lines, b["line"]) \
                and not re.search(r"<\w|</|\.write\s*\(|render|make_response|Response\s*\(|\bprint\s*\(|\bsend",
                                  lines[b["line"] - 1]):
            continue                              # a helper's return value is not a page; the handler is
        text = lines[b["line"] - 1] if lines and b["line"] <= len(lines) else None
        if text is not None and any(
                c in class_lines and c not in class_open and b["line"] not in class_lines[c]
                and c in SINK_WORDS and not re.search(SINK_WORDS[c], text, re.I) for c in cls):
            continue                              # every such use in the file is protected, and this line is none
        key = (b["line"], b["cwe"])
        if key in seen:
            continue
        seen.add(key)
        kept.append(b)
    kept = kept[:max_blocks]
    if net:
        reported = {(b["line"], b["cwe"]) for b in kept}
        cwes = {b["cwe"] for b in kept}
        for f in findings:
            if f.kind != "check" or len(kept) >= max_blocks:
                continue
            m = re.search(r"\(possible ([^),]*)", f.message)
            kind = m.group(1) if m else ""
            if kind in NET_SKIP or (kind == "buffer overflow" and (not re.match(
                    r"(gets|strcpy|strcat|sprintf|vsprintf|scanf|sscanf|fscanf|wcscpy)", f.message)
                    or "only numbers" in f.message)):
                continue
            if (kind in SINK_OF_KIND or kind in NET_CONFIRMED) and not f.confirmed:
                continue                  # injection-type flags: only when outside data is known to reach the line
            hint = re.search(r"usually CWE-(\d+)", with_cwe(f.message))
            if not hint:
                continue
            cwe = int(hint.group(1))
            same_line = [b for b in kept if b["line"] == f.line]
            if cwe in cwes or any(b["cwe"] and (b["cwe"] == cwe or _cwe_class(b["cwe"]) & _cwe_class(cwe)) for b in same_line):
                continue
            fix = FIX_HINTS.get(cwe) or next((FIX_HINTS[c] for c in _cwe_class(cwe) if c in FIX_HINTS), "Validate the input before this use.")
            reason = re.sub(r"\s*\(possible [^)]*\)", "", f.message).strip().replace(" -> ", ": ").rstrip(".?") + "."
            kept.append({"line": f.line, "cwe": cwe, "text":
                         f"LINE: {f.line}\nCWE: CWE-{cwe} {CWE_NAMES.get(cwe, '')}".rstrip() +
                         f"\nREASON: (found by the pre-scan) {reason[0].upper() + reason[1:]}\nFIX: {fix}"})
            cwes.add(cwe)
    if not kept:
        return "NO_VULNERABILITY_FOUND"
    return "\n\n".join(b["text"] if b["text"].startswith(f"LINE: {b['line']}\nCWE: ") and "(found by the pre-scan)"
                         in b["text"] else _clean_block(b) for b in kept)


def _SAFE_WORDS(message: str, fallback: bool = True) -> set:
    """Which kind of use a 'protected' line was (its '(possible ...)' text was removed)."""
    words = {"SQL": "sql", "shell command": "cmd", "command": "cmd", "PHP code": "code", "as code": "code",
             "LDAP": "ldap", "XPath": "xpath", "printed into the page": "xss", "HTTP response": "xss",
             "HTML": "xss", "file": "path", "include": "path", "redirect": "redirect",
             "database query object": "nosql", "URL": "url", "XML": "xml", "session": "trust",
             "external entities": "xxe", "HTTP header": "header", "log line": "log"}
    found = {c for w, c in words.items() if w in message}
    if not fallback:
        return found
    return found or {"sql", "cmd", "code", "ldap", "xpath", "xml", "xss", "path", "redirect", "nosql", "url", "trust", "xxe",
                     "header", "log"}


def with_cwe(message: str) -> str:
    """'... (possible XSS)' -> '... (possible XSS, usually CWE-79)'"""
    def add(m: re.Match) -> str:
        kind = m.group(1)
        cwe = POSSIBLE_CWE.get(kind)
        if kind == "insecure cookie":
            cwe = "CWE-1004" if "HttpOnly" in message else "CWE-614"
        return f"(possible {kind}, usually {cwe})" if cwe else m.group(0)
    return re.sub(r"\(possible ([^)]*)\)", add, message)


def format_report(lang: str, findings: list[Finding]) -> str:
    """Turns the findings into the short text that goes into the prompt."""
    inputs = [f for f in findings if f.kind == "input"]
    checks = [f for f in findings if f.kind == "check"]
    safes = [f for f in findings if f.kind == "safe"]
    if not checks and not safes:
        return (f"Pre-scan result (language: {lang})\n"
                "The pre-scan did not flag any line. It only knows simple patterns, "
                "so analyze the code yourself and report only vulnerabilities "
                "you can point to.")
    lines = [f"Pre-scan result (language: {lang})"]
    lines.append("External input enters at (these lines are not vulnerabilities by themselves):")
    lines += [f"- line {f.line}: {f.message}" for f in inputs] or \
             ["- (the pre-scan found none; the code may still read outside data in other ways)"]
    lines.append("Lines to check:")
    lines += [f"- line {f.line}: {with_cwe(f.message)}" for f in checks] or ["- (none)"]
    if safes:
        lines.append("Lines that look dangerous, but the pre-scan traced the value used there "
                     "and found it constant or protected for that use:")
        lines += [f"- line {f.line}: {f.message}" for f in safes]
    return "\n".join(lines)


# ---------------------------------------------------------------
# Open WebUI filter
# ---------------------------------------------------------------
try:
    from pydantic import BaseModel, Field
except ImportError:            # only when testing outside Open WebUI
    BaseModel = object

    def Field(default=None, **kwargs):
        return default

FENCE = re.compile(r"```([\w+#.-]*)[^\n]*\n(.*?)```", re.S)
NUMBERED = re.compile(r"^\s*(\d+): ?(.*)$")
EXT_BY_TAG = {
    "c": ".c", "h": ".h", "cpp": ".cpp", "c++": ".cpp", "cc": ".cpp",
    "python": ".py", "py": ".py", "java": ".java", "php": ".php",
    "javascript": ".js", "js": ".js", "node": ".js", "jsx": ".js",
    "typescript": ".ts", "ts": ".ts", "tsx": ".ts",
}
REPORT_MARK = "Pre-scan result (language:"


def split_numbers(code: str):
    """'12: x = 1' lines -> plain code + the original numbers (None if not numbered)."""
    lines = code.split("\n")
    matches = [NUMBERED.match(l) for l in lines]
    if not any(l.strip() for l in lines) or not all(m or not l.strip() for m, l in zip(matches, lines)):
        return code, None
    plain = [m.group(2) if m else "" for m in matches]
    numbers, last = [], 0
    for m in matches:
        last = int(m.group(1)) if m else last + 1
        numbers.append(last)
    return "\n".join(plain), numbers


def looks_like_code(text: str) -> bool:
    text = split_numbers(text)[0]
    lines = [l for l in text.split("\n") if l.strip()]
    if len(lines) < 2:
        return False
    return detect_language(text) != "unknown" or sum(bool(re.search(r"[;{}()=]", l)) for l in lines) >= len(lines) / 2


CODE_START = re.compile(
    r"^\s*(#|//|/\*|\*|@|<\?|<!|\"\"\"|\'\'\'|import\b|from\s+\S+\s+import\b|def\b|class\b|async\b|return\b|"
    r"package\b|using\b|namespace\b|public\b|private\b|protected\b|static\b|func\b|fn\b|let\b|const\b|var\b|"
    r"function\b|if\b|for\b|while\b|else\b|elif\b|try\b|except\b|catch\b|switch\b|case\b|int\b|char\b|void\b|"
    r"struct\b|typedef\b|module\.exports|require\b|echo\b|print\b|\$|\}|\{|\)|\])")


def _is_prose(line: str):
    """True for a sentence, False for a code line, None for an empty line."""
    t = line.strip()
    if not t:
        return None
    if CODE_START.match(t) or re.search(r"[;{}=<>$\[\]]|\w\(", t):
        return False
    if re.fullmatch(r"(pass|break|continue|end|fi|done|esac|begin|nil|null|true|false|None|True|False)", t):
        return False
    return len(re.findall(r"[^\W\d_]{2,}", t)) >= 2 or bool(re.fullmatch(r"[^\W\d_]{2,}[.!?:,]*", t))


def split_prose(text: str):
    """Code pasted between sentences ("Şu kodu inceler misin?" + code + "Teşekkürler") ->
    (sentences before, code, sentences after). Only whole lines at the start and the end count."""
    lines = text.split("\n")
    start, end = 0, len(lines)
    while start < end and _is_prose(lines[start]) is not False:
        start += 1
    while end > start and _is_prose(lines[end - 1]) is not False:
        end -= 1
    if start >= end:
        return "", text, ""
    while start > 0 and not lines[start - 1].strip():      # keep blank lines with the sentences
        start -= 1
    if start == 0:
        before = ""
    else:
        before = "\n".join(lines[:start])
    code = "\n".join(lines[start:end])
    after = "\n".join(lines[end:])
    if before.strip() == "" and after.strip() == "":
        return "", text, ""
    code_lines = code.split("\n")
    while code_lines and not code_lines[0].strip():         # the code starts at its first real line
        before += "\n"
        code_lines.pop(0)
    return before, "\n".join(code_lines), after


RISKY = re.compile(
    r"(?i)(\bexec\w*\s*\(|\bsystem\s*\(|popen|spawn|\bshell|\.query\s*\(|execute|\beval\b|strcpy|strcat|"
    r"sprintf|\bgets\b|memcpy|alloc\s*\(|\bfree\s*\(|\bopen\s*\(|readObject|unserialize|pickle|yaml\.load|"
    r"innerHTML|redirect|\binclude|\brequire|\brequest\b|argv|getParameter|\$_(GET|POST|REQUEST|COOKIE|FILES)|"
    r"\binput\s*\(|Process|Runtime|password|secret|token|md5|sha1|random|cookie|session|"
    r"\b(SELECT|INSERT|UPDATE|DELETE)\b)")


def condense(plain: str, findings: list, max_chars: int):
    """Code too long for the model's context: keep the lines around what the pre-scan (or a risky call)
    points to, with their real line numbers, and mark the skipped parts. None if the whole code fits."""
    lines = plain.split("\n")
    full = [f"{i}: {l}" for i, l in enumerate(lines, 1)]
    if max_chars <= 0 or sum(len(x) + 1 for x in full) <= max_chars:
        return None
    n = len(lines)
    groups = [
        [f.line for f in findings if f.kind == "check" and getattr(f, "confirmed", False)],
        [f.line for f in findings if f.kind == "check"],
        [f.line for f in findings if f.kind == "input"],
        [i for i, l in enumerate(lines, 1) if RISKY.search(l)],
        [f.line for f in findings if f.kind == "safe"],
    ]
    keep, used = set(), 0
    for i in range(1, min(n, 10) + 1):             # imports / includes tell the language and libraries
        if used + len(full[i - 1]) + 1 <= max_chars // 10:
            keep.add(i)
            used += len(full[i - 1]) + 1
    for group in groups:
        for ln in sorted(set(x for x in group if 0 < x <= n)):
            for w in (8, 3, 0):
                extra = [i for i in range(max(1, ln - w), min(n, ln + w) + 1) if i not in keep]
                cost = sum(len(full[i - 1]) + 1 for i in extra) + 40
                if used + cost <= max_chars:
                    keep.update(extra)
                    used += cost
                    break
    out, i = [], 1
    while i <= n:
        if i in keep:
            out.append(full[i - 1])
            i += 1
            continue
        j = i
        while j <= n and j not in keep:
            j += 1
        out.append(f"[lines {i}-{j - 1} not shown]" if j - 1 > i else f"[line {i} not shown]")
        i = j
    note = (f"NOTE: this code has {n} lines, more than fit at once. Only the parts around the lines that the "
            f"pre-scan or risky calls point to are shown, with their real line numbers; '[lines a-b not shown]' "
            f"marks skipped parts. Use the real line numbers in your answer.")
    return "\n".join(out), note


def analyze(code: str, file_name: str, add_numbers: bool, max_chars: int = 0):
    """Returns (code to show the model, pre-scan report). max_chars > 0: shorten very long code (see condense)."""
    plain, numbers = split_numbers(code)
    lang, findings = scan(plain, file_name)
    report = format_report(lang, findings)
    if numbers:                                   # keep the user's own numbering
        for f in findings:
            if 0 < f.line <= len(numbers):
                f.line = numbers[f.line - 1]
        shown = code
        report = format_report(lang, findings)
    elif add_numbers:
        short = condense(plain, findings, max_chars - len(report)) if max_chars else None
        if short:
            shown, note = short
            report = report + "\n" + note
        else:
            shown = "\n".join(f"{i}: {line}" for i, line in enumerate(plain.split("\n"), 1))
    else:
        shown = plain
    return shown, report


def process_message(text: str, file_name: str = "", add_numbers: bool = True, add_prescan: bool = True,
                    max_chars: int = 0) -> str:
    """What the filter does to one user message. Also used by arama_testi.py.
    max_chars: room for code + report in the model's context (0 = no limit)."""
    if not text or not text.strip() or REPORT_MARK in text or not (add_numbers or add_prescan):
        return text
    reports = []
    n_blocks = max(1, len(FENCE.findall(text)))

    def replace_block(m):
        tag, code = m.group(1), m.group(2).rstrip("\n")
        shown, report = analyze(code, file_name or "snippet" + EXT_BY_TAG.get(tag.lower(), ""), add_numbers,
                                max_chars // n_blocks if max_chars else 0)
        reports.append(report)
        return f"```{tag}\n{shown}\n```"

    if FENCE.search(text):
        new_text = FENCE.sub(replace_block, text)
    else:
        before, code, after = split_prose(text)
        if not (looks_like_code(code) or file_name):
            return text                           # an ordinary question, not code
        shown, report = analyze(code.rstrip(), file_name, add_numbers, max_chars)
        reports.append(report)
        if before.strip() or after.strip():       # sentences around the code stay outside the numbering
            new_text = f"{before.rstrip()}\n\n```\n{shown}\n```\n\n{after.strip()}".strip()
        else:
            new_text = shown
    if add_prescan and reports:
        new_text += "\n\n" + "\n\n".join(reports)
        outside = FENCE.sub("", text) if FENCE.search(text) else (lambda b, c, a: b + a)(*split_prose(text))
        if outside.strip():                       # the user also wrote a question or other text
            new_text += ("\nAnswer only in the required format: one LINE / CWE / REASON / FIX block per "
                         "vulnerability, or NO_VULNERABILITY_FOUND if there is none.")
    return new_text


def findings_for_message(text: str, file_name: str = ""):
    """(number of lines, pre-scan findings) for the code in a user message, numbered as the model saw it."""
    if not text or not text.strip():
        return None
    if REPORT_MARK in text:                       # the message may already hold our report
        text = text.split(REPORT_MARK)[0]
    blocks = FENCE.findall(text)
    if not blocks:
        code = split_prose(text)[1]
        if not (looks_like_code(code) or file_name):
            return None
        blocks = [("", code.rstrip())]
    found, n, context = [], 0, None
    for tag, code in blocks:
        plain, numbers = split_numbers(code.rstrip("\n"))
        lang, fs = scan(plain, file_name or "snippet" + EXT_BY_TAG.get(tag.lower(), ""))
        if numbers:
            for f in fs:
                if 0 < f.line <= len(numbers):
                    f.line = numbers[f.line - 1]
            n = max([n] + numbers)
        else:
            n = max(n, len(plain.split("\n")))
            if len(blocks) == 1:
                context = (lang, plain.split("\n"))
        found += fs
    return n, found, context


def verify_answer(user_text: str, answer: str, file_name: str = "", net: bool = True) -> str:
    """The checking step after the model (see verify_findings). Also used by calistir_owui.py."""
    if not answer or not isinstance(answer, str):
        return answer
    res = findings_for_message(user_text, file_name)
    if res is None:
        return answer
    n, found, context = res
    if not ("LINE" in answer or "NO_VULNERABILITY" in answer):
        paragraphs, seen = [], set()
        for para in re.split(r"\n\s*\n", answer.strip()):
            key = re.sub(r"\W+", " ", para).strip().lower()
            if key and key not in seen and not any(key in k or k in key for k in seen if len(k) > 60):
                seen.add(key)
                paragraphs.append(para.strip())
        text = "\n\n".join(paragraphs)
        if net:
            extra = verify_findings(found, n, "", net=True)
            if extra != "NO_VULNERABILITY_FOUND":
                text += "\n\n" + extra
        return text
    if context:
        return verify_findings(found, n, answer, net=net, lines=context[1], lang=context[0])
    return verify_findings(found, n, answer, net=net)


CODE_EXTS = {".c", ".h", ".cpp", ".cc", ".hpp", ".cs", ".go", ".java", ".js", ".jsx", ".ts", ".tsx", ".mjs",
             ".php", ".py", ".rb", ".rs", ".kt", ".swift", ".scala", ".sh", ".pl", ".lua", ".sql"}
TAG_BY_EXT = {".c": "c", ".h": "c", ".cpp": "cpp", ".cc": "cpp", ".hpp": "cpp", ".cs": "csharp", ".go": "go",
              ".java": "java", ".js": "javascript", ".jsx": "javascript", ".mjs": "javascript", ".ts": "typescript",
              ".tsx": "typescript", ".php": "php", ".py": "python", ".rb": "ruby", ".rs": "rust", ".kt": "kotlin",
              ".swift": "swift", ".scala": "scala", ".sh": "bash", ".pl": "perl", ".lua": "lua", ".sql": "sql"}
UPLOADED_TEXT: dict = {}          # chat id -> user text with the uploaded code, for the answer check in outlet


async def _file_content(item: dict) -> str:
    """Text of a file attached in the chat (paper-clip button), or "" if it cannot be read."""
    f = item.get("file") if isinstance(item.get("file"), dict) else {}
    text = ((f.get("data") or {}).get("content")) if f else None
    if text:
        return text
    try:
        from open_webui.models.files import Files          # only inside Open WebUI
        obj = Files.get_file_by_id(item.get("id") or f.get("id"))
        if hasattr(obj, "__await__"):
            obj = await obj
        data = getattr(obj, "data", None) or {}
        return data.get("content") or ""
    except Exception:
        return ""


def _file_name(item: dict) -> str:
    f = item.get("file") if isinstance(item.get("file"), dict) else {}
    return str(item.get("name") or f.get("filename") or (f.get("meta") or {}).get("name") or "")


def _last_user_text(messages: list):
    for msg in reversed(messages):
        if msg.get("role") == "user":
            content = msg.get("content")
            if isinstance(content, list):
                return msg, "\n".join(p.get("text", "") for p in content if isinstance(p, dict) and p.get("type") == "text")
            return msg, content if isinstance(content, str) else ""
    return None, ""


class Filter:
    class Valves(BaseModel):
        priority: int = Field(default=0, description="Order among filters (lower runs first).")
        add_line_numbers: bool = Field(default=True, description="Number the code lines as 'N: code'.")
        add_prescan: bool = Field(default=True, description="Append the pattern-based pre-scan report.")
        check_answer: bool = Field(default=True, description="Check the model's answer against the pre-scan "
                                   "(drop reports on protected lines, remove repeats, add clear pre-scan findings).")
        inline_uploaded_code: bool = Field(default=True, description="Put uploaded code files into the message "
                                           "(numbered and pre-scanned) instead of sending them through the document search.")
        context_length: int = Field(default=16384, description="The model's context length (num_ctx). Longer code "
                                    "is shortened to the parts the pre-scan points to, so the request never fails.")

    def __init__(self):
        self.valves = self.Valves()

    async def _inline_uploads(self, body: dict, msg: dict, text: str) -> str:
        """Moves attached code files into the user's message. Knowledge base items are left alone."""
        meta = body.get("metadata") if isinstance(body.get("metadata"), dict) else {}
        lists = [l for l in (body.get("files"), meta.get("files")) if isinstance(l, list)]
        taken, blocks = [], []
        for lst in lists:
            for item in lst:
                if not isinstance(item, dict) or item.get("type") != "file" or item.get("legacy") \
                        or item.get("collection_name") or item.get("collection_names"):
                    continue
                key = item.get("id") or _file_name(item)
                if key in [k for k, _ in taken]:
                    continue
                name = _file_name(item)
                content = await _file_content(item)
                ext = ("." + name.rsplit(".", 1)[-1].lower()) if "." in name else ""
                if not content or not (ext in CODE_EXTS or looks_like_code(content)):
                    continue
                taken.append((key, item))
                blocks.append(f"{name}:\n```{TAG_BY_EXT.get(ext, '')}\n{content.rstrip()}\n```")
        if not blocks:
            return text
        keys = {k for k, _ in taken}
        for lst in lists:                             # in place: the same list may be referenced twice
            lst[:] = [i for i in lst if not (isinstance(i, dict) and (i.get("id") or _file_name(i)) in keys)]
        new_text = (text.rstrip() + "\n\n" if text.strip() else "") + "\n\n".join(blocks)
        if isinstance(msg.get("content"), list):
            parts = [p for p in msg["content"] if not (isinstance(p, dict) and p.get("type") == "text")]
            msg["content"] = [{"type": "text", "text": new_text}] + parts
        else:
            msg["content"] = new_text
        return new_text

    async def inlet(self, body: dict, __user__: dict | None = None, __metadata__: dict | None = None) -> dict:
        messages = body.get("messages") or []
        msg, text = _last_user_text(messages)
        if msg is None:
            return body
        if self.valves.inline_uploaded_code:
            try:
                original = text
                text = await self._inline_uploads(body, msg, text)
                if text != original:
                    chat_id = (__metadata__ or {}).get("chat_id") or (body.get("metadata") or {}).get("chat_id")
                    if chat_id:
                        UPLOADED_TEXT[chat_id] = text
                        if len(UPLOADED_TEXT) > 200:
                            UPLOADED_TEXT.pop(next(iter(UPLOADED_TEXT)))
            except Exception:                          # never break the chat
                pass
        # room for code + report: context minus system prompt and knowledge (~5000 tokens) and the answer (~900),
        # about 2.8 characters per token for numbered code
        room = max(3000, int((self.valves.context_length - 5900) * 2.8))
        content = msg.get("content")
        if isinstance(content, str):
            msg["content"] = process_message(content, "", self.valves.add_line_numbers, self.valves.add_prescan, room)
        elif isinstance(content, list):
            for part in content:
                if isinstance(part, dict) and part.get("type") == "text":
                    part["text"] = process_message(part.get("text", ""), "", self.valves.add_line_numbers,
                                                   self.valves.add_prescan, room)
        return body

    def outlet(self, body: dict, __user__: dict | None = None) -> dict:
        if not self.valves.check_answer:
            return body
        messages = body.get("messages") or []
        if not messages or messages[-1].get("role") != "assistant":
            return body
        user, content = _last_user_text(messages[:-1])
        if user is None:
            return body
        cached = UPLOADED_TEXT.get(body.get("chat_id") or "")
        if cached and content.strip() and cached.startswith(content.strip()[:200]):
            content = cached                          # the message had uploaded code files
        try:
            messages[-1]["content"] = verify_answer(content or "", messages[-1].get("content") or "")
        except Exception:                          # never break the chat
            pass
        return body
