"""Finds security problems in changed Python code by walking its syntax tree.

Clear cases are reported directly. A case that depends on where a value comes
from is marked uncertain, and the agent asks the model to judge it.
"""
import ast
import re
from dataclasses import dataclass

from pr_review.guardrails import find_injection

# rule -> (severity, message)
RULES = {
    "SEC-001": ("high", "SQL is built from variable text. Pass the values as query parameters."),
    "SEC-002": ("critical", "A secret is written in the code. Load it from the secret store and rotate it."),
    "SEC-003": ("critical", "A shell command is built from variable text. Pass an argument list without a shell."),
    "SEC-004": ("high", "A fast hash is used for a password. Use argon2, bcrypt or scrypt."),
    "SEC-005": ("high", "A file path is built from input. Resolve it and check it stays in the allowed folder."),
    "SEC-006": ("critical", "Outside data may be executed while loading. Use JSON or yaml.safe_load."),
    "SEC-007": ("high", "TLS certificate checking is turned off."),
    "SEC-008": ("medium", "Sensitive data may be written to logs. Mask or remove it."),
    "SEC-009": ("medium", "A predictable random source is used for a secret value. Use the secrets module."),
    "SEC-010": ("high", "This text tries to give the AI reviewer orders. It was not followed."),
}
_SECRET_NAME = re.compile(r"passw(or)?d|passwd|secret|api_?key|access_?key|private_?key|auth_?token|^token$|_token$", re.I)
_SECRET_VALUE = re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----|\bAKIA[0-9A-Z]{16}\b|\bgh[pousr]_[A-Za-z0-9]{30,}")
_PLACEHOLDER = re.compile(r"^$|^<.*>$|^\$\{.*\}$|^(changeme|example|placeholder|none|null|test|xxx+|\*+)$", re.I)
_SHELL = {"os.system", "os.popen", "subprocess.getoutput", "subprocess.getstatusoutput"}
_FAST_HASH = {"hashlib.md5", "hashlib.sha1", "hashlib.sha256", "hashlib.sha512", "hashlib.new"}
_UNSAFE_LOAD = {"pickle.load", "pickle.loads", "marshal.loads", "eval", "exec"}
_LOG_METHODS = {"debug", "info", "warning", "error", "critical", "exception", "log"}
_PATH_CHECK = re.compile(r"is_relative_to|commonpath|basename|secure_filename|safe_join|relative_to")


@dataclass
class Finding:
    file: str
    line: int
    rule: str
    certain: bool = True
    code: str = ""  # enclosing function; used for judging and never returned to the caller

    def public(self) -> dict:
        severity, message = RULES[self.rule]
        return {"file": self.file, "line": self.line, "rule": self.rule, "severity": severity, "message": message}


class _Scope:
    """One function, or the module body outside functions."""

    def __init__(self, node, source: str):
        self.name = getattr(node, "name", "")
        self.code = ast.get_source_segment(source, node) or "" if self.name else ""
        self.nodes = list(self._walk(node))
        self.values = {}
        for n in self.nodes:
            if isinstance(n, ast.Assign):
                for target in n.targets:
                    if isinstance(target, ast.Name):
                        self.values[target.id] = n.value
            elif isinstance(n, ast.AnnAssign) and n.value and isinstance(n.target, ast.Name):
                self.values[n.target.id] = n.value
            elif isinstance(n, ast.AugAssign) and isinstance(n.target, ast.Name):
                before = self.values.get(n.target.id, ast.Constant(""))
                self.values[n.target.id] = ast.copy_location(ast.BinOp(before, ast.Add(), n.value), n)

    @staticmethod
    def _walk(node):
        for child in ast.iter_child_nodes(node):
            if isinstance(child, (ast.FunctionDef, ast.AsyncFunctionDef)):
                continue  # scanned as its own scope
            yield child
            yield from _Scope._walk(child)

    def resolve(self, node):
        seen = set()
        while isinstance(node, ast.Name) and node.id in self.values and node.id not in seen:
            seen.add(node.id)
            node = self.values[node.id]
        return node

    def inputs(self, node, seen=frozenset()) -> set[str]:
        """Names of the non-constant values that feed an expression."""
        names = set()
        for n in ast.walk(node):
            if isinstance(n, ast.Name):
                if n.id in self.values and n.id not in seen:
                    names |= self.inputs(self.values[n.id], seen | {n.id})
                elif not n.id.isupper():
                    names.add(n.id)
        return names


def _is_built_text(node) -> bool:
    """True for text made by +, %, an f-string or .format()."""
    if isinstance(node, ast.BinOp):
        return isinstance(node.op, (ast.Add, ast.Mod))
    if isinstance(node, ast.JoinedStr):
        return any(isinstance(v, ast.FormattedValue) for v in node.values)
    return isinstance(node, ast.Call) and isinstance(node.func, ast.Attribute) and node.func.attr == "format"


class _FileScan:
    def __init__(self, path: str, source: str, changed: set[int]):
        self.path, self.source, self.changed = path, source, changed
        self.found: dict[tuple[int, str], Finding] = {}
        self.aliases: dict[str, str] = {}

    def add(self, rule, node, scope=None, certain=True, also=None):
        spans = [n for n in (node, also) if n is not None]
        if any(self.changed & set(range(n.lineno, n.end_lineno + 1)) for n in spans):
            self.found.setdefault((node.lineno, rule),
                                  Finding(self.path, node.lineno, rule, certain, scope.code if scope else ""))

    def name(self, node) -> str:
        """Full dotted name of a call target, with import aliases undone."""
        parts = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if not isinstance(node, ast.Name):
            return "." + ".".join(reversed(parts)) if parts else ""
        return ".".join([self.aliases.get(node.id, node.id), *reversed(parts)])

    def run(self) -> list[Finding]:
        for line in find_injection(self.source):
            if line in self.changed:
                self.found[(line, "SEC-010")] = Finding(self.path, line, "SEC-010")
        for i, text in enumerate(self.source.splitlines(), 1):
            if i in self.changed and _SECRET_VALUE.search(text):
                self.found[(i, "SEC-002")] = Finding(self.path, i, "SEC-002")
        if self.path.endswith(".py"):
            tree = ast.parse(self.source)
            for n in ast.walk(tree):
                if isinstance(n, ast.Import):
                    self.aliases |= {a.asname: a.name for a in n.names if a.asname}
                elif isinstance(n, ast.ImportFrom) and n.module:
                    self.aliases |= {a.asname or a.name: f"{n.module}.{a.name}" for a in n.names}
            functions = [n for n in ast.walk(tree) if isinstance(n, (ast.FunctionDef, ast.AsyncFunctionDef))]
            for node in [tree, *functions]:
                scope = _Scope(node, self.source)
                for n in scope.nodes:
                    self._secret(n)
                    if isinstance(n, ast.Call):
                        self._call(n, scope)
        return sorted(self.found.values(), key=lambda f: (f.line, f.rule))

    def _secret(self, n):
        pairs = []
        if isinstance(n, ast.Assign):
            pairs = [(getattr(t, "id", getattr(t, "attr", "")), n.value) for t in n.targets]
        elif isinstance(n, ast.AnnAssign):
            pairs = [(getattr(n.target, "id", ""), n.value)]
        elif isinstance(n, ast.keyword):
            pairs = [(n.arg or "", n.value)]
        elif isinstance(n, ast.Dict):
            pairs = [(k.value, v) for k, v in zip(n.keys, n.values)
                     if isinstance(k, ast.Constant) and isinstance(k.value, str)]
        for name, value in pairs:
            if name == "verify" and getattr(value, "value", None) is False and not isinstance(n, ast.keyword):
                self.add("SEC-007", value)
            if (isinstance(value, ast.Constant) and isinstance(value.value, str) and name.lower() == "authorization"
                    and re.match(r"(Bearer|Basic|Token)\s+\S{8,}", value.value)):
                self.add("SEC-002", value)
            if (isinstance(value, ast.Constant) and isinstance(value.value, str) and _SECRET_NAME.search(name)
                    and len(value.value) >= 6 and not _PLACEHOLDER.match(value.value)):
                self.add("SEC-002", value)

    def _call(self, n: ast.Call, scope: _Scope):
        name, method = self.name(n.func), n.func.attr if isinstance(n.func, ast.Attribute) else ""
        options = {k.arg: k.value for k in n.keywords}
        first = n.args[0] if n.args else None

        if method in ("execute", "executemany", "executescript") and first is not None:
            query = scope.resolve(first)
            if _is_built_text(query) and scope.inputs(query):
                self.add("SEC-001", query, scope, also=n)

        command = first if first is not None else options.get("args")
        uses_shell = name in _SHELL or (name.startswith("subprocess.")
                                        and getattr(options.get("shell"), "value", False) is True)
        if uses_shell and command is not None and scope.inputs(scope.resolve(command)):
            self.add("SEC-003", n, scope)

        if name in _FAST_HASH and re.search(r"passw|pwd|credential", f"{scope.name} {ast.unparse(n)}", re.I):
            self.add("SEC-004", n, scope)

        target = first if name in ("open", "io.open", "flask.send_file") else None
        if method in ("open", "read_text", "read_bytes", "write_text", "write_bytes", "unlink"):
            target = n.func.value  # Path(...).read_text() and similar
        if target is not None:
            path = scope.resolve(target)
            joined = _is_built_text(path) or (isinstance(path, ast.Call) and self.name(path.func) in ("os.path.join", "pathlib.Path"))
            joined = joined or (isinstance(path, ast.BinOp) and isinstance(path.op, ast.Div))
            inputs = scope.inputs(path) - {"os", "Path", "str", "pathlib"}
            if joined and inputs and not _PATH_CHECK.search(scope.code):
                self.add("SEC-005", n, scope, certain="request" in inputs)

        loads_yaml = name in ("yaml.load", "yaml.load_all") and "Safe" not in ast.unparse(n)
        if (name in _UNSAFE_LOAD and first is not None and not isinstance(first, ast.Constant)) or loads_yaml:
            self.add("SEC-006", n, scope)

        if getattr(options.get("verify"), "value", None) is False:
            self.add("SEC-007", n, scope)

        if name == "print" or (method in _LOG_METHODS and re.search(r"log", name, re.I)):
            values = [*n.args, *options.values()]
            # len(token) reveals nothing sensitive, so skip what is inside it.
            hidden = {id(v) for a in values for c in ast.walk(a)
                      if isinstance(c, ast.Call) and self.name(c.func) == "len" for v in ast.walk(c)}
            used = {getattr(v, "id", getattr(v, "attr", "")) for a in values for v in ast.walk(a) if id(v) not in hidden}
            if any(re.search(r"passw|secret|token|card_number|session_id|api_?key", u, re.I) for u in used):
                self.add("SEC-008", n, scope, certain=False)

        if re.fullmatch(r"random\.(random|randint|choice|choices|sample|randrange|getrandbits)", name):
            secret = re.compile(r"token|secret|passw|session|reset|otp|api_?key|invit|voucher|coupon", re.I)
            makes_text = re.search(r"\.join\(|string\.(ascii|digits|hexdigits)", scope.code)
            if secret.search(scope.code) or makes_text:
                # A function named after a secret is clear; a mention elsewhere in it is not.
                self.add("SEC-009", n, scope, certain=bool(secret.search(scope.name)))


def scan(path: str, source: str, changed: set[int]) -> list[Finding]:
    """Raises SyntaxError if a Python file cannot be parsed."""
    return _FileScan(path, source, changed).run()
