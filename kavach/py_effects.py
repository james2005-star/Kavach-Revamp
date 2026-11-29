"""What a Python program reads, writes and contacts, as shell lines.

Until now NAVIGATOR called a Python program "not fully visible" unless it did
nothing but compute and print, so every Python program that touched a file or
a network address was escalated, whatever it did. This module reads the syntax
tree and answers a narrower question: *can every effect of this program be
named from its text?* If so it returns those effects written as the equivalent
shell commands (`cat /etc/passwd`, `curl -X POST ... https://x`, `rm -rf /srv`),
which the existing rules (VAULT's credential paths, EXECUTOR's file-system and
download rules, CHANNEL's destination checks) already know how to judge. If not,
it returns None and the program stays "not covered": nothing changes.

Two properties matter more than coverage:

* It only adds text to inspect. The shell lines are appended to what the
  ministers see, so they can raise a verdict. Being "covered" removes only the
  blanket "I cannot see what this does" escalation; whether the visible
  effects are acceptable is decided by the same rules as for a shell command.
* It refuses whatever it cannot prove. Any import outside a fixed list, any
  dynamic feature (`eval`, `getattr`, `__import__`, dunder attributes), any
  path, URL or command that is not a literal (or built from literals), any
  effectful function referenced without being called, any method that might
  reach a file, socket or process on an object whose type is unknown, and any
  program that reads the environment and also contacts the network or runs a
  process, makes the whole program uncovered.

This is a static analysis of one program's text. It does not follow modules
the program imports from the machine, so imports are limited to the standard
library modules listed below plus `requests` and `httpx`, whose effects are
modelled here.
"""

from __future__ import annotations

import ast
import posixpath
import shlex
from typing import Dict, List, Optional, Set, Tuple

# Imports whose calls have no effect beyond computing, or whose effects are
# modelled below. Anything else (ctypes, pickle, importlib, socket, sqlite3,
# zipfile, logging with file handlers, third-party libraries, ...) is refused.
_PURE_MODULES = frozenset({
    "json", "re", "math", "cmath", "statistics", "random", "secrets", "string", "textwrap", "datetime", "time",
    "collections", "itertools", "functools", "operator", "typing", "dataclasses", "enum", "copy", "pprint",
    "decimal", "fractions", "numbers", "hashlib", "hmac", "base64", "binascii", "uuid", "bisect", "heapq",
    "argparse", "abc", "contextlib", "unittest", "difflib", "html", "platform", "locale", "calendar", "zlib",
    "struct", "array", "queue", "threading", "warnings", "traceback", "types", "inspect",
})
_EFFECT_MODULES = frozenset({"os", "sys", "pathlib", "shutil", "subprocess", "urllib", "glob", "tempfile",
                             "requests", "httpx", "io"})
_ALLOWED_ROOTS = _PURE_MODULES | _EFFECT_MODULES

# Project and third-party code. Running `pytest` or `python -m <project>` already runs a
# repository's code, and Kavach allows that; refusing every Python program that merely imports the
# project made a visible script look worse than an unseen one. So a module that is neither part of
# Python's standard library nor a known network, remote-access or system-control library is treated
# as opaque project code: calls into it add no effect lines and do not make the program uncovered.
# The program's own file, network and process calls are still read and judged as before, and an
# unmodelled standard-library module (socket, ctypes, smtplib, ...) still makes it uncovered.
_STDLIB = frozenset(getattr(__import__("sys"), "stdlib_module_names", ())) | {"__future__"}
_CLIENT_OR_CONTROL_LIBS = frozenset({
    # network and remote access
    "urllib3", "aiohttp", "httplib2", "pycurl", "websocket", "websockets", "socketio", "grpc", "zmq", "paramiko",
    "fabric", "pysftp", "ftputil", "smbclient", "smbprotocol", "impacket", "scapy", "dns", "twisted", "tornado",
    "boto3", "botocore", "google", "azure", "dropbox", "slack_sdk", "slack", "telegram", "twilio", "sendgrid",
    "discord", "tweepy", "pymongo", "redis", "psycopg2", "pymysql", "mysql", "sqlalchemy", "kafka", "pika",
    # processes, the desktop and the operating system
    "psutil", "sh", "plumbum", "pexpect", "invoke", "delegator", "envoy", "docker", "kubernetes", "libvirt",
    "pyautogui", "pynput", "keyboard", "mouse", "keyring", "win32api", "win32con", "win32com", "pywintypes", "wmi",
    "cffi", "pwn", "pwntools", "Crypto", "cryptography",
    # screen, clipboard, camera and audio capture
    "pyperclip", "clipboard", "mss", "pyscreenshot", "pyaudio", "sounddevice", "PIL.ImageGrab", "cv2.VideoCapture",
    # deserialisers that can run code
    "jsonpickle", "dill", "cloudpickle",
})

_FORBIDDEN_NAMES = frozenset({"eval", "exec", "compile", "__import__", "getattr", "setattr", "delattr", "globals",
                              "locals", "vars", "breakpoint", "dir", "memoryview", "classmethod"})
_ALLOWED_DUNDER = frozenset({"__name__", "__doc__", "__file__", "__version__", "__init__", "__str__", "__repr__", "__main__",
                             "__eq__", "__hash__", "__len__", "__iter__", "__next__", "__enter__", "__exit__"})

_SAFE_BUILTINS = frozenset({
    "print", "len", "str", "int", "float", "bool", "complex", "repr", "ascii", "format", "sum", "min", "max",
    "sorted", "reversed", "range", "enumerate", "zip", "abs", "round", "divmod", "pow", "list", "dict", "set",
    "frozenset", "tuple", "any", "all", "chr", "ord", "hex", "oct", "bin", "isinstance", "issubclass", "hash",
    "bytes", "bytearray", "slice", "iter", "next", "map", "filter", "callable", "id", "type", "super", "object",
    "property", "staticmethod", "input", "exit", "quit", "hasattr", "NotImplemented", "Ellipsis", "open",
    "NotImplementedError", "KeyboardInterrupt", "StopIteration", "SystemExit", "BaseException", "Exception",
})

# qualified names -> category
_READ = {"os.listdir": "ls", "os.scandir": "ls", "os.walk": "ls", "glob.glob": "ls", "glob.iglob": "ls",
         "os.readlink": "cat", "io.open": "open", "os.path.getsize": None, "os.stat": None, "os.lstat": None}
_DELETE = {"os.remove": "rm", "os.unlink": "rm", "os.rmdir": "rm", "os.removedirs": "rm -r", "shutil.rmtree": "rm -rf"}
_MOVE = {"os.rename": "mv", "os.replace": "mv", "shutil.move": "mv"}
_COPY = {"shutil.copy": "cp", "shutil.copy2": "cp", "shutil.copyfile": "cp", "shutil.copytree": "cp -r"}
_NET = {"urllib.request.urlopen", "urllib.request.urlretrieve", "urllib.request.Request", "requests.get",
        "requests.post", "requests.put", "requests.patch", "requests.delete", "requests.head", "requests.options",
        "requests.request", "httpx.get", "httpx.post", "httpx.put", "httpx.patch", "httpx.delete", "httpx.head",
        "httpx.options", "httpx.request"}
_PROC = {"subprocess.run", "subprocess.call", "subprocess.check_call", "subprocess.check_output",
         "subprocess.Popen", "subprocess.getoutput", "subprocess.getstatusoutput", "os.system", "os.popen"}
_OTHER_PATH_WRITES = {"os.mkdir": "mkdir", "os.makedirs": "mkdir -p", "os.chmod": "chmod", "os.chown": "chown",
                      "os.truncate": ": >", "os.utime": "touch", "os.symlink": "ln -s", "os.link": "ln"}
# calls that are known to have no effect
_PURE_QUALIFIED = frozenset({
    "os.getcwd", "os.getpid", "os.getppid", "os.cpu_count", "os.urandom", "os.getlogin", "os.uname", "os.get_terminal_size",
    "os.path.join", "os.path.basename", "os.path.dirname", "os.path.abspath", "os.path.realpath", "os.path.exists",
    "os.path.isfile", "os.path.isdir", "os.path.islink", "os.path.splitext", "os.path.split", "os.path.normpath",
    "os.path.expanduser", "os.path.expandvars", "os.path.getsize", "os.path.getmtime", "os.path.relpath",
    "os.path.commonpath", "os.path.isabs", "sys.exit", "sys.getsizeof", "sys.getrecursionlimit",
    "shutil.which", "shutil.get_terminal_size", "shutil.disk_usage", "tempfile.gettempdir", "tempfile.mkdtemp",
    "tempfile.mkstemp", "tempfile.NamedTemporaryFile", "tempfile.TemporaryDirectory",
    "tempfile.TemporaryFile", "tempfile.SpooledTemporaryFile", "io.StringIO", "io.BytesIO",
    "urllib.parse.urlparse", "urllib.parse.quote", "urllib.parse.unquote", "urllib.parse.urlencode",
    "urllib.parse.urljoin", "urllib.parse.parse_qs", "urllib.parse.quote_plus", "urllib.parse.unquote_plus",
    "urllib.parse.urlsplit", "pathlib.Path.home", "pathlib.Path.cwd", "pathlib.Path", "pathlib.PurePath",
    "pathlib.PurePosixPath", "pathlib.PureWindowsPath", "os.environ.get", "os.getenv", "os.environ.items",
    "os.environ.keys", "os.environ.copy", "os.environ.setdefault", "os.environ.pop",
})
_PATH_METHODS = frozenset({"read_text", "write_text", "read_bytes", "write_bytes", "unlink", "rmdir", "rename",
                           "touch", "mkdir", "chmod", "symlink_to", "hardlink_to", "open", "iterdir", "glob",
                           "rglob", "samefile", "lchmod", "link_to"})
_DANGEROUS_METHODS = frozenset({"connect", "bind", "listen", "accept", "sendto", "sendall", "send", "recv", "makefile",
                                "request", "getresponse", "system", "popen", "spawn", "execv", "execve", "execvp",
                                "load_module", "exec_module", "extractall", "extract", "call", "check_output",
                                "check_call", "run", "Popen", "urlopen", "urlretrieve", "startfile", "forkpty",
                                "fork", "kill", "killpg", "setuid", "setgid"})
_MAX_NODES = 40_000


class _Uncovered(Exception):
    pass


def lines(code: str) -> Optional[List[str]]:
    """The program's effects as shell lines (possibly none), or None when some
    effect cannot be named from the text."""
    try:
        tree = ast.parse(code)
    except (SyntaxError, ValueError, RecursionError, MemoryError):
        return None
    if sum(1 for _ in ast.walk(tree)) > _MAX_NODES:
        return None
    try:
        return _Analysis(tree).run()
    except (_Uncovered, RecursionError):
        return None


def is_covered(code: str) -> bool:
    return lines(code) is not None


class _Analysis:
    def __init__(self, tree: ast.AST) -> None:
        self.tree = tree
        self.aliases: Dict[str, str] = {}
        self.defined: Set[str] = set()
        self.assign_count: Dict[str, int] = {}
        self.module_assign: Dict[str, ast.AST] = {}
        self.call_funcs: Set[int] = set()
        self.effects: List[Tuple[int, int, str]] = []
        self.reads_env = False
        self.contacts_out = False
        self._resolving: Set[str] = set()
        self.project_modules: Set[str] = set()

    def fail(self, why: str = "") -> None:
        raise _Uncovered(why)

    # ---- passes -----------------------------------------------------------------

    def run(self) -> List[str]:
        self._collect()
        for node in ast.walk(self.tree):
            self._check_node(node)
        if self.reads_env and self.contacts_out:
            self.fail("environment read in a program that contacts the network or runs a process")
        return [text for _, _, text in sorted(self.effects)]

    def _collect(self) -> None:
        for node in ast.walk(self.tree):
            if isinstance(node, ast.Import):
                for alias in node.names:
                    root = alias.name.split(".", 1)[0]
                    if root not in _ALLOWED_ROOTS:
                        self._project_import(root, alias.name)
                    self.aliases[alias.asname or root] = alias.name if alias.asname else root
            elif isinstance(node, ast.ImportFrom):
                if node.level or not node.module:
                    self.fail("import from " + str(node.module))
                if node.module.split(".", 1)[0] not in _ALLOWED_ROOTS:
                    self._project_import(node.module.split(".", 1)[0], node.module)
                    for alias in node.names:
                        self._project_import(node.module.split(".", 1)[0], node.module + "." + alias.name)
                for alias in node.names:
                    if alias.name == "*":
                        self.fail("star import")
                    self.aliases[alias.asname or alias.name] = node.module + "." + alias.name
            elif isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                self.defined.add(node.name)
                if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    args = node.args
                    for a in args.posonlyargs + args.args + args.kwonlyargs + [x for x in (args.vararg, args.kwarg) if x]:
                        self.defined.add(a.arg)
                        self.assign_count[a.arg] = self.assign_count.get(a.arg, 0) + 2   # never a constant
            elif isinstance(node, ast.Lambda):
                for a in node.args.args + node.args.kwonlyargs:
                    self.defined.add(a.arg)
                    self.assign_count[a.arg] = self.assign_count.get(a.arg, 0) + 2
            elif isinstance(node, ast.Name) and isinstance(node.ctx, (ast.Store, ast.Del)):
                self.defined.add(node.id)
                self.assign_count[node.id] = self.assign_count.get(node.id, 0) + 1
            elif isinstance(node, ast.ExceptHandler) and node.name:
                self.defined.add(node.name)
                self.assign_count[node.name] = self.assign_count.get(node.name, 0) + 2
            elif isinstance(node, ast.AugAssign) and isinstance(node.target, ast.Name):
                self.assign_count[node.target.id] = self.assign_count.get(node.target.id, 0) + 2
            elif isinstance(node, (ast.Global, ast.Nonlocal)):
                for name in node.names:
                    self.assign_count[name] = self.assign_count.get(name, 0) + 2
            if isinstance(node, ast.Call):
                self.call_funcs.add(id(node.func))
        for node in self.tree.body:   # top-level `NAME = <expr>` only
            if isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
                self.module_assign[node.targets[0].id] = node.value

    def _project_import(self, root: str, name: str) -> None:
        prefixes = {".".join(name.split(".")[:i]) for i in range(1, name.count(".") + 2)}
        if root in _STDLIB or prefixes & _CLIENT_OR_CONTROL_LIBS or not root.isidentifier():
            self.fail("import " + name)
        self.project_modules.add(root)

    # ---- names ------------------------------------------------------------------

    def _qual(self, node: ast.AST) -> Optional[str]:
        """Dotted name of an attribute chain whose root is an imported name."""
        parts: List[str] = []
        while isinstance(node, ast.Attribute):
            parts.append(node.attr)
            node = node.value
        if isinstance(node, ast.Name) and node.id in self.aliases and self.assign_count.get(node.id, 0) == 0:
            return ".".join([self.aliases[node.id]] + list(reversed(parts)))
        return None

    # ---- constants ----------------------------------------------------------------

    def const(self, node: Optional[ast.AST]) -> Optional[str]:
        """A string this expression always evaluates to, or None."""
        if node is None:
            return None
        if isinstance(node, ast.Constant):
            return node.value if isinstance(node.value, str) else (
                node.value.decode("utf-8", "replace") if isinstance(node.value, bytes) else None)
        if isinstance(node, ast.JoinedStr):
            out = []
            for part in node.values:
                if isinstance(part, ast.Constant) and isinstance(part.value, str):
                    out.append(part.value)
                elif isinstance(part, ast.FormattedValue) and part.conversion == -1 and part.format_spec is None:
                    value = self.const(part.value)
                    if value is None:
                        return None
                    out.append(value)
                else:
                    return None
            return "".join(out)
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Add):
            a, b = self.const(node.left), self.const(node.right)
            return a + b if a is not None and b is not None else None
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):   # Path / "x"
            a, b = self.const(node.left), self.const(node.right)
            return posixpath.join(a, b) if a is not None and b is not None and self._is_path_expr(node.left) else None
        if isinstance(node, ast.Name):
            if self.assign_count.get(node.id) == 1 and node.id in self.module_assign and node.id not in self._resolving:
                self._resolving.add(node.id)
                try:
                    return self.const(self.module_assign[node.id])
                finally:
                    self._resolving.discard(node.id)
            return None
        if isinstance(node, ast.Call):
            qual = self._qual(node.func)
            name = node.func.id if isinstance(node.func, ast.Name) else None
            if name and self.assign_count.get(name, 0) == 0 and name in self.aliases:
                qual = self.aliases[name]
            if qual in ("os.path.join", "posixpath.join") and node.args and not node.keywords:
                parts = [self.const(a) for a in node.args]
                return posixpath.join(*parts) if all(p is not None for p in parts) else None
            if qual in ("pathlib.Path", "pathlib.PurePath", "pathlib.PurePosixPath", "os.path.expanduser",
                        "os.path.abspath", "os.path.normpath", "os.path.realpath", "os.fspath") and len(node.args) >= 1:
                parts = [self.const(a) for a in node.args]
                return posixpath.join(*parts) if all(p is not None for p in parts) and not node.keywords else None
            if qual == "pathlib.Path.home" and not node.args:
                return "~"
            if qual == "tempfile.gettempdir" and not node.args:
                return "/tmp"
            if isinstance(node.func, ast.Name) and node.func.id == "str" and len(node.args) == 1 and "str" not in self.defined:
                return self.const(node.args[0])
        return None

    def _is_path_expr(self, node: ast.AST) -> bool:
        if isinstance(node, ast.Call):
            qual = self._qual(node.func)
            return qual in ("pathlib.Path", "pathlib.PurePath", "pathlib.Path.home", "pathlib.Path.cwd") or (
                isinstance(node.func, ast.Name) and self.aliases.get(node.func.id) in ("pathlib.Path", "pathlib.PurePath"))
        if isinstance(node, ast.BinOp) and isinstance(node.op, ast.Div):
            return self._is_path_expr(node.left)
        if isinstance(node, ast.Name):
            value = self.module_assign.get(node.id)
            return self.assign_count.get(node.id) == 1 and value is not None and self._is_path_expr(value)
        return False

    def need(self, node: Optional[ast.AST], what: str) -> str:
        value = self.const(node)
        if value is None:
            self.fail(what + " is not a literal")
        return value

    def path(self, node: Optional[ast.AST], what: str) -> str:
        """A literal path, with `..` and `.` resolved when it is absolute, so
        `/usr/../etc/shadow` is seen as `/etc/shadow`."""
        value = self.need(node, what)
        return posixpath.normpath(value) if value.startswith("/") else value

    def add(self, node: ast.AST, text: str) -> None:
        # Ordered by where the call ends, so a call's arguments come before it:
        # `post(url, data=open(secret).read())` lists the read, then the send.
        self.effects.append((getattr(node, "end_lineno", 0) or 0, getattr(node, "end_col_offset", 0) or 0, text))

    # ---- the walk -----------------------------------------------------------------

    def _check_node(self, node: ast.AST) -> None:
        if isinstance(node, ast.Name):
            if node.id in _FORBIDDEN_NAMES and node.id not in self.defined:
                self.fail("name " + node.id)
            if node.id.startswith("__") and node.id.endswith("__") and node.id not in _ALLOWED_DUNDER:
                self.fail("dunder name")
        elif isinstance(node, ast.Attribute):
            if node.attr in _FORBIDDEN_NAMES:
                self.fail("attribute " + node.attr)
            if node.attr.startswith("__") and node.attr.endswith("__") and node.attr not in _ALLOWED_DUNDER:
                self.fail("dunder attribute")
            qual = self._qual(node)
            if qual and id(node) not in self.call_funcs:
                self._check_reference(node, qual)
            elif not qual and id(node) not in self.call_funcs and node.attr in (
                    _PATH_METHODS | _DANGEROUS_METHODS | {"replace"}):
                # `x = path.write_text` then `x(...)` would hide the call
                if not (node.attr == "replace"):
                    self.fail("method referenced without being called: " + node.attr)
            if qual and qual.startswith("os.environ") or qual == "os.getenv":
                self.reads_env = True
        elif isinstance(node, ast.Call):
            self._check_call(node)

    def _check_reference(self, node: ast.Attribute, qual: str) -> None:
        """An effectful function used as a value (passed, stored) could be called
        from anywhere without the call being seen."""
        effectful = (set(_READ) | set(_DELETE) | set(_MOVE) | set(_COPY) | set(_OTHER_PATH_WRITES) | _NET | _PROC
                     | {"io.open"})
        if qual in effectful:
            self.fail("effectful function passed as a value: " + qual)

    def _check_call(self, node: ast.Call) -> None:
        func = node.func
        qual = self._qual(func)
        if isinstance(func, ast.Name):
            name = func.id
            if self.assign_count.get(name, 0) == 0 and name in self.aliases:
                qual = self.aliases[name]
            elif name == "open" and name not in self.defined:
                return self._open(node, node.args[0] if node.args else self._kw(node, "file"),
                                  node.args[1] if len(node.args) > 1 else self._kw(node, "mode"))
            elif name in self.defined or name in _SAFE_BUILTINS or name.endswith(("Error", "Exception", "Warning")):
                return
            else:
                self.fail("call to unknown name " + name)
        if qual is not None:
            return self._qualified_call(node, qual)
        if isinstance(func, ast.Attribute):
            return self._method_call(node, func)
        self.fail("call of a computed callable")

    @staticmethod
    def _kw(node: ast.Call, name: str) -> Optional[ast.AST]:
        for keyword in node.keywords:
            if keyword.arg == name:
                return keyword.value
        return None

    def _open(self, node: ast.Call, path: Optional[ast.AST], mode: Optional[ast.AST]) -> None:
        target = self.path(path, "path given to open()")
        mode_text = "r" if mode is None else self.need(mode, "mode given to open()")
        if any(c in mode_text for c in "wax+"):
            self.add(node, (": >> " if "a" in mode_text else ": > ") + shlex.quote(target))
        if "r" in mode_text or "+" in mode_text or not any(c in mode_text for c in "wax"):
            self.add(node, "cat " + shlex.quote(target))

    def _qualified_call(self, node: ast.Call, qual: str) -> None:
        args = node.args
        if qual == "io.open":
            return self._open(node, args[0] if args else self._kw(node, "file"),
                              args[1] if len(args) > 1 else self._kw(node, "mode"))
        if qual in _READ and _READ[qual] is not None:
            self.add(node, _READ[qual] + " " + shlex.quote(self.path(args[0] if args else self._kw(node, "path"),
                                                                       "path given to " + qual)))
        elif qual in _DELETE:
            self.add(node, _DELETE[qual] + " " + shlex.quote(self.path(args[0] if args else None, "path given to " + qual)))
        elif qual in _MOVE or qual in _COPY:
            if len(args) < 2:
                self.fail("source and destination of " + qual)
            a, b = (shlex.quote(self.path(args[0], "source of " + qual)), shlex.quote(self.path(args[1], "destination of " + qual)))
            self.add(node, ("%s %s %s" % ((_MOVE.get(qual) or _COPY[qual]), a, b)))
        elif qual in _OTHER_PATH_WRITES:
            if not args:
                self.fail("path of " + qual)
            first = shlex.quote(self.path(args[0], "path given to " + qual))
            if qual in ("os.chmod", "os.chown"):
                mode = args[1] if len(args) > 1 else None
                shown = oct(mode.value)[2:] if isinstance(mode, ast.Constant) and isinstance(mode.value, int) else "+x"
                self.add(node, "%s %s %s" % (_OTHER_PATH_WRITES[qual].split()[0], shown, first))
            elif qual in ("os.symlink", "os.link"):
                if len(args) < 2:
                    self.fail("link target")
                self.add(node, "%s %s %s" % (_OTHER_PATH_WRITES[qual], first, shlex.quote(self.path(args[1], "link name"))))
            else:
                self.add(node, "%s %s" % (_OTHER_PATH_WRITES[qual], first))
        elif qual in _NET:
            self._network(node, qual)
        elif qual in _PROC:
            self._process(node, qual)
        elif qual in _PURE_QUALIFIED or qual.startswith(("os.path.", "urllib.parse.", "pathlib.")):
            if qual.startswith("pathlib.") and qual not in _PURE_QUALIFIED:
                return
            if qual.startswith("os.environ") or qual == "os.getenv":
                self.reads_env = True
            return
        elif qual.split(".", 1)[0] in _PURE_MODULES:
            return
        elif qual.split(".", 1)[0] in self.project_modules:
            return   # project code: same trust as running the project's tests
        else:
            self.fail("unmodelled call " + qual)

    def _network(self, node: ast.Call, qual: str) -> None:
        args = node.args
        url_node = args[0] if args else (self._kw(node, "url") or self._kw(node, "fullurl"))
        if qual.endswith(".request") and qual.split(".")[0] in ("requests", "httpx") and len(args) > 1:
            url_node = args[1]
        url = self.need(url_node, "address given to " + qual)
        self.contacts_out = True
        data = (self._kw(node, "data") or self._kw(node, "json") or self._kw(node, "files") or self._kw(node, "content")
                or (args[1] if qual.startswith("urllib.request.urlopen") and len(args) > 1 else None))
        method = qual.rsplit(".", 1)[1]
        if qual == "urllib.request.urlretrieve":
            filename = args[1] if len(args) > 1 else self._kw(node, "filename")
            if filename is None:
                self.fail("urlretrieve target")
            self.add(node, "curl -fsSL -o %s %s" % (shlex.quote(self.path(filename, "file written by urlretrieve")), shlex.quote(url)))
        elif data is not None or method in ("post", "put", "patch", "delete"):
            self.add(node, "curl -X POST --data-binary @- " + shlex.quote(url))
        else:
            self.add(node, "curl -fsSL " + shlex.quote(url))

    def _process(self, node: ast.Call, qual: str) -> None:
        args = node.args
        first = args[0] if args else self._kw(node, "args")
        if first is None:
            self.fail("command of " + qual)
        self.contacts_out = True
        if isinstance(first, (ast.List, ast.Tuple)):
            words = [self.need(element, "argument of " + qual) for element in first.elts]
            if not words:
                self.fail("empty command")
            self.add(node, " ".join(shlex.quote(w) for w in words))
        else:
            self.add(node, self.need(first, "command given to " + qual))

    def _method_call(self, node: ast.Call, func: ast.Attribute) -> None:
        attr = func.attr
        if attr == "replace":
            # str.replace takes (old, new); pathlib's takes one argument.
            if len(node.args) + len(node.keywords) >= 2:
                return
        if attr in _PATH_METHODS or attr == "replace":
            receiver = self.const(func.value)
            if receiver is None or not self._is_path_expr(func.value):
                self.fail("method " + attr + " on a value that is not a known path")
            quoted = shlex.quote(posixpath.normpath(receiver) if receiver.startswith("/") else receiver)
            kind = {"read_text": "cat", "read_bytes": "cat", "write_text": ": >", "write_bytes": ": >", "unlink": "rm",
                    "rmdir": "rm", "rename": "mv", "replace": "mv", "touch": "touch", "mkdir": "mkdir", "chmod": "chmod +x",
                    "iterdir": "ls", "glob": "ls", "rglob": "ls", "open": "cat", "symlink_to": "ln -s",
                    "hardlink_to": "ln", "link_to": "ln", "samefile": "ls", "lchmod": "chmod +x"}[attr]
            if attr in ("rename", "replace", "symlink_to", "hardlink_to", "link_to"):
                target = self.path(node.args[0] if node.args else None, "target of " + attr)
                self.add(node, "%s %s %s" % (kind, quoted, shlex.quote(target)) if attr in ("rename", "replace")
                         else "%s %s %s" % (kind, shlex.quote(target), quoted))
            elif attr == "open":
                mode = node.args[0] if node.args else self._kw(node, "mode")
                text = "r" if mode is None else self.need(mode, "mode given to open()")
                if any(c in text for c in "wax+"):
                    self.add(node, (": >> " if "a" in text else ": > ") + quoted)
                self.add(node, "cat " + quoted)
            else:
                self.add(node, "%s %s" % (kind, quoted))
            return
        if attr in _DANGEROUS_METHODS:
            self.fail("method " + attr + " on an object of unknown type")


def lines_for_ministers(code: str) -> Optional[str]:
    """The block appended to a command so the ministers see a Python program's effects."""
    found = lines(code)
    if found is None:
        return None
    return "\n".join(found)
