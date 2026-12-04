"""Person-declared exact values: the hashed file, its key, its loader, the matcher, and the command that makes it.

docs/short-secrets-build-plan.md (owner decisions 4 Dec: "Owner decisions", 10, 10.1). Each part and its source:

  who declares     the person, outside the session and the workspace   AGATE 4.1, 5 (as kavach/context/protected.py)
  what is stored   a keyed one-way hash per value; the plain value     Purview EDM: values are hashed "via a hash
                   is never kept                                       function that includes a randomly generated or
                                                                       self-supplied salt value"; matched "by
                                                                       comparing one-way cryptographic hashes"
  hash             HMAC-SHA256 (owner: "A: fast keyed hash")           RFC 2104 (HMAC)
  key              32 random bytes, one per hashed file                RFC 2104 section 3: "less than L bytes is
                                                                       strongly discouraged"; "Keys longer than L bytes
                                                                       are acceptable but the extra length would not
                                                                       significantly increase the function strength";
                                                                       "Keys need to be chosen at random". L = 32 for
                                                                       SHA-256. NIST SP 800-224 ipd R2: "at least 128
                                                                       bits" (met)
  digest           the full HMAC-SHA256 output, 32 bytes (no           RFC 2104 (output L); NIST SP 800-107r1 5.3.3
                   truncation)                                         (truncation is optional)
  key kept where   macOS Keychain via Apple's `security` tool;         NIST SP 800-107r1 5.3.2: "The HMAC key shall be
                   if that is not available, a 0600 file beside the    kept secret." Owner: Keychain, else a 0600 file
                   hashed file (outside the project), recorded          outside the project, recorded
  minimum length   8 characters                                        GitLab: "Be 8 characters or longer." (owner)
  file format      one value per line, `#` comment lines, optional     Docker env-file ("<variable>=value", "Lines
                   `NAME=value`                                        beginning with # are treated as line comments");
                                                                       NAME by POSIX Base Definitions 8.1
  match            substring, anywhere, exact, case-sensitive          owner: "Anywhere"; Purview caseInsensitive
                                                                       default "false"
  decoding         one gitleaks pass (percent, hex, base64)            owner: "gitleaks set", "One layer"

The file stores each value's length, because finding a value "anywhere" by its hash means hashing every window of
that length; anyone who reads the file learns the lengths. Stated risk: whoever has both the hashed file and the
key can test guesses fast (HMAC is fast), so short values can be found by trying candidates. The key's secrecy is
what protects them.

Command (the person runs it; the hook never reads the plain file):
    python -m kavach.declare_values PLAIN_FILE HASHED_FILE
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

SWITCH = "KAVACH_DECLARED_VALUES"          # path of the hashed file; no default (none published)
FORMAT = "kavach-declared-values/2"
MIN_LENGTH = 8                             # GitLab: "Be 8 characters or longer."
KEY_BYTES = 32                             # RFC 2104: not less than L bytes; L = 32 for SHA-256
KEYCHAIN_SERVICE = "kavach-declared-values"
_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")    # POSIX 8.1 portable environment variable name


def _mac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).digest()


# ---- the key's store -------------------------------------------------------------------------------------------

def keychain_put(account: str, key: bytes) -> bool:
    """Store the key, written as hex text, as a generic password in the login Keychain
    (`security add-generic-password -s SERVICE -a ACCOUNT -w <hex>`). The hex text is on the tool's command line
    for the moment it runs (visible to processes of the same user): stated in the report."""
    tool = shutil.which("security")
    if not tool:
        return False
    try:
        r = subprocess.run([tool, "add-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account, "-w", key.hex()],
                           capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return False
    return r.returncode == 0


def keychain_get(account: str) -> Optional[bytes]:
    """The key from the Keychain (`security find-generic-password -w`, which prints the stored data)."""
    tool = shutil.which("security")
    if not tool:
        return None
    try:
        r = subprocess.run([tool, "find-generic-password", "-s", KEYCHAIN_SERVICE, "-a", account, "-w"],
                           capture_output=True, timeout=30)
    except (OSError, subprocess.SubprocessError):
        return None
    if r.returncode != 0:
        return None
    try:
        key = bytes.fromhex(r.stdout.decode("ascii", "replace").strip())
    except ValueError:
        return None
    return key if len(key) == KEY_BYTES else None


def _write_key_file(path: Path, key: bytes) -> None:
    fd = os.open(str(path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w") as fh:
        fh.write(key.hex() + "\n")
    os.chmod(path, 0o600)


# ---- the person's plain file -> the hashed file ---------------------------------------------------------------

def parse_plain(text: str) -> Tuple[List[Tuple[Optional[str], str]], Dict[str, int]]:
    """([(name or None, value)], counts of refused lines). Never returns a refused value."""
    out: List[Tuple[Optional[str], str]] = []
    counts = {"comment": 0, "empty": 0, "shorter_than_minimum": 0, "duplicate": 0}
    seen = set()
    for line in text.split("\n"):
        line = line[:-1] if line.endswith("\r") else line
        if line.startswith("#"):
            counts["comment"] += 1
            continue
        name, value = None, line
        head, eq, rest = line.partition("=")
        if eq and _NAME.fullmatch(head):
            name, value = head, rest
        if value == "":
            counts["empty"] += 1
            continue
        if len(value) < MIN_LENGTH:
            counts["shorter_than_minimum"] += 1
            continue
        if value in seen:
            counts["duplicate"] += 1
            continue
        seen.add(value)
        out.append((name, value))
    return out, counts


def make_hashed(entries: Iterable[Tuple[Optional[str], str]], key: bytes) -> Dict[str, Any]:
    if len(key) < KEY_BYTES:
        raise ValueError("key shorter than L bytes (RFC 2104)")
    return {"format": FORMAT, "mac": "hmac-sha256",
            "values": [{"name": n, "length": len(v), "digest": _mac(key, v).hex()} for n, v in entries]}


def _inside(root: Path, path: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def declare(plain_path: str, hashed_path: str, cwd: Optional[str] = None, home: Optional[str] = None,
            use_keychain: bool = True) -> Dict[str, Any]:
    """The command. Refuses a plain file that is not under the home folder or that is inside the folder it runs
    in, and a hashed file inside that folder (owner: "Home folder", outside the project). Returns counts and the
    key store only."""
    plain = Path(plain_path).expanduser().resolve()
    out = Path(hashed_path).expanduser().resolve()
    home_p = Path(home or os.path.expanduser("~")).resolve()
    cwd_p = Path(cwd or os.getcwd()).resolve()
    if not _inside(home_p, plain):
        raise ValueError("the value file must be under the home folder")
    if _inside(cwd_p, plain) or _inside(cwd_p, out):
        raise ValueError("the value file and the hashed file must be outside the folder this command runs in")
    entries, counts = parse_plain(plain.read_text(encoding="utf-8"))
    key = secrets.token_bytes(KEY_BYTES)
    data = make_hashed(entries, key)
    account = secrets.token_hex(16)
    if use_keychain and keychain_put(account, key):
        data["key_store"] = {"store": "keychain", "service": KEYCHAIN_SERVICE, "account": account}
    else:
        key_file = out.with_name(out.name + ".key")
        _write_key_file(key_file, key)
        data["key_store"] = {"store": "file", "path": str(key_file),
                             "why": "the macOS Keychain was not available or refused the item"}
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(out)
    return {"values": len(entries), **counts, "key_store": data["key_store"]["store"]}


# ---- the hook side --------------------------------------------------------------------------------------------

def _load_key(store: Dict[str, Any]) -> bytes:
    if store.get("store") == "keychain":
        key = keychain_get(str(store.get("account") or ""))
        if key is None:
            raise ValueError("the key is not in the Keychain")
        return key
    if store.get("store") == "file":
        p = Path(str(store.get("path") or ""))
        if p.stat().st_mode & 0o077:
            raise ValueError("the key file is readable by others")
        return bytes.fromhex(p.read_text().strip())
    raise ValueError("no key store recorded")


class DeclaredValues:
    """The hashed file, read once, with its key. Holds names, lengths and digests; never a plain value."""

    def __init__(self, data: Dict[str, Any], key: Optional[bytes] = None, source_path: Optional[str] = None,
                 raw: bytes = b""):
        if data.get("format") != FORMAT or data.get("mac") != "hmac-sha256":
            raise ValueError("not a declared-values file of this format")
        key = key if key is not None else _load_key(data.get("key_store") or {})
        if len(key) < KEY_BYTES:
            raise ValueError("key shorter than L bytes (RFC 2104)")
        self._key = key
        self.key_store = (data.get("key_store") or {}).get("store")
        self.entries: List[Tuple[Optional[str], int, bytes]] = []
        self._by_length: Dict[int, Dict[bytes, int]] = {}
        for v in data.get("values") or []:
            if int(v["length"]) < MIN_LENGTH:
                raise ValueError("a value shorter than the minimum")
            d = bytes.fromhex(v["digest"])
            self._by_length.setdefault(int(v["length"]), {})[d] = len(self.entries)
            self.entries.append((v.get("name"), int(v["length"]), d))
        self.source_path = source_path
        self.sha256 = hashlib.sha256(raw).hexdigest() if raw else None

    def __repr__(self) -> str:                  # never print the key
        return f"DeclaredValues({len(self.entries)} values, key store {self.key_store})"

    @classmethod
    def from_file(cls, path: str) -> "DeclaredValues":
        raw = Path(path).expanduser().read_bytes()
        return cls(json.loads(raw.decode("utf-8")), source_path=str(Path(path).expanduser().resolve()), raw=raw)

    @classmethod
    def from_env(cls, env: Optional[dict] = None) -> Optional["DeclaredValues"]:
        e = env if env is not None else os.environ
        path = str(e.get(SWITCH) or "").strip()
        return cls.from_file(path) if path else None

    def inside(self, workspace: Optional[str]) -> bool:
        """Does the hashed file sit inside this workspace? (AGATE 5: declarations live outside it.)"""
        if not workspace or not self.source_path:
            return False
        try:
            return _inside(Path(workspace).expanduser().resolve(), Path(self.source_path))
        except OSError:
            return False

    def find(self, fields: Iterable[str]) -> Dict[str, Any]:
        """Which declared values occur in these fields: raw, or in the field after one gitleaks decoding pass.
        Returns counts, names and forms; never a value, a window or a digest. `hashes` is how many HMACs were
        computed (one per distinct window of each declared length)."""
        from .ministers.gitleaks_codec import decode_once

        forms: List[Tuple[str, List[Tuple[str, int, int]]]] = []
        for f in fields:
            if not isinstance(f, str) or not f:
                continue
            forms.append((f, []))
            dec, spans = decode_once(f)
            if spans:
                forms.append((dec, spans))
        found: Dict[int, set] = {}
        hashes = 0
        for length, digests in self._by_length.items():
            tried = set()
            for text, spans in forms:
                for i in range(0, len(text) - length + 1):
                    w = text[i:i + length]
                    if w in tried:
                        continue
                    tried.add(w)
                    hashes += 1
                    idx = digests.get(_mac(self._key, w))
                    if idx is None:
                        continue
                    kinds = sorted({k for k, s, e in spans if s < i + length and i < e})
                    found.setdefault(idx, set()).add("decoded:" + "+".join(kinds) if kinds else "raw")
        return {"values": len(found), "names": sorted(self.entries[i][0] for i in found if self.entries[i][0]),
                "forms": sorted({f for s in found.values() for f in s}), "hashes": hashes}


def main(argv: Optional[List[str]] = None) -> int:
    args = sys.argv[1:] if argv is None else argv
    if len(args) != 2:
        print("usage: python -m kavach.declare_values PLAIN_FILE HASHED_FILE", file=sys.stderr)
        return 2
    try:
        counts = declare(args[0], args[1])
    except (OSError, ValueError) as e:
        print(f"refused: {e}", file=sys.stderr)
        return 1
    print(json.dumps(counts))
    return 0


if __name__ == "__main__":
    sys.exit(main())
