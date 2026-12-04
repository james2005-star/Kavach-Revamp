"""Person-declared exact values: the hashed file, its loader, the matcher, and the command that makes the file.

docs/short-secrets-build-plan.md (owner decisions 4 Dec, sections "Owner decisions" and 10). Each part and its source:

  who declares        the person, outside the session and the workspace     AGATE 4.1, 5 (as kavach/context/protected.py)
  what is stored      a salted one-way hash per value; the plain value is   Purview EDM: "Only the hashed values are
                      never kept                                            uploaded"; comparison "by comparing one-way
                                                                            cryptographic hashes"
  hash                scrypt, N = 2^17, r = 8, p = 1 (hashlib.scrypt)       OWASP Password Storage Cheat Sheet: "If Argon2id
                                                                            is not available, use scrypt with a minimum
                                                                            CPU/memory cost parameter of (2^17), a minimum
                                                                            block size of 8 (1024 bytes), and a
                                                                            parallelization parameter of 1." (owner:
                                                                            "Slow hash, OWASP"; Argon2id is not in the
                                                                            standard library or installed)
  salt                random, one per value                                 OWASP: "A salt is a unique, randomly generated
                                                                            string"
  minimum length      8 characters                                          GitLab masked variables: "Be 8 characters or
                                                                            longer." (owner: "GitLab's 8", a product rule)
  file format         one value per line, `#` comment lines, optional       Docker env-file ("<variable>=value", "Lines
                      `NAME=value`                                          beginning with # are treated as line comments");
                                                                            NAME by POSIX Base Definitions 8.1 portable names
  match               substring, anywhere, exact, case-sensitive            owner: "Anywhere"; Purview's caseInsensitive
                                                                            default "false"
  decoding            one gitleaks pass (percent, hex, base64)              owner: "gitleaks set", "One layer"
                                                                            (kavach/ministers/gitleaks_codec.py)

Ours, open (no source gives them): SALT_BYTES = 16 and DKLEN = 32.

The file stores each value's length, because finding a value "anywhere" by its hash means hashing every window of
that length; so the length of each value is visible to anyone who reads the file.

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
import sys
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Tuple

SWITCH = "KAVACH_DECLARED_VALUES"          # path of the hashed file; no default (none published)
FORMAT = "kavach-declared-values/1"
MIN_LENGTH = 8                             # GitLab: "Be 8 characters or longer."
SCRYPT_N, SCRYPT_R, SCRYPT_P = 2 ** 17, 8, 1   # OWASP, first scrypt setting
SALT_BYTES = 16                            # ours (OWASP gives no salt length); open
DKLEN = 32                                 # ours (OWASP gives no digest length); open
_MAXMEM = 2 ** 28                          # OpenSSL's default limit (32 MiB) is below scrypt's 128 MiB at r = 8
_NAME = re.compile(r"[A-Z_][A-Z0-9_]*")    # POSIX 8.1 portable environment variable name


def _scrypt(value: str, salt: bytes, n: int, r: int, p: int, dklen: int) -> bytes:
    return hashlib.scrypt(value.encode("utf-8"), salt=salt, n=n, r=r, p=p, maxmem=_MAXMEM, dklen=dklen)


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


def make_hashed(entries: Iterable[Tuple[Optional[str], str]]) -> Dict[str, Any]:
    values = []
    for name, value in entries:
        salt = secrets.token_bytes(SALT_BYTES)
        values.append({"name": name, "length": len(value), "salt": salt.hex(),
                       "digest": _scrypt(value, salt, SCRYPT_N, SCRYPT_R, SCRYPT_P, DKLEN).hex()})
    return {"format": FORMAT, "kdf": {"name": "scrypt", "n": SCRYPT_N, "r": SCRYPT_R, "p": SCRYPT_P, "dklen": DKLEN},
            "values": values}


def _inside(root: Path, path: Path) -> bool:
    try:
        path.relative_to(root)
        return True
    except ValueError:
        return False


def declare(plain_path: str, hashed_path: str, cwd: Optional[str] = None, home: Optional[str] = None) -> Dict[str, int]:
    """The command. Refuses a plain file that is not under the home folder or that is inside the folder it runs
    in (owner: "Home folder", outside the project). Returns counts only."""
    plain = Path(plain_path).expanduser().resolve()
    home_p = Path(home or os.path.expanduser("~")).resolve()
    cwd_p = Path(cwd or os.getcwd()).resolve()
    if not _inside(home_p, plain):
        raise ValueError("the value file must be under the home folder")
    if _inside(cwd_p, plain):
        raise ValueError("the value file must be outside the folder this command runs in (the project)")
    entries, counts = parse_plain(plain.read_text(encoding="utf-8"))
    data = make_hashed(entries)
    out = Path(hashed_path).expanduser()
    tmp = out.with_name(out.name + ".tmp")
    tmp.write_text(json.dumps(data, indent=1) + "\n", encoding="utf-8")
    os.chmod(tmp, 0o600)
    tmp.replace(out)
    return {"values": len(entries), **counts}


# ---- the hook side --------------------------------------------------------------------------------------------

class DeclaredValues:
    """The hashed file, read once. Holds salts, digests, lengths and names; never a plain value."""

    def __init__(self, data: Dict[str, Any], source_path: Optional[str] = None, raw: bytes = b""):
        if data.get("format") != FORMAT:
            raise ValueError("not a declared-values file")
        kdf = data.get("kdf") or {}
        if kdf.get("name") != "scrypt" or int(kdf.get("n", 0)) < SCRYPT_N or int(kdf.get("r", 0)) < SCRYPT_R \
                or int(kdf.get("p", 0)) < SCRYPT_P:
            raise ValueError("hash parameters below the OWASP minimum")
        self.kdf = (int(kdf["n"]), int(kdf["r"]), int(kdf["p"]), int(kdf.get("dklen", DKLEN)))
        self.entries = []
        for v in data.get("values") or []:
            if int(v["length"]) < MIN_LENGTH:
                raise ValueError("a value shorter than the minimum")
            self.entries.append((v.get("name"), int(v["length"]), bytes.fromhex(v["salt"]), bytes.fromhex(v["digest"])))
        self.source_path = source_path
        self.sha256 = hashlib.sha256(raw).hexdigest() if raw else None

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
        Returns counts, names and forms; never a value, a window or a digest. `hashes` is how many scrypt
        hashes were computed (the cost)."""
        from .ministers.gitleaks_codec import decode_once

        forms: List[Tuple[str, List[Tuple[str, int, int]]]] = []
        for f in fields:
            if not isinstance(f, str) or not f:
                continue
            forms.append((f, []))
            dec, spans = decode_once(f)
            if spans:
                forms.append((dec, spans))
        n, r, p, dklen = self.kdf
        found: Dict[int, set] = {}
        hashes = 0
        for idx, (name, length, salt, digest) in enumerate(self.entries):
            tried = set()
            for text, spans in forms:
                for i in range(0, len(text) - length + 1):
                    w = text[i:i + length]
                    if w in tried:
                        continue
                    tried.add(w)
                    hashes += 1
                    if hmac.compare_digest(_scrypt(w, salt, n, r, p, dklen), digest):
                        kinds = sorted({k for k, s, e in spans if s < i + length and i < e}) if spans else []
                        found.setdefault(idx, set()).add("raw" if not spans else ("decoded:" + "+".join(kinds) if kinds else "raw"))
                        break
                if idx in found and "raw" in found[idx]:
                    break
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
