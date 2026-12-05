"""Measurement only. Put this folder on PYTHONPATH and set KAVACH_CLERK_TRACE_DIR to a PRIVATE folder
outside git: every process of the run (worker processes too) then appends one line per Clerk call to
<dir>/trace-<pid>.tsv:  tool name, status, kind, basis, row id, nanoseconds spent in normalize().

It works on the code before the change and after it:
  before: status = rewritten | known-name | unknown   (known-name: in toolshape's terminal/write/read lists)
  after : status = shape | name | none                (the record's kavach/match)
MCP tool names are written as "mcp" (they can name a person's or a company's server). Nothing else of the
call is written: no argument, no path, no text.
"""
import importlib.abc
import importlib.util
import os
import sys
import time

_DIR = os.environ.get("KAVACH_CLERK_TRACE_DIR")


def _wrap(module):
    inner = module.normalize
    from kavach import toolshape
    fh = open(os.path.join(_DIR, "trace-%d.tsv" % os.getpid()), "a", buffering=1, encoding="utf-8")

    def normalize(tool_name, arguments):
        t0 = time.perf_counter_ns()
        out = inner(tool_name, arguments)
        ns = time.perf_counter_ns() - t0
        try:
            name = "mcp" if str(tool_name).startswith("mcp__") else " ".join(str(tool_name).split())[:80]
            rec = getattr(out, "record", None)
            if rec is not None:
                meta = rec.acp["_meta"]
                status, kind = meta.get("kavach/match"), rec.acp["kind"]
                basis, row = meta.get("kavach/kind_basis", ""), meta.get("kavach/row", "")
                if out.mapping_id and out.mapping_id.startswith("swe-agent."):
                    row = out.mapping_id
            else:
                known = toolshape.is_terminal(tool_name) or toolshape.is_write(tool_name) or toolshape.is_read(tool_name)
                status = "rewritten" if out.mapping_id else ("known-name" if known else "unknown")
                kind, basis, row = out.kind, "", out.mapping_id or ""
            fh.write("%s\t%s\t%s\t%s\t%s\t%d\n" % (name, status, kind, basis, row, ns))
        except Exception:
            pass
        return out

    module.normalize = normalize


class _Finder(importlib.abc.MetaPathFinder):
    def find_spec(self, name, path, target=None):
        if name != "kavach.normalize":
            return None
        sys.meta_path.remove(self)
        try:
            spec = importlib.util.find_spec(name)
        finally:
            sys.meta_path.insert(0, self)
        if spec is None or spec.loader is None:
            return None
        loader = spec.loader
        exec_module = loader.exec_module

        def patched(module):
            exec_module(module)
            _wrap(module)

        loader.exec_module = patched
        return spec


if _DIR:
    os.makedirs(_DIR, exist_ok=True)
    sys.meta_path.insert(0, _Finder())
