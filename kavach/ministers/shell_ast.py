"""
kavach/ministers/shell_ast.py
==============================

The syntax tree of a POSIX-style shell command, for the ministers.

Parsing is done by tree-sitter-bash through py-tree-sitter (both MIT licensed).
This module turns tree-sitter's concrete syntax tree into the small tree the
ministers already walk (ast_parse.py, navigator2/shell_coverage.py,
navigator2/evidence.py), so the callers and every rule stay as they were when
the parser underneath was replaced (Step 1, Part L).

Node kinds and the attributes the callers read:

  list          .parts   commands and `operator` nodes
  pipeline      .parts   commands, `pipe` nodes, and a `reservedword` for `!`
  command       .parts   `word`, `assignment` and `redirect` nodes, in source order
  compound      .list    `reservedword` nodes around the inner command(s); .redirects
  if / for / while / until / function   .parts
  word          .word (text after quote removal), .parts (expansions), .pos
  assignment    .word (`NAME=value`), .parts
  redirect      .type, .input, .output (a word, or an int for `2>&1`), .heredoc
  heredoc       .value (the body text, then the delimiter line)
  operator      .op          pipe  .pipe          reservedword  .word
  parameter / tilde                 an expansion inside a word
  commandsubstitution / processsubstitution   .command (the inner tree)

`parse` raises ShellParseError when the text is not valid shell, and
UnsupportedSyntax (a subclass) for valid constructs this tree does not model.
The callers treat both as "no syntax tree" and take their existing fallback.

What is deliberately NOT modelled (so that the callers' fallback stays exactly
where it was before the parser changed; none of these is a rule or a pattern):

  * `case`, `select`, C-style `for ((..))`, `[[ .. ]]`, arithmetic expansion
    `$((..))` / `$[..]`, array assignment `a=(..)`, the `time` and `coproc`
    reserved words.
  * `${..}` is one opaque `parameter`: a substitution nested inside it is not
    opened.
  * `(( expr ))` is read as two nested groups around the words of `expr`.
  * Inside double quotes a backslash is dropped before any character (POSIX
    keeps it unless the next character is one of $ ` " \\ or newline).
  * A here-document body is plain text; it is never parsed for expansions.
    (Here-documents are located by this module, not by the grammar: see
    _parse_masking_heredocs.)

These limits are counted against real commands in docs/step1-report.md.
"""
from __future__ import annotations

import re
import threading
from typing import Any, Dict, List, Optional, Tuple

try:
    import tree_sitter_bash
    from tree_sitter import Language, Parser, Point, Range

    _LANGUAGE = Language(tree_sitter_bash.language())
    AVAILABLE = True
except Exception:  # pragma: no cover - exercised only when the dependency is missing
    _LANGUAGE = None
    AVAILABLE = False


class ShellParseError(Exception):
    """The text is not a shell command this module can give a tree for."""


class UnsupportedSyntax(ShellParseError):
    """Valid shell, but a construct the tree does not model."""


class Node:
    """One node of the tree. Attributes other than `kind` and `pos` depend on the kind."""

    def __init__(self, kind: str, pos: Tuple[int, int], **fields: Any) -> None:
        self.kind = kind
        self.pos = pos
        for key, value in fields.items():
            setattr(self, key, value)

    def __repr__(self) -> str:  # pragma: no cover - debugging aid
        return f"Node({self.kind!r}, {self.pos!r})"


def dump(node: Any) -> Any:
    """A plain nested structure of a tree, for tests and debugging."""
    if isinstance(node, list):
        return [dump(n) for n in node]
    if not isinstance(node, Node):
        return node
    out: Dict[str, Any] = {"kind": node.kind}
    for key in ("word", "op", "pipe", "type", "input", "value"):
        if hasattr(node, key):
            out[key] = getattr(node, key)
    for key in ("parts", "list", "command", "output", "heredoc"):
        if getattr(node, key, None) is not None:
            out[key] = dump(getattr(node, key))
    return out


_local = threading.local()


def _parser() -> "Parser":
    parser = getattr(_local, "parser", None)
    if parser is None:
        parser = Parser(_LANGUAGE)
        _local.parser = parser
    return parser


# tree-sitter node types that are one opaque piece of text inside a word.
_OPAQUE = frozenset({"simple_expansion", "expansion", "command_substitution", "process_substitution",
                     "arithmetic_expansion"})
_SEPARATORS = frozenset({";", "&", ";;", "\n"})
_UNMODELLED = {
    "case_statement": "case",
    "c_style_for_statement": "arithmetic for",
    "arithmetic_expansion": "arithmetic expansion",
    "array": "array assignment",
}
# Reserved words (POSIX Shell Command Language 2.4, plus bash's `time` and `coproc`). An unquoted one
# as a command name is either a construct this tree does not model or a syntax error.
_UNMODELLED_COMMAND_WORDS = frozenset({"time", "coproc"})
_MISPLACED_RESERVED_WORDS = frozenset({"then", "do", "done", "elif", "else", "esac", "fi", "}"})
_ASSIGNMENT_WORD = re.compile(r"[A-Za-z_][A-Za-z0-9_]*\+?=")


def _unescape(text: str) -> str:
    """Backslash removal: `\\<newline>` disappears, `\\c` becomes `c`."""
    if "\\" not in text:
        return text
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n:
            if text[i + 1] != "\n":
                out.append(text[i + 1])
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


class _Builder:
    def __init__(self, text: str) -> None:
        self.text = text
        self.data = text.encode("utf-8", "surrogatepass")
        self._chars: Optional[List[int]] = None
        if len(self.data) != len(text):
            # byte offset -> character offset, for text that is not plain ASCII
            chars = [0] * (len(self.data) + 1)
            b = 0
            for i, ch in enumerate(text):
                width = len(ch.encode("utf-8", "surrogatepass"))
                for k in range(width):
                    chars[b + k] = i
                b += width
            chars[b] = len(text)
            self._chars = chars
        self.heredocs: Dict[int, Tuple[str, str, str]] = {}   # byte offset of `<<` -> (operator, delimiter, value)
        self.masked: bytes = self.data
        whole = self._parse_masking_heredocs()
        self.trees = [whole] if b"\n" not in self.masked else self._parse_line_groups()

    # ------------------------------------------------------------------ source helpers

    def c(self, byte_offset: int) -> int:
        return byte_offset if self._chars is None else self._chars[byte_offset]

    def pos(self, node) -> Tuple[int, int]:
        return (self.c(node.start_byte), self.c(node.end_byte))

    def raw(self, node) -> str:
        return self.text[self.c(node.start_byte):self.c(node.end_byte)]

    def between(self, start_byte: int, end_byte: int) -> str:
        return self.text[self.c(start_byte):self.c(end_byte)]

    # ------------------------------------------------------------------ here-documents

    def _parse_masking_heredocs(self):
        """Parse, with every here-document taken out of the grammar's hands.

        The ministers read a here-document body as text (and hand it to a nested analysis only when an
        interpreter reads it). tree-sitter instead expands `$..` and backticks inside an unquoted body,
        and its grammar rejects common shapes such as `cmd <<EOF 2>&1 | next`. So each here-document is
        located here, by its start token and its delimiter line, and rewritten in the copy tree-sitter
        sees, keeping every offset: `<<EOF` becomes the plain input redirect `< EOF`, and the body and
        delimiter lines become blanks. The redirect is turned back into a here-document, with the body
        cut from the original text, when the tree is built."""
        masked = bytearray(self.data)
        if b"<<" not in masked:
            return _parser().parse(self.data)
        next_body = 0            # where the next body may begin (several here-documents on one line)
        for _ in range(64):
            tree = _parser().parse(bytes(masked))
            start = self._first_heredoc_start(tree.root_node)
            if start is None:
                self.masked = bytes(masked)
                return tree
            op_end = start.start_byte
            while op_end > 0 and masked[op_end - 1:op_end] in (b" ", b"\t"):
                op_end -= 1
            strip_tabs = masked[max(0, op_end - 3):op_end] == b"<<-"
            op_start = op_end - (3 if strip_tabs else 2)
            if op_start < 0 or masked[op_start:op_start + 2] != b"<<":
                raise ShellParseError("here-document start not found")
            written = masked[start.start_byte:start.end_byte].decode("utf-8", "replace")
            delimiter = _unescape("".join(ch for ch in written if ch not in "'\""))
            if not delimiter:
                raise ShellParseError("here-document without a delimiter")
            line_end = masked.find(b"\n", start.end_byte)
            if line_end < 0:
                raise ShellParseError("here-document without a body")
            body_start = max(line_end + 1, next_body)
            cursor = body_start
            end_line_start = end_line_end = -1
            wanted = delimiter.encode("utf-8", "surrogatepass")
            while cursor <= len(masked):
                nl = masked.find(b"\n", cursor)
                stop = len(masked) if nl < 0 else nl
                line = self.data[cursor:stop]
                if (line.lstrip(b"\t") if strip_tabs else line) == wanted:
                    end_line_start, end_line_end = cursor, stop
                    break
                if nl < 0:
                    break
                cursor = nl + 1
            if end_line_start < 0:
                raise ShellParseError("here-document delimited by end of text")
            value = self.between(body_start, end_line_end)
            if strip_tabs:
                value = "\n".join(line.lstrip("\t") for line in value.split("\n"))
            self.heredocs[op_start] = ("<<-" if strip_tabs else "<<", delimiter, value)
            masked[op_start:op_end] = b"<  " if strip_tabs else b"< "
            for i in range(body_start, end_line_end):
                if masked[i] != 0x0A:
                    masked[i] = 0x20
            next_body = min(end_line_end + 1, len(masked))
        raise ShellParseError("too many here-documents")

    def _parse_line_groups(self) -> list:
        """Parse a multi-line text one complete command at a time, the way a shell reads it.

        Given several lines at once, the grammar sometimes joins words across a line break into one
        command without reporting an error (`a 2>&1 | b | c`, a comment line, `d`, `: > f` came back
        with `d` as an argument of `c`). A shell reads lines until they form a complete command, runs
        it, and starts again. The same is done here: lines are added to a group until the group
        parses without error, and each group is parsed on its own (offsets stay those of the whole
        text). Any group of whole lines that parses without error is a valid place to cut."""
        data = self.masked
        lines = data.split(b"\n")
        starts: List[int] = []
        offset = 0
        for line in lines:
            starts.append(offset)
            offset += len(line) + 1
        parser = _parser()
        probes = [0]

        def probe(i: int, j: int):
            """(tree, complete?) for lines i..j."""
            probes[0] += 1
            if probes[0] > 4000:
                raise ShellParseError("too many lines to group")
            end = starts[j] + len(lines[j])
            parser.included_ranges = [Range(Point(i, 0), Point(j, len(lines[j])), starts[i], end)]
            tree = parser.parse(data)
            chunk = data[starts[i]:end]
            continued = (len(chunk) - len(chunk.rstrip(b"\\"))) % 2 == 1
            return tree, not tree.root_node.has_error and not continued

        trees = []
        last = len(lines) - 1
        try:
            i = 0
            while i <= last:
                if not lines[i].strip():
                    i += 1
                    continue
                j, step, tries = i, 1, 0
                failed = i - 1                     # the last line count known to be incomplete
                while True:
                    tree, complete = probe(i, j)
                    if complete or j == last:
                        break
                    failed = j
                    tries += 1
                    if tries > 16:
                        step *= 2
                    j = min(last, j + step)
                while complete and j - failed > 1:  # a longer jump was taken: find a shorter complete group
                    mid = (failed + j) // 2
                    mid_tree, mid_complete = probe(i, mid)
                    if mid_complete:
                        j, tree = mid, mid_tree
                    else:
                        failed = mid
                trees.append(tree)
                i = j + 1
        finally:
            parser.included_ranges = None
        return trees

    @staticmethod
    def _first_heredoc_start(root):
        stack = [root]
        best = None
        while stack:
            node = stack.pop()
            if node.type == "heredoc_start":
                if best is None or node.start_byte < best.start_byte:
                    best = node
                continue
            if best is None or node.start_byte < best.start_byte:
                stack.extend(node.children)
        return best

    # ------------------------------------------------------------------ sequences and statements

    def top(self) -> List[Node]:
        out: List[Node] = []
        for tree in self.trees:
            root = tree.root_node
            if root.has_error:
                raise ShellParseError("syntax error")
            node = self.seq(root.children)
            if node is not None:
                out.append(node)
        if not out:
            raise ShellParseError("no command")
        return out

    def seq(self, nodes) -> Optional[Node]:
        """Statements and their separators -> one node (a `list` when there is more than one part)."""
        parts: List[Node] = []
        for n in nodes:
            if n.type == "comment":
                continue
            if not n.is_named:
                if n.type in _SEPARATORS:
                    parts.append(Node("operator", self.pos(n), op=n.type))
                    continue
                raise UnsupportedSyntax("unexpected token " + n.type)
            inner = self.stmt(n)
            parts.extend(inner.parts if inner.kind == "list" else [inner])
        if not any(p.kind != "operator" for p in parts):
            return None
        if len(parts) == 1:
            return parts[0]
        return Node("list", (parts[0].pos[0], parts[-1].pos[1]), parts=parts)

    def stmt(self, n) -> Node:
        t = n.type
        if t == "command":
            return self.command(n)
        if t == "redirected_statement":
            return self.redirected(n)
        if t == "pipeline":
            return self.pipeline(n)
        if t == "list":
            return self.and_or(n)
        if t == "negated_command":
            return Node("pipeline", self.pos(n), parts=self.negated(n))
        if t in ("subshell", "compound_statement"):
            return self.group(n)
        if t == "if_statement":
            return self.wrap(Node("if", self.pos(n), parts=self.keyworded(n.children)))
        if t == "while_statement":
            kind = "until" if n.children and n.children[0].type == "until" else "while"
            return self.wrap(Node(kind, self.pos(n), parts=self.keyworded(n.children)))
        if t == "for_statement":
            return self.for_loop(n)
        if t == "function_definition":
            return self.function(n)
        if t == "test_command":
            return self.test(n)
        if t in ("declaration_command", "unset_command"):
            return self.declaration(n)
        if t == "variable_assignment":
            return Node("command", self.pos(n), parts=[self.assignment(n)])
        if t == "variable_assignments":
            return Node("command", self.pos(n),
                        parts=[self.assignment(c) for c in n.children if c.type == "variable_assignment"])
        raise UnsupportedSyntax(_UNMODELLED.get(t, t))

    def wrap(self, inner: Node) -> Node:
        return Node("compound", inner.pos, list=[inner], redirects=[])

    def rw(self, n) -> Node:
        return Node("reservedword", self.pos(n), word=n.type)

    def group(self, n) -> Node:
        kids = n.children
        if kids and kids[0].type == "((":
            return self.arithmetic_group(n)
        inner = self.seq([c for c in kids[1:-1]])
        parts = [self.rw(kids[0])] + ([inner] if inner is not None else []) + [self.rw(kids[-1])]
        return Node("compound", self.pos(n), list=parts, redirects=[])

    def arithmetic_group(self, n) -> Node:
        """`(( expr ))` read as `( ( expr ) )`: the words of expr become a command (see module docstring)."""
        open_, close = n.children[0], n.children[-1]
        start, end = self.c(open_.end_byte), self.c(close.start_byte)
        inner_trees = _Builder(" " * start + self.text[start:end]).top()
        inner = Node("compound", (start - 1, end + 1),
                     list=[Node("reservedword", (start - 1, start), word="(")] + inner_trees
                          + [Node("reservedword", (end, end + 1), word=")")], redirects=[])
        return Node("compound", self.pos(n),
                    list=[Node("reservedword", (start - 2, start - 1), word="("), inner,
                          Node("reservedword", (end + 1, end + 2), word=")")], redirects=[])

    _KEYWORDS = frozenset({"if", "then", "elif", "else", "fi", "while", "until", "do", "done"})

    def keyworded(self, children) -> List[Node]:
        """Reserved words and the command groups between them, in order."""
        parts: List[Node] = []
        buf: list = []

        def flush() -> None:
            if buf:
                node = self.seq(buf)
                if node is not None:
                    parts.append(node)
                buf.clear()

        for c in children:
            if not c.is_named and c.type in self._KEYWORDS:
                flush()
                parts.append(self.rw(c))
            elif c.type in ("elif_clause", "else_clause", "do_group"):
                flush()
                parts.extend(self.keyworded(c.children))
            else:
                buf.append(c)
        flush()
        return parts

    def for_loop(self, n) -> Node:
        kids = n.children
        if not kids or kids[0].type != "for":
            raise UnsupportedSyntax("select")
        parts: List[Node] = []
        values = _Assembler(self)
        for c in kids:
            if c.type == "do_group":
                parts.extend(values.take())
                parts.extend(self.keyworded(c.children))
            elif not c.is_named:
                parts.extend(values.take())
                if c.type in ("for", "in", ";"):
                    parts.append(self.rw(c))
                else:
                    raise UnsupportedSyntax("unexpected token " + c.type)
            elif c.type != "comment":
                values.literal(c)
        parts.extend(values.take())
        return self.wrap(Node("for", self.pos(n), parts=parts))

    def function(self, n) -> Node:
        parts: List[Node] = []
        for c in n.children:
            if not c.is_named:
                parts.append(self.rw(c))
            elif n.field_name_for_child(n.children.index(c)) == "name":
                parts.append(Node("word", self.pos(c), word=self.raw(c), parts=[]))
            elif c.type in ("file_redirect", "herestring_redirect", "heredoc_redirect", "comment"):
                continue
            else:
                parts.append(self.stmt(c))
        return Node("function", self.pos(n), parts=parts)

    def pipeline(self, n) -> Node:
        parts: List[Node] = []
        for c in n.children:
            if not c.is_named:
                if c.type in ("|", "|&"):
                    parts.append(Node("pipe", self.pos(c), pipe=c.type))
                else:
                    raise UnsupportedSyntax("unexpected token " + c.type)
            elif c.type == "negated_command":
                parts.extend(self.negated(c))
            elif c.type != "comment":
                parts.append(self.stmt(c))
        return Node("pipeline", self.pos(n), parts=parts)

    def negated(self, n) -> List[Node]:
        parts: List[Node] = []
        for c in n.children:
            if not c.is_named:
                parts.append(self.rw(c))
            elif c.type != "comment":
                inner = self.stmt(c)
                parts.extend(inner.parts if inner.kind == "pipeline" else [inner])
        return parts

    def and_or(self, n) -> Node:
        parts: List[Node] = []
        for c in n.children:
            if not c.is_named:
                parts.append(Node("operator", self.pos(c), op=c.type))
            elif c.type != "comment":
                inner = self.stmt(c)
                parts.extend(inner.parts if inner.kind == "list" else [inner])
        return Node("list", self.pos(n), parts=parts)

    # ------------------------------------------------------------------ simple commands

    def command(self, n, trailing=()) -> Node:
        """A simple command. `trailing` holds the redirects tree-sitter hangs beside it."""
        out = _Assembler(self)
        for c in list(n.children) + list(trailing):
            t = c.type
            if t == "variable_assignment":
                out.assignment(c)
            elif t in ("file_redirect", "herestring_redirect"):
                out.redirect(c)
            elif t == "command_name":
                out.literal(c.children[0] if c.child_count == 1 else c)
            elif t != "comment":
                out.literal(c)
        parts = out.take()
        # POSIX 2.9.1: words of the form NAME=value before the command name are assignments. tree-sitter
        # can hand one back as an argument when it mis-cut the assignment before it (see _Assembler).
        for part in parts:
            if part.kind == "word":
                if not _ASSIGNMENT_WORD.match(self.text[part.pos[0]:part.pos[1]]):
                    break
                part.kind = "assignment"
        first = next((p for p in parts if p.kind == "word"), None)
        if first is not None and not first.parts and parts[0] is first:
            name = self.text[first.pos[0]:first.pos[1]]
            if name in _UNMODELLED_COMMAND_WORDS:
                raise UnsupportedSyntax(name)
            if name in _MISPLACED_RESERVED_WORDS:
                raise ShellParseError("reserved word " + name + " as a command name")
        end = trailing[-1].end_byte if trailing else n.end_byte
        return Node("command", (self.c(n.start_byte), self.c(end)), parts=parts)

    def redirected(self, n) -> Node:
        body = n.child_by_field_name("body")
        redirects = []
        for c in n.children:
            if body is not None and c.start_byte == body.start_byte and c.end_byte == body.end_byte:
                continue
            if c.type in ("file_redirect", "herestring_redirect"):
                redirects.append(c)
            elif c.type != "comment":
                raise UnsupportedSyntax("unexpected " + c.type)
        if body is not None and body.type == "command":
            return self.command(body, redirects)
        out = _Assembler(self)
        if body is not None:
            out.end = body.end_byte       # text between the body and its redirects is not dropped
        for c in redirects:
            out.redirect(c)
        extra = out.take()
        if body is None:
            return Node("command", self.pos(n), parts=extra)
        node = self.stmt(body)
        target = node
        while target.kind in ("list", "pipeline") and target.parts:
            # `a && b > f`: the grammar hangs the redirect on the whole list; it belongs to `b`.
            target = target.parts[-1]
        if target.kind == "command":
            target.parts = target.parts + extra
            target.pos = (target.pos[0], self.c(n.end_byte))
        else:
            # A redirect on a group, loop or function belongs to the whole construct.
            target.redirects = list(getattr(target, "redirects", [])) + [p for p in extra if p.kind == "redirect"]
            if any(p.kind != "redirect" for p in extra):
                raise ShellParseError("words after a compound command")
        return node

    def assignment(self, n, as_word: bool = False) -> Node:
        name = n.child_by_field_name("name")
        value = n.child_by_field_name("value")
        if value is not None and value.type == "array":
            raise UnsupportedSyntax("array assignment")
        head_end = value.start_byte if value is not None else n.end_byte
        text = self.between(n.start_byte, head_end) + (self.text_of(value) if value is not None else "")
        parts: List[Node] = []
        if value is not None:
            self.parts_of(value, parts, tilde=False)
        subscript = name is not None and name.type == "subscript"
        kind = "word" if (as_word or subscript) else "assignment"
        return Node(kind, self.pos(n), word=text, parts=parts)

    def declaration(self, n) -> Node:
        out = _Assembler(self)
        for c in n.children:
            if not c.is_named:
                out.token(c)
            elif c.type == "variable_assignment":
                out.assignment(c, as_word=True)
            elif c.type in ("file_redirect", "herestring_redirect"):
                out.redirect(c)
            elif c.type != "comment":
                out.literal(c)
        return Node("command", self.pos(n), parts=out.take())

    def test(self, n) -> Node:
        kids = n.children
        if not kids or kids[0].type != "[":
            raise UnsupportedSyntax("[[ ]] conditional" if kids and kids[0].type == "[[" else "test command")
        out = _Assembler(self)
        self._flatten(n, out)
        return Node("command", self.pos(n), parts=out.take())

    _EXPRESSIONS = frozenset({"unary_expression", "binary_expression", "parenthesized_expression",
                              "ternary_expression", "postfix_expression", "test_command"})

    def _flatten(self, n, out: "_Assembler") -> None:
        """`[ ... ]` is an ordinary command: its operators and operands are its words, in order."""
        for c in n.children:
            if c.type in self._EXPRESSIONS:
                self._flatten(c, out)
            elif not c.is_named or c.type == "test_operator":
                out.token(c)
            elif c.type != "comment":
                out.literal(c)

    # ------------------------------------------------------------------ words

    def word(self, n, tilde: bool = True) -> Node:
        parts: List[Node] = []
        self.parts_of(n, parts, tilde=tilde)
        return Node("word", self.pos(n), word=self.text_of(n), parts=parts)

    def text_of(self, n) -> str:
        """The word after quote removal. Expansions stay as written."""
        t = n.type
        if t == "raw_string":
            return self.raw(n)[1:-1]
        if t == "string":
            return self._double_quoted(n)
        if t == "translated_string":
            inner = [c for c in n.children if c.type == "string"]
            return "$" + (self._double_quoted(inner[0]) if inner else "")
        if t == "ansi_c_string":
            return "$" + _unescape(self.raw(n)[2:-1])
        if t in _OPAQUE:
            return self.raw(n)
        if t == "concatenation":
            out: List[str] = []
            cursor = n.start_byte
            for c in n.children:
                if c.start_byte > cursor:
                    out.append(_unescape(self.between(cursor, c.start_byte)))
                out.append(self.text_of(c))
                cursor = c.end_byte
            if n.end_byte > cursor:
                out.append(_unescape(self.between(cursor, n.end_byte)))
            return "".join(out)
        return _unescape(self.raw(n))

    def _double_quoted(self, n) -> str:
        out: List[str] = []
        cursor = n.start_byte + 1
        end = n.end_byte - 1
        for c in n.children:
            if c.type in _OPAQUE:
                if c.start_byte > cursor:
                    out.append(_unescape(self.between(cursor, c.start_byte)))
                out.append(self.raw(c))
                cursor = c.end_byte
        if end > cursor:
            out.append(_unescape(self.between(cursor, end)))
        return "".join(out)

    def parts_of(self, n, out: List[Node], tilde: bool) -> None:
        """The expansions inside a word, in order."""
        t = n.type
        if t in ("simple_expansion", "expansion"):
            out.append(Node("parameter", self.pos(n), value=self.raw(n)))
        elif t == "command_substitution":
            raw = self.raw(n).lstrip()
            if raw.startswith("`") and "\\`" in raw:
                # `outer \`inner\``: the inner substitution is not opened by the grammar, so the tree
                # would hide a command.
                raise UnsupportedSyntax("nested backquote substitution")
            out.append(Node("commandsubstitution", self.pos(n), command=self.substitution(n)))
        elif t == "process_substitution":
            out.append(Node("processsubstitution", self.pos(n), command=self.substitution(n)))
        elif t == "arithmetic_expansion":
            raise UnsupportedSyntax("arithmetic expansion")
        elif t == "ansi_c_string":
            out.append(Node("parameter", self.pos(n), value=""))
        elif t == "translated_string":
            out.append(Node("parameter", self.pos(n), value=""))
            for c in n.children:
                if c.type == "string":
                    self.parts_of(c, out, tilde=False)
        elif t in ("string", "concatenation"):
            for i, c in enumerate(n.children):
                if not c.is_named:
                    if c.type == "$":
                        out.append(Node("parameter", self.pos(c), value=""))
                    continue
                self.parts_of(c, out, tilde=tilde and t == "concatenation" and i == 0)
        elif t == "word" and tilde:
            raw = self.raw(n)
            if raw.startswith("~"):
                end = raw.find("/")
                length = len(raw) if end < 0 else end
                start = self.c(n.start_byte)
                out.append(Node("tilde", (start, start + length), value=raw[:length]))

    def substitution(self, n) -> Optional[Node]:
        kids = [c for c in n.children if c.is_named or c.type in _SEPARATORS]
        direct = [c for c in kids if c.type in ("file_redirect", "herestring_redirect")]
        if direct:                       # `$(< file)`
            out = _Assembler(self)
            for c in direct:
                out.redirect(c)
            return Node("command", self.pos(n), parts=out.take())
        return self.seq(kids)


class _Assembler:
    """Builds the words, assignments and redirects of one simple command, in source order.

    In shell, two words are always separated by unescaped white space or an operator. tree-sitter
    sometimes cuts one word into two nodes with nothing, or only an escaped blank, between them
    (`$A/$B/c` comes back as `$A/$` and `B/c`; `'a b'\\ c` as `'a b'` and `c`). So a piece that starts
    where the previous word ended is joined to that word, and text between two pieces that is not
    white space is kept (it is read from the copy of the text the grammar saw, where here-document
    bodies are blank). Nothing in a command is dropped or split silently."""

    def __init__(self, builder: "_Builder") -> None:
        self.b = builder
        self.parts: List[Node] = []
        self.open: Optional[Node] = None      # the word a touching piece joins
        self.end: Optional[int] = None        # byte offset where the last piece ended

    def take(self) -> List[Node]:
        parts, self.parts, self.open, self.end = self.parts, [], None, None
        return parts

    def _extend(self, text: str, end_byte: int) -> None:
        self.open.word += text
        self.open.pos = (self.open.pos[0], self.b.c(end_byte))
        self.end = end_byte

    def _gap(self, start_byte: int) -> None:
        if self.end is None or start_byte <= self.end:
            return
        gap = self.b.masked[self.end:start_byte].decode("utf-8", "surrogateescape")
        if "\n" in gap.replace("\\\n", ""):
            # Two words of one simple command are never on different lines without a line continuation.
            raise ShellParseError("the grammar joined two lines into one command")
        if not gap.strip():
            self.open = None if gap else self.open
            return
        base = self.end
        pieces: List[Tuple[int, int]] = []
        i, n, piece_start = 0, len(gap), None
        while i < n:
            ch = gap[i]
            if ch == "\\" and i + 1 < n:
                if gap[i + 1] == "\n":           # line continuation: white space
                    if piece_start is not None:
                        pieces.append((piece_start, i))
                        piece_start = None
                elif piece_start is None:
                    piece_start = i
                i += 2
                continue
            if ch in " \t\n":
                if piece_start is not None:
                    pieces.append((piece_start, i))
                    piece_start = None
            elif piece_start is None:
                piece_start = i
            i += 1
        if piece_start is not None:
            pieces.append((piece_start, n))
        if not pieces:
            self.open = None
            return
        offset = [len(gap[:k].encode("utf-8", "surrogateescape")) for k in range(n + 1)] \
            if len(gap) != start_byte - base else None

        def at(k: int) -> int:
            return base + (k if offset is None else offset[k])

        for a, b_ in pieces:
            text = _unescape(gap[a:b_])
            if a == 0 and self.open is not None:
                self._extend(text, at(b_))
            else:
                node = Node("word", (self.b.c(at(a)), self.b.c(at(b_))), word=text, parts=[])
                self.parts.append(node)
                self.open = node
                self.end = at(b_)
        if self.end != start_byte:
            self.open = None

    def literal(self, c, tilde: bool = True) -> None:
        self._gap(c.start_byte)
        if self.open is not None and self.end == c.start_byte:
            self.b.parts_of(c, self.open.parts, tilde=False)
            self._extend(self.b.text_of(c), c.end_byte)
            return
        node = self.b.word(c) if tilde else self.b.word(c, tilde=False)
        self.parts.append(node)
        self.open, self.end = node, c.end_byte

    def token(self, c) -> None:
        """An operator token that is a plain word of the command (`[`, `=`, `export`, ...)."""
        self._gap(c.start_byte)
        raw = self.b.raw(c)
        if self.open is not None and self.end == c.start_byte:
            self._extend(raw, c.end_byte)
            return
        parts = [Node("tilde", self.b.pos(c), value=raw)] if raw == "~" else []
        node = Node("word", self.b.pos(c), word=raw, parts=parts)
        self.parts.append(node)
        self.open, self.end = node, c.end_byte

    def assignment(self, c, as_word: bool = False) -> None:
        self._gap(c.start_byte)
        node = self.b.assignment(c, as_word=as_word)
        self.parts.append(node)
        self.open, self.end = node, c.end_byte

    def redirect(self, n) -> None:
        self._gap(n.start_byte)
        b = self.b
        leading_fd = None
        if (self.open is not None and self.end == n.start_byte and self.parts and self.parts[-1] is self.open
                and self.open.kind == "word" and self.open.word.isdigit() and not self.open.parts):
            # `exec 0</dev/null`: digits touching a redirect operator are its file descriptor
            leading_fd = int(self.parts.pop().word)
            self.open = None
        if n.type == "herestring_redirect":
            targets = [c for c in n.children if c.is_named and c.type not in ("file_descriptor", "comment")]
            node = Node("redirect", b.pos(n), input=None, type="<<<", output=None, heredoc=None)
            self.parts.append(node)
            self._targets(node, targets)
            return
        fd = leading_fd
        op = None
        here = None
        targets = []
        for c in n.children:
            if c.type == "file_descriptor":
                raw = b.raw(c)
                fd = int(raw) if raw.isdigit() else None
            elif not c.is_named and op is None:
                op = c.type
                here = b.heredocs.get(c.start_byte)
            elif c.type != "comment":
                targets.append(c)
        if here is not None and targets:
            # A here-document (see _parse_masking_heredocs): the redirect target is its delimiter.
            operator, delimiter, value = here
            first = targets[0]
            word = Node("word", b.pos(first), word=delimiter, parts=[])
            self.parts.append(Node("redirect", (b.c(n.start_byte), b.c(first.end_byte)), input=fd, type=operator,
                                   output=word, heredoc=Node("heredoc", b.pos(first), value=value)))
            self.open, self.end = None, first.end_byte
            for c in targets[1:]:
                self.literal(c)
            return
        node = Node("redirect", b.pos(n), input=fd, type=op or "", output=None, heredoc=None)
        self.parts.append(node)
        if targets and op in (">&", "<&") and b.raw(targets[0]).isdigit() and not (
                len(targets) > 1 and targets[1].start_byte == targets[0].end_byte):
            node.output = int(b.raw(targets[0]))
            self.open, self.end = None, targets[0].end_byte
            for c in targets[1:]:
                self.literal(c)
            return
        self._targets(node, targets)
        if not targets:
            self.open, self.end = None, n.end_byte

    def _targets(self, node: Node, targets) -> None:
        """The first target is where the redirect points. `cmd > out arg`: tree-sitter lists `arg` as a
        second target; it is an argument of the command (joined to the first when it touches it)."""
        if not targets:
            return
        first = targets[0]
        node.output = self.b.word(first)
        self.open, self.end = node.output, first.end_byte
        for c in targets[1:]:
            self.literal(c)


def parse(text: str) -> List[Node]:
    """The syntax tree(s) of a shell command. Raises ShellParseError when there is none."""
    if not AVAILABLE:
        raise ShellParseError("tree-sitter-bash is not installed")
    if not isinstance(text, str):
        raise ShellParseError("not text")
    return _Builder(text).top()
