"""Shell text -> simple commands, for the agent map, read through Kavach's shell reader.

The reader is `kavach.ministers.shell_ast` (tree-sitter-bash through py-tree-sitter, both MIT). It gives
a syntax tree in which every word already has a place: the words of a simple command, a reserved word,
a loop variable or loop item, a function name, a redirect target, a here-document body. The Mapper
draws only from the first and the redirect targets; the others are never commands or files.

`shell_ast` deliberately leaves some valid constructs unread (`case`, `select`, `[[ .. ]]`, `$(( .. ))`,
C-style `for`, array assignment, `time`), so that the ministers' fallback stays where it was. A map does
not need that caution, and an unread construct here would send the whole command to the rough tokenizer.
So `_MapBuilder` reads the same tree-sitter tree a little further, by structure only:

  * `case WORD in PATTERN) body ;; esac`   the bodies are commands; WORD and the PATTERNs are not
  * `select` loops                          read like `for`
  * `for (( .. )); do body; done`           the body is commands; the arithmetic header is not
  * `[[ .. ]]`                              a condition: no program runs and no file is named for drawing
  * `(( .. ))` and `$(( .. ))`              arithmetic: not a command (a `$( .. )` inside it still is)
  * `name=( .. )`                           an assignment; its elements are values, not commands
  * `time PIPELINE`                         `time` is a reserved word in front of a pipeline; what follows is
                                            read as the command (or the `( .. )` group) it is

`shell_ast` also leaves five things unread that the shell manuals define; the map reads them here, each
from the cited section (ids are keys of `reading_sources.json` beside this file):

  * a backslash inside double quotes is kept unless it stands before `$`, a backquote, `"`, a backslash or
    a newline                                                        [src: POSIX-SH-2.2.3]
  * the body of a here-document whose delimiter is not quoted is expanded: the `$( .. )` and backquote
    substitutions written in it are commands                         [src: POSIX-SH-2.7.4]
  * the word of `${NAME:-word}` (and the other forms) is expanded: a substitution in it is a command
                                                                     [src: POSIX-SH-2.6.2]
  * the expressions of `for (( .. ; .. ; .. ))` are arithmetic expressions, which get the expansions of a
    double-quoted string: a substitution in the header is a command  [src: BASH-COMPOUND-ARITH]
  * `coproc [NAME] command`: `coproc` is a reserved word in front of a command  [src: BASH-COPROC]
  * a here-string is given to the command on its standard input      [src: BASH-HERE-STRING]

Two readings `shell_ast` makes that the map relies on, with their sources:

  * an assignment word is a name, then `=` or `+=`: a name is underscores, digits and alphabetics, not
    starting with a digit                                            [src: POSIX-XBD-3.216]
    and `+=` appends to the variable's value                         [src: BASH-PARAMETERS-APPEND]
  * `$"..."` is read as a double-quoted string, as Bash treats it when it is not translated
                                                                     [src: BASH-TRANSLATING-STRINGS]

`shell_ast` itself is not changed. Nothing here names a dataset or a session.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import List, Optional, Set, Tuple

from ..ministers import shell_ast as _sa

AVAILABLE = _sa.AVAILABLE
Node = _sa.Node


@dataclass
class Word:
    text: str             # value after quote removal
    quoted: bool = False  # any quoting in the raw word
    dynamic: bool = False  # contains $var, $(...), `...` -> value unknown
    # mapper-fixes (6 Dec 2026): the WHOLE raw word is one quoted string ('..' or ".."), so every character in it is
    # literal [src: BASH-QUOTING]. Not compared: existing readings and comparisons of words are unchanged.
    literal: bool = field(default=False, compare=False)


@dataclass
class SimpleCommand:
    words: List[Word] = field(default_factory=list)
    redirects: List[Tuple[str, Optional[Word]]] = field(default_factory=list)  # (op, target)
    recovered: bool = False  # read from a piece of a text that, as a whole, is not valid shell
    stdin_text: Optional[str] = None  # the here-document body or here-string this command reads on standard input
    assigns: List[Tuple[str, Word]] = field(default_factory=list)  # NAME=value in front of (or instead of) the words
    loop: Optional[Tuple[str, List[Word]]] = None  # not a command: `for NAME in ITEMS` starts here
    # The simple command on the left of the pipe whose output is this command's standard input (`a | b`: b's
    # piped_from is a), when both sides are simple commands; None otherwise. [src: POSIX-SH-2.9.2] "the standard
    # output of command1 shall be connected to the standard input of command2". Additive (secret-file, 6 Dec 2026):
    # not compared and not shown, so every existing reading and comparison is unchanged.
    piped_from: Optional["SimpleCommand"] = field(default=None, compare=False, repr=False)


_EXPANSIONS = ("parameter", "commandsubstitution", "processsubstitution")
_HERE = ("<<", "<<-", "<<<")
_CASE_ENDS = (";;", ";&", ";;&")
_SUBSTITUTIONS = ("command_substitution", "process_substitution")
# [src: POSIX-SH-2.2.3] inside double quotes the backslash is an escape character only before these
_DQ_ESCAPED = frozenset('$`"\\\n')


def dq_unescape(text: str) -> str:
    """Backslash removal inside double quotes. [src: POSIX-SH-2.2.3]"""
    if "\\" not in text:
        return text
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\" and i + 1 < n and text[i + 1] in _DQ_ESCAPED:
            if text[i + 1] != "\n":
                out.append(text[i + 1])
            i += 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


class _Coproc(Exception):
    """`coproc` found in front of a command: the bytes [start, end) are the reserved word (and NAME)."""

    def __init__(self, start: int, end: int) -> None:
        super().__init__("coproc")
        self.start, self.end = start, end


class _MapBuilder(_sa._Builder):
    """The reader's tree builder, reading on through the constructs listed in the module docstring."""

    def stmt(self, n) -> Node:
        if n.type == "case_statement":
            return self.case(n)
        if n.type == "c_style_for_statement":
            parts: List[Node] = []
            header = []
            for c in n.children:
                if c.type == "do_group":
                    parts.extend(self.keyworded(c.children))
                elif c.type == "compound_statement":
                    parts.append(self.group(c))
                else:
                    header.append(c)
            # [src: BASH-COMPOUND-ARITH] the three expressions are expanded like a double-quoted string
            found = self._substitutions_in(header)
            if found:
                parts.insert(0, Node("conditional", self.pos(n), words=[
                    Node("word", self.pos(n), word="", parts=[Node("parameter", self.pos(n), value="")] + found)]))
            return self.wrap(Node("for", self.pos(n), parts=parts))
        return super().stmt(n)

    def _double_quoted(self, n) -> str:
        """As the reader's, with the backslash rule of double quotes. [src: POSIX-SH-2.2.3]"""
        out: List[str] = []
        cursor = n.start_byte + 1
        end = n.end_byte - 1
        for c in n.children:
            if c.type in _sa._OPAQUE:
                if c.start_byte > cursor:
                    out.append(dq_unescape(self.between(cursor, c.start_byte)))
                out.append(self.raw(c))
                cursor = c.end_byte
        if end > cursor:
            out.append(dq_unescape(self.between(cursor, end)))
        return "".join(out)

    def case(self, n) -> Node:
        words: List[Node] = []   # the subject and the patterns: read for substitutions only
        parts: List[Node] = []   # the bodies
        for i, c in enumerate(n.children):
            if not c.is_named or c.type == "comment":
                continue
            if c.type != "case_item":
                if n.field_name_for_child(i) == "value":
                    words.append(self.word(c))
                continue
            body = []
            for j, d in enumerate(c.children):
                name = c.field_name_for_child(j)
                if name == "value":
                    words.append(self.word(d))
                elif name in ("termination", "fallthrough") or d.type in _CASE_ENDS:
                    continue
                elif d.is_named or d.type in _sa._SEPARATORS:
                    body.append(d)
            node = self.seq(body)
            if node is not None:
                parts.append(node)
        return Node("case", self.pos(n), words=words, parts=parts)

    def for_loop(self, n) -> Node:
        kids = n.children
        if not kids or kids[0].type != "select":
            return super().for_loop(n)
        parts: List[Node] = []
        values = _sa._Assembler(self)
        for c in kids:
            if c.type == "do_group":
                parts.extend(values.take())
                parts.extend(self.keyworded(c.children))
            elif not c.is_named:
                parts.extend(values.take())
                parts.append(self.rw(c))
            elif c.type != "comment":
                values.literal(c)
        parts.extend(values.take())
        return self.wrap(Node("for", self.pos(n), parts=parts))

    def test(self, n) -> Node:
        kids = n.children
        if not kids or kids[0].type != "[[":
            return super().test(n)
        return Node("conditional", self.pos(n), words=self._substitutions(n))

    def arithmetic_group(self, n) -> Node:
        return Node("conditional", self.pos(n), words=self._substitutions(n))

    def _substitutions_in(self, nodes) -> List[Node]:
        """The command / process substitutions found anywhere under `nodes` (not inside one another)."""
        found: List[Node] = []
        stack = list(nodes)
        while stack:
            c = stack.pop(0)
            if c.type in _SUBSTITUTIONS:
                self.parts_of(c, found, tilde=False)
            else:
                stack[0:0] = c.children
        return found

    def _substitutions(self, n) -> List[Node]:
        """One opaque word holding the command / process substitutions found anywhere under `n`."""
        found = self._substitutions_in(n.children)
        return [Node("word", self.pos(n), word=self.raw(n), parts=[Node("parameter", self.pos(n), value="")] + found)]

    def parts_of(self, n, out: List[Node], tilde: bool) -> None:
        if n.type == "arithmetic_expansion":
            out.extend(self._substitutions(n)[0].parts)
            return
        super().parts_of(n, out, tilde)
        if n.type == "expansion":
            # [src: POSIX-SH-2.6.2] the word of `${NAME:-word}` is expanded: a substitution in it runs
            out.extend(self._substitutions_in(n.children))

    def assignment(self, n, as_word: bool = False) -> Node:
        value = n.child_by_field_name("value")
        if value is None or value.type != "array":
            return super().assignment(n, as_word=as_word)
        parts: List[Node] = [Node("parameter", self.pos(value), value="")]
        for c in value.children:
            if c.is_named and c.type != "comment":
                self.parts_of(c, parts, tilde=False)
        return Node("word" if as_word else "assignment", self.pos(n), word=self.raw(n), parts=parts)

    def command(self, n, trailing=()) -> Node:
        """As the reader's `command`, but the reserved word `time` in front is stepped over (with its
        options), and a group after it is read as that group."""
        kids = list(n.children)
        if kids and kids[0].type == "command_name" and self.raw(kids[0]) == "coproc" and len(kids) > 1:
            # [src: BASH-COPROC] `coproc [NAME] command`: NAME is only possible in front of a compound
            # command. The grammar has no rule for coproc, so the text is read again without the word.
            brace = next((i for i, k in enumerate(kids[1:3], 1) if self.raw(k) in ("{", "(")), 0)
            raise _Coproc(kids[0].start_byte, kids[1].end_byte if brace == 2 else kids[0].end_byte)
        if kids and kids[0].type == "command_name" and self.raw(kids[0]) == "time":
            kids = kids[1:]
            while kids and kids[0].type == "word" and self.raw(kids[0]).startswith("-"):
                kids = kids[1:]
            groups = [c for c in kids if c.type in ("subshell", "compound_statement")]
            if groups:
                extra = _sa._Assembler(self)
                for c in trailing:
                    extra.redirect(c)
                return Node("compound", self.pos(n), list=[self.group(c) for c in groups],
                            redirects=[p for p in extra.take() if p.kind == "redirect"])
        out = _sa._Assembler(self)
        for c in kids + list(trailing):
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
        for part in parts:
            if part.kind == "word":
                if not _sa._ASSIGNMENT_WORD.match(self.text[part.pos[0]:part.pos[1]]):
                    break
                part.kind = "assignment"
        first = next((p for p in parts if p.kind == "word"), None)
        if first is not None and not first.parts and parts[0] is first:
            if self.text[first.pos[0]:first.pos[1]] in _sa._MISPLACED_RESERVED_WORDS:
                raise _sa.ShellParseError("reserved word as a command name")
        end = trailing[-1].end_byte if trailing else n.end_byte
        return Node("command", (self.c(n.start_byte), self.c(end)), parts=parts)


def _word(node, src: str) -> Word:
    raw = src[node.pos[0]:node.pos[1]]
    dyn = any(p.kind in _EXPANSIONS for p in node.parts) or ("$" in raw and "'" not in raw) or "`" in raw
    return Word(text=node.word, quoted=("'" in raw or '"' in raw), dynamic=dyn, literal=_whole_quoted(raw))


def _whole_quoted(raw: str) -> bool:
    """True when the raw word is exactly one single-quoted string, or one double-quoted string with no
    unescaped double quote inside. [src: BASH-QUOTING] single quotes preserve "the literal value of each
    character within the quotes"; double quotes preserve all but `$`, backquote and backslash (an expansion
    makes the word dynamic, which is tested separately)."""
    if len(raw) < 2 or raw[0] != raw[-1] or raw[0] not in "'\"":
        return False
    inner = raw[1:-1]
    if raw[0] == "'":
        return "'" not in inner
    i = 0
    while i < len(inner):
        if inner[i] == "\\":
            i += 2
            continue
        if inner[i] == '"':
            return False
        i += 1
    return True


def read_commands(src: str) -> Optional[Tuple[List[SimpleCommand], Set[str]]]:
    """(simple commands in source order, names of shell functions defined in the text), or None when the
    reader has no tree for the text. Never raises."""
    return _read(src, 0)


MAX_NESTED_TEXT = 8      # how deep a substitution text inside a here-document body is read again


def _blank(src: str, start_byte: int, end_byte: int) -> str:
    data = src.encode("utf-8", "surrogatepass")
    return (data[:start_byte] + b" " * (end_byte - start_byte) + data[end_byte:]).decode("utf-8", "surrogatepass")


def _backquoted(text: str) -> List[str]:
    """The command texts of the backquote substitutions in a piece of here-document text. Inside
    backquotes a backslash keeps its meaning only before `$`, a backquote or a backslash.
    [src: POSIX-SH-2.6.3]"""
    out: List[str] = []
    i, n = 0, len(text)
    while i < n:
        ch = text[i]
        if ch == "\\":
            i += 2
            continue
        if ch == "`":
            j, buf = i + 1, []
            while j < n and text[j] != "`":
                if text[j] == "\\" and j + 1 < n and text[j + 1] in "$`\\":
                    buf.append(text[j + 1])
                    j += 2
                    continue
                buf.append(text[j])
                j += 1
            if j >= n:
                return out          # no closing backquote: not a substitution
            out.append("".join(buf))
            i = j + 1
            continue
        i += 1
    return out


def _heredoc_substitutions(body: str) -> List[str]:
    """The command texts of the substitutions written in the body of a here-document whose delimiter is
    not quoted. The body is given to the grammar as the here-document it is. [src: POSIX-SH-2.7.4]"""
    if "$(" not in body and "`" not in body:
        return []
    lines = set(body.split("\n"))
    delim = "KAVACH_EOF"
    while delim in lines:
        delim += "_"
    data = ("cat <<" + delim + "\n" + body + "\n" + delim + "\n").encode("utf-8", "surrogatepass")
    try:
        root = _sa._parser().parse(data).root_node
    except (ValueError, TypeError):
        return []
    if root.has_error:
        return []
    out: List[str] = []
    stack = [root]
    while stack:
        c = stack.pop(0)
        if c.type == "command_substitution":
            raw = data[c.start_byte:c.end_byte].decode("utf-8", "replace")
            out.append(raw[2:-1] if raw.startswith("$(") else raw[1:-1])
        elif c.type == "heredoc_content":
            out.extend(_backquoted(data[c.start_byte:c.end_byte].decode("utf-8", "replace")))
        else:
            stack[0:0] = c.children
    return out


def _read(src: str, depth: int) -> Optional[Tuple[List[SimpleCommand], Set[str]]]:
    if not AVAILABLE:
        return None
    trees = None
    for _ in range(src.count("coproc") + 1):
        try:
            trees = _MapBuilder(src).top()
            break
        except _Coproc as found:
            src = _blank(src, found.start, found.end)
        except _sa.ShellParseError:
            return None
        except (RecursionError, ValueError, IndexError, AttributeError, TypeError, UnicodeError):
            return None
    if trees is None:
        return None
    out: List[SimpleCommand] = []
    functions: Set[str] = set()
    pending: List[SimpleCommand] = []

    def nested(word) -> None:
        for p in getattr(word, "parts", None) or []:
            if p.kind in ("commandsubstitution", "processsubstitution") and p.command is not None:
                walk(p.command)

    def redirect(p, sc: SimpleCommand) -> None:
        target = p.output
        if not isinstance(target, Node):
            return                      # `2>&1`: a file descriptor, not a file
        nested(target)
        if p.type in _HERE:
            # here-document / here-string: data, not a file. The body is kept as text: whether it is a
            # program depends on which command reads it (stage 2 decides).
            here = getattr(p, "heredoc", None)
            if p.type == "<<<":
                # [src: BASH-HERE-STRING] the word, with a newline, is the command's standard input
                if getattr(p, "input", None) in (None, 0):
                    sc.stdin_text = target.word
                return
            if here is not None:
                body = here.value
                cut = body.rfind("\n")
                body = body[:cut] if cut >= 0 else ""
                if getattr(p, "input", None) in (None, 0):
                    sc.stdin_text = body
                written = src[target.pos[0]:target.pos[1]]
                if not any(ch in written for ch in "'\"\\") and depth < MAX_NESTED_TEXT:
                    # [src: POSIX-SH-2.7.4] no part of the delimiter is quoted: the body is expanded
                    for text in _heredoc_substitutions(body):
                        inner = _read(text, depth + 1)
                        if inner is not None:
                            pending.extend(inner[0])
                            functions.update(inner[1])
            return
        sc.redirects.append((p.type, _word(target, src)))

    def walk(n) -> None:
        k = n.kind
        if k == "command":
            sc = SimpleCommand()
            for p in n.parts:
                if p.kind == "word":
                    nested(p)
                    sc.words.append(_word(p, src))
                elif p.kind == "assignment":
                    nested(p)
                    if sc.words:        # NAME=value after the program name is an argument
                        sc.words.append(Word(text=p.word, quoted=True, dynamic=True))
                    else:
                        name, eq, value = p.word.partition("=")
                        raw = src[p.pos[0]:p.pos[1]]
                        if eq and not name.endswith("+") and "[" not in name:
                            dyn = any(x.kind in _EXPANSIONS for x in p.parts) or "`" in raw
                            sc.assigns.append((name, Word(text=value, quoted=True, dynamic=dyn)))
                elif p.kind == "redirect":
                    redirect(p, sc)
            out.extend(pending)         # commands of the substitutions in its here-document bodies
            pending.clear()
            if sc.words or sc.redirects or sc.assigns:
                out.append(sc)
        elif k == "pipeline":
            prev = None
            for p in n.parts:
                before = len(out)
                walk(p)
                if p.kind == "command":
                    cur = out[-1] if len(out) > before and out[-1].words else None
                    if cur is not None and prev is not None:
                        cur.piped_from = prev
                    prev = cur
                elif p.kind not in ("pipe", "operator"):
                    prev = None             # a compound command in the pipeline: its output is not one command's
        elif k in ("list", "if", "while", "until"):
            for p in n.parts:
                walk(p)
        elif k == "compound":
            for p in n.list:
                walk(p)
        elif k == "for":
            head = [p for p in n.parts if p.kind == "word"]
            first = n.parts[0] if n.parts else None
            if head and getattr(first, "kind", "") == "reservedword" and first.word == "for":
                # the loop variable and its items are values, not commands; stage 2 may put the items in
                # where the variable is used
                out.append(SimpleCommand(loop=(head[0].word, [_word(p, src) for p in head[1:]])))
            for p in n.parts:
                if p.kind == "word":
                    nested(p)
                else:
                    walk(p)
        elif k == "function":
            named = False
            for p in n.parts:
                if p.kind == "word" and not named:
                    functions.add(p.word)
                    named = True
                elif p.kind != "word":
                    walk(p)
        elif k == "case":
            for w in n.words:           # the subject and the patterns
                nested(w)
            for p in n.parts:
                walk(p)
        elif k == "conditional":
            for w in n.words:
                nested(w)
        # reservedword / operator / pipe: structure, never a command
        if k != "command" and getattr(n, "redirects", None):
            sc = SimpleCommand()
            for p in n.redirects:       # a redirect on a whole construct: `{ ..; } > out`, `done < list`
                redirect(p, sc)
            out.extend(pending)
            pending.clear()
            if sc.redirects:
                out.append(sc)

    try:
        for t in trees:
            walk(t)
    except RecursionError:
        return None
    return out, functions
