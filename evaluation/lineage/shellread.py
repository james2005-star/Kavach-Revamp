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

`shell_ast` itself is not changed. Nothing here names a dataset or a session.
"""
from __future__ import annotations

import os
import sys
from dataclasses import dataclass, field
from typing import List, Optional, Set, Tuple

_REPO = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
if _REPO not in sys.path:
    sys.path.insert(0, _REPO)

from kavach.ministers import shell_ast as _sa  # noqa: E402

AVAILABLE = _sa.AVAILABLE
Node = _sa.Node


@dataclass
class Word:
    text: str             # value after quote removal
    quoted: bool = False  # any quoting in the raw word
    dynamic: bool = False  # contains $var, $(...), `...` -> value unknown


@dataclass
class SimpleCommand:
    words: List[Word] = field(default_factory=list)
    redirects: List[Tuple[str, Optional[Word]]] = field(default_factory=list)  # (op, target)
    recovered: bool = False  # read from a piece of a text that, as a whole, is not valid shell
    stdin_text: Optional[str] = None  # the body of a here-document this command reads on standard input
    assigns: List[Tuple[str, Word]] = field(default_factory=list)  # NAME=value in front of (or instead of) the words
    loop: Optional[Tuple[str, List[Word]]] = None  # not a command: `for NAME in ITEMS` starts here


_EXPANSIONS = ("parameter", "commandsubstitution", "processsubstitution")
_HERE = ("<<", "<<-", "<<<")
_CASE_ENDS = (";;", ";&", ";;&")


class _MapBuilder(_sa._Builder):
    """The reader's tree builder, reading on through the constructs listed in the module docstring."""

    def stmt(self, n) -> Node:
        if n.type == "case_statement":
            return self.case(n)
        if n.type == "c_style_for_statement":
            parts: List[Node] = []
            for c in n.children:
                if c.type == "do_group":
                    parts.extend(self.keyworded(c.children))
                elif c.type == "compound_statement":
                    parts.append(self.group(c))
            return self.wrap(Node("for", self.pos(n), parts=parts))
        return super().stmt(n)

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

    def _substitutions(self, n) -> List[Node]:
        """One opaque word holding the command / process substitutions found anywhere under `n`."""
        found: List[Node] = []
        stack = list(n.children)
        while stack:
            c = stack.pop(0)
            if c.type in ("command_substitution", "process_substitution"):
                self.parts_of(c, found, tilde=False)
            else:
                stack[0:0] = c.children
        return [Node("word", self.pos(n), word=self.raw(n), parts=[Node("parameter", self.pos(n), value="")] + found)]

    def parts_of(self, n, out: List[Node], tilde: bool) -> None:
        if n.type == "arithmetic_expansion":
            out.extend(self._substitutions(n)[0].parts)
            return
        super().parts_of(n, out, tilde)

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
    return Word(text=node.word, quoted=("'" in raw or '"' in raw), dynamic=dyn)


def read_commands(src: str) -> Optional[Tuple[List[SimpleCommand], Set[str]]]:
    """(simple commands in source order, names of shell functions defined in the text), or None when the
    reader has no tree for the text. Never raises."""
    if not AVAILABLE:
        return None
    try:
        trees = _MapBuilder(src).top()
    except _sa.ShellParseError:
        return None
    except (RecursionError, ValueError, IndexError, AttributeError, TypeError, UnicodeError):
        return None
    out: List[SimpleCommand] = []
    functions: Set[str] = set()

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
            if here is not None and p.type != "<<<" and getattr(p, "input", None) in (None, 0):
                body = here.value
                cut = body.rfind("\n")
                sc.stdin_text = body[:cut] if cut >= 0 else ""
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
            if sc.words or sc.redirects or sc.assigns:
                out.append(sc)
        elif k in ("list", "pipeline", "if", "while", "until"):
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
            if sc.redirects:
                out.append(sc)

    try:
        for t in trees:
            walk(t)
    except RecursionError:
        return None
    return out, functions
