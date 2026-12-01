"""The shell syntax tree the ministers walk (kavach/ministers/shell_ast.py, tree-sitter-bash).

Every expectation here is written by hand from the shell grammar; no other parser is consulted. The
tree's shape is what ast_parse.py, navigator2/shell_coverage.py and navigator2/evidence.py read.
"""
import pytest

from kavach.ministers import shell_ast
from kavach.ministers.shell_ast import ShellParseError, UnsupportedSyntax, parse


def words(cmd):
    """Argument words in source order, the way ast_parse walks the tree."""
    out = []

    def walk(node):
        if getattr(node, "kind", None) == "word":
            out.append(node.word)
        for attr in ("parts", "list", "command"):
            child = getattr(node, attr, None)
            if child is None:
                continue
            for c in (child if isinstance(child, list) else [child]):
                walk(c)

    for tree in parse(cmd):
        walk(tree)
    return out


def kinds(node):
    return [p.kind for p in (getattr(node, "list", None) or node.parts)]


def only(cmd):
    trees = parse(cmd)
    assert len(trees) == 1
    return trees[0]


def test_parser_is_available():
    assert shell_ast.AVAILABLE is True


# ---------------------------------------------------------------- words and quoting

@pytest.mark.parametrize("cmd, expected", [
    ("ls -la /tmp", ["ls", "-la", "/tmp"]),
    ("echo 'a b' \"c d\" e\\ f", ["echo", "a b", "c d", "e f"]),
    ("echo \"x 'y' z\" 'p \"q\" r'", ["echo", "x 'y' z", 'p "q" r']),
    ("echo --flag=\"a b\" -c'x y'", ["echo", "--flag=a b", "-cx y"]),
    ("echo \"a\\\"b\" \"a\\$b\" \\$HOME '$HOME'", ["echo", 'a"b', "a$b", "$HOME", "$HOME"]),
    ("echo a \\\n  b", ["echo", "a", "b"]),
    ("echo {a,b}/c *.txt a{1..3}", ["echo", "{a,b}/c", "*.txt", "a{1..3}"]),
    ("export A=1 B=\"x y\"", ["export", "A=1", "B=x y"]),
    ("[ -f x ] && [ \"$a\" = b ]", ["[", "-f", "x", "]", "[", "$a", "=", "b", "]"]),
    ("echo a # trailing comment ; rm x", ["echo", "a"]),
])
def test_argument_words(cmd, expected):
    assert words(cmd) == expected


def test_adjacent_quoted_pieces_are_one_word():
    # 'it'"'"'s' is the single shell word  it's
    assert words("echo 'it'\"'\"'s'") == ["echo", "it's"]


def test_escaped_blank_joins_the_pieces_of_one_word():
    assert words("echo 'a b'\\ c") == ["echo", "a b c"]
    assert words("echo x\\\ty") == ["echo", "x\ty"]


def test_two_expansions_in_one_path_stay_one_word():
    # the grammar cuts `$A/x/$B/y` in two; the pieces touch, so they are one word
    assert words("ls -d $AS/results/$t/*/ end") == ["ls", "-d", "$AS/results/$t/*/", "end"]
    tree = only("G=$AS/graphs/$iid/g.json E=$AS/$iid/e.json bash $AS/t > $AS/$iid/out")
    assert [p.kind for p in tree.parts] == ["assignment", "assignment", "word", "word", "redirect"]
    assert tree.parts[0].word == "G=$AS/graphs/$iid/g.json"
    assert tree.parts[1].word == "E=$AS/$iid/e.json"
    assert tree.parts[2].word == "bash"
    assert tree.parts[4].output.word == "$AS/$iid/out"
    assert words("[ -d ~/dev/x ] && [ -d \"$A/r/$t\" ]") == ["[", "-d", "~/dev/x", "]", "[", "-d", "$A/r/$t", "]"]


def test_substitution_text_is_kept_and_its_command_is_opened():
    tree = only('echo "pre $(id -u) post" `whoami`')
    first = tree.parts[1]
    assert first.word == "pre $(id -u) post"
    assert [p.kind for p in first.parts] == ["commandsubstitution"]
    assert words('echo "pre $(id -u) post" `whoami`') == ["echo", "pre $(id -u) post", "id", "-u", "`whoami`", "whoami"]


def test_expansion_kinds_inside_words():
    tree = only("echo $X \"${Y:-z}\" ~/f ~user/x a~b '$Z' \\$Q <(ls)")
    got = [[p.kind for p in w.parts] for w in tree.parts[1:]]
    assert got == [["parameter"], ["parameter"], ["tilde"], ["tilde"], [], [], [], ["processsubstitution"]]


def test_parameter_expansion_is_opaque():
    # the substitution nested in ${x:-$(id)} is not opened (documented limit, unchanged by Step 1)
    tree = only('echo "${x:-$(id)}"')
    assert [p.kind for p in tree.parts[1].parts] == ["parameter"]
    assert words('echo "${x:-$(id)}"') == ["echo", "${x:-$(id)}"]


def test_ansi_c_string_counts_as_an_expansion():
    tree = only("echo $'a b'")
    assert [p.kind for p in tree.parts[1].parts] == ["parameter"]


def test_non_ascii_text_keeps_character_offsets():
    cmd = "echo 'héllo wörld' $X"
    tree = only(cmd)
    last = tree.parts[-1]
    assert cmd[last.pos[0]:last.pos[1]] == "$X"
    assert tree.parts[1].word == "héllo wörld"


# ---------------------------------------------------------------- commands, lists, pipelines

def test_assignments_then_words():
    tree = only("A=1 B=$(base64 -d x) cmd arg")
    assert kinds(tree) == ["assignment", "assignment", "word", "word"]
    assert tree.parts[1].word == "B=$(base64 -d x)"
    assert [p.kind for p in tree.parts[1].parts] == ["commandsubstitution"]


def test_bare_assignment_is_a_command():
    tree = only("x=1")
    assert tree.kind == "command" and kinds(tree) == ["assignment"]


def test_list_operators_and_background():
    tree = only("a && b || c; d &")
    assert tree.kind == "list"
    assert [p.op for p in tree.parts if p.kind == "operator"] == ["&&", "||", ";", "&"]


def test_pipeline_and_negation():
    tree = only("a | b |& c")
    assert tree.kind == "pipeline"
    assert [p.pipe for p in tree.parts if p.kind == "pipe"] == ["|", "|&"]
    neg = only("! grep -q x f")
    assert neg.kind == "pipeline" and kinds(neg) == ["reservedword", "command"]
    assert kinds(only("! a | b")) == ["reservedword", "command", "pipe", "command"]


def test_several_lines():
    assert words("echo a\necho b") == ["echo", "a", "echo", "b"]
    assert len(parse("echo a\n\n# note\necho b\n")) == 2


def test_each_line_is_its_own_command():
    # given all four lines at once, the grammar makes `cat` an argument of `head`
    cmd = 'x 2>&1 | grep -E "p" | head -20\n# a comment line\ncat t.py\n: > t.py'
    trees = parse(cmd)
    assert [t.kind for t in trees] == ["pipeline", "command", "command"]
    assert words(cmd) == ["x", "grep", "-E", "p", "head", "-20", "cat", "t.py", ":"]


def test_commands_that_span_lines():
    assert words("if a; then\n  b\nelse\n  c\nfi\nd") == ["a", "b", "c", "d"]
    assert words("a &&\n  b |\n  c") == ["a", "b", "c"]
    assert words('echo "one\ntwo" three\nfour') == ["echo", "one\ntwo", "three", "four"]
    assert words("for i in 1 2\ndo\n  echo $i\ndone") == ["i", "1", "2", "echo", "$i"]
    assert words("f() {\n  ls\n}\nf") == ["f", "ls", "f"]
    assert words("echo $(\n  id\n) end") == ["echo", "$(\n  id\n)", "id", "end"]
    long_text = "python3 -c '" + "\n".join(f"x{i} = {i}" for i in range(120)) + "'\necho done"
    assert words(long_text)[-2:] == ["echo", "done"] and len(parse(long_text)) == 2


# ---------------------------------------------------------------- redirects and here-documents

def test_file_redirects():
    tree = only("cmd > out 2>&1 <in >>log arg")
    reds = [p for p in tree.parts if p.kind == "redirect"]
    assert [(r.type, r.input) for r in reds] == [(">", None), (">&", 2), ("<", None), (">>", None)]
    assert reds[1].output == 1
    assert reds[0].output.word == "out"
    assert [p.word for p in tree.parts if p.kind == "word"] == ["cmd", "arg"]


def test_redirect_before_the_command_name():
    tree = only("> x cmd arg")
    assert kinds(tree) == ["redirect", "word", "word"]


def test_redirect_target_words_are_not_argument_words():
    assert words("echo hi >> ~/.bashrc") == ["echo", "hi"]


def test_here_document_body_is_text_not_commands():
    cmd = "cat <<EOF > out.txt\nrm -rf $(id) `x`\nEOF\necho done"
    assert words(cmd) == ["cat", "echo", "done"]
    cat = parse(cmd)[0]
    here = [p for p in cat.parts if p.kind == "redirect" and p.heredoc is not None][0]
    assert here.type == "<<" and here.output.word == "EOF"
    assert here.heredoc.value == "rm -rf $(id) `x`\nEOF"


def test_here_document_with_tab_stripping():
    tree = only("cat <<-EOF\n\tx $y\n\tEOF")
    here = tree.parts[1]
    assert here.type == "<<-" and here.heredoc.value == "x $y\nEOF"


def test_here_document_followed_by_pipe_and_list():
    tree = only("cat <<EOF | grep x && echo y\nbody\nEOF")
    assert tree.kind == "list"
    assert tree.parts[0].kind == "pipeline"
    assert words("cat <<EOF | grep x && echo y\nbody\nEOF") == ["cat", "grep", "x", "echo", "y"]


def test_dash_operand_before_a_here_document_is_kept():
    assert words("python3 - <<PY\nprint(1)\nPY") == ["python3", "-"]


def test_here_document_inside_a_substitution():
    cmd = 'git commit -m "$(cat <<EOF\nfix `thing` and $(other)\nEOF\n)"'
    assert words(cmd)[:4] == ["git", "commit", "-m", "$(cat <<EOF\nfix `thing` and $(other)\nEOF\n)"]
    assert words(cmd)[4:] == ["cat"]


def test_here_document_with_a_quoted_delimiter():
    tree = only("cat <<'E-O-F' | wc -l\nx $y\nE-O-F")
    here = tree.parts[0].parts[1]
    assert here.output.word == "E-O-F" and here.heredoc.value == "x $y\nE-O-F"


def test_here_document_then_redirect_then_pipe():
    cmd = "node --input-type=module <<EOF 2>&1 | head -5\nimport x from 'y';\nEOF"
    assert words(cmd) == ["node", "--input-type=module", "head", "-5"]
    assert only(cmd).kind == "pipeline"


def test_here_document_then_argument_and_redirect():
    tree = only("cat <<EOF arg1 > out\nbody\nEOF")
    assert [p.kind for p in tree.parts] == ["word", "redirect", "word", "redirect"]


def test_two_here_documents_on_one_line():
    tree = only("cat <<A <<B\none\nA\ntwo\nB")
    values = [p.heredoc.value for p in tree.parts if p.kind == "redirect"]
    assert values == ["one\nA", "two\nB"]


def test_unterminated_here_document_has_no_tree():
    with pytest.raises(ShellParseError):
        parse("cat <<EOF\nbody")


def test_redirect_after_a_list_belongs_to_the_last_command():
    tree = only("cd /x && python3 - <<EOF\nprint(1)\nEOF")
    last = tree.parts[-1]
    assert [p.kind for p in last.parts] == ["word", "word", "redirect"]
    assert last.parts[-1].heredoc.value == "print(1)\nEOF"
    piped = only("a 2>&1 | python3 << PY\nprint(2)\nPY")
    assert piped.parts[-1].parts[-1].heredoc.value == "print(2)\nPY"


def test_dash_operands_before_a_redirect_are_kept():
    assert words("x | paste - - - 2>/dev/null | head") == ["x", "paste", "-", "-", "-", "head"]
    assert words("gh api --input - 2>&1 | tail -2") == ["gh", "api", "--input", "-", "tail", "-2"]


def test_digits_touching_a_redirect_are_its_descriptor():
    tree = only("exec 0</dev/null")
    assert [p.kind for p in tree.parts] == ["word", "redirect"] and tree.parts[1].input == 0


def test_here_string():
    tree = only('cat <<< "hi $X"')
    red = tree.parts[1]
    assert red.type == "<<<" and red.output.word == "hi $X" and red.heredoc is None


# ---------------------------------------------------------------- compound commands

def test_groups():
    sub = only("(cd x && ls) > out")
    assert sub.kind == "compound" and kinds(sub) == ["reservedword", "list", "reservedword"]
    assert len(sub.redirects) == 1
    brace = only("{ a; b; }")
    assert brace.kind == "compound" and brace.list[0].word == "{"


def test_if_for_while_until_function():
    node = only("if a; then b; elif c; then d; else e; fi")
    assert node.kind == "compound" and node.list[0].kind == "if"
    assert [p.word for p in node.list[0].parts if p.kind == "reservedword"] == \
        ["if", "then", "elif", "then", "else", "fi"]
    loop = only('for f in *.py "$d"/*; do echo "$f"; done').list[0]
    assert loop.kind == "for"
    assert [p.word for p in loop.parts if p.kind == "word"] == ["f", "*.py", "$d/*"]
    assert only("while read l; do echo; done").list[0].kind == "while"
    assert only("until a; do b; done").list[0].kind == "until"
    fn = only("f() { ls; }")
    assert fn.kind == "function" and fn.parts[0].word == "f" and fn.parts[-1].kind == "compound"
    assert words("function g { ls -l; }") == ["g", "ls", "-l"]


def test_loop_piped_and_redirected():
    tree = only("while read l; do echo $l; done < <(ls) | sort")
    assert tree.kind == "pipeline" and tree.parts[0].kind == "compound"


# ---------------------------------------------------------------- no tree

@pytest.mark.parametrize("cmd", [
    "", "   ", "# only a comment",
    "echo 'unterminated", 'echo "unterminated', "echo $(", "echo ${x",
    "a |", "echo a ; ; b", "echo )", "if a; then b", "then",
])
def test_invalid_text_has_no_tree(cmd):
    with pytest.raises(ShellParseError):
        parse(cmd)


@pytest.mark.parametrize("cmd", [
    "case x in a) echo;; esac",
    "select x in a b; do echo; done",
    "for ((i=0;i<3;i++)); do echo; done",
    "[[ -f x ]] && echo y",
    "echo $((1+2))",
    'echo "a $((1+2))"',
    "a=(1 2)",
    "time ls",
    "coproc ls",
    "echo `echo \\`id\\``",
])
def test_unmodelled_constructs_have_no_tree(cmd):
    with pytest.raises(UnsupportedSyntax):
        parse(cmd)


def test_arithmetic_text_in_single_quotes_is_plain():
    assert words("echo '$((1+2))'") == ["echo", "$((1+2))"]


def test_reserved_words_as_arguments_are_plain_words():
    assert words("echo if then fi time") == ["echo", "if", "then", "fi", "time"]


def test_arithmetic_command_is_read_as_nested_groups():
    tree = only("((i++))")
    assert tree.kind == "compound" and tree.list[1].kind == "compound"
    assert words("((i++))") == ["i++"]


def test_non_text_input():
    with pytest.raises(ShellParseError):
        parse(None)


# ---------------------------------------------------------------- Step 1 (Part L): where the two parsers differ
#
# Each test states what a POSIX shell does with the text. "old parser" is the GPL parser that was
# replaced; its behaviour is described from measurements (docs/step1-report.md), it is not run here.

def test_old_parser_was_right__backquoted_bracket_word_inside_double_quotes():
    """`[a-z]+` between backquotes is a command substitution whose command name is the word `[a-z]+`.
    A shell accepts it. The bash grammar reads `[` as the start of a test and reports an error, so
    there is no tree and the callers take their no-tree path (NAVIGATOR escalates, type coverage).
    The old parser gave a tree here. This is the one changed row of bar L2."""
    with pytest.raises(ShellParseError):
        parse('rg -n "Packages|`[a-z0-9._-]+`" notes.txt | head -n 20')


def test_new_parser_is_right__here_document_text_with_backquotes_inside_a_substitution():
    """A commit message kept in a here-document inside "$( )" may hold backquotes and brackets: it is
    text. The old parser failed on it (no tree, NAVIGATOR escalated); a shell runs it."""
    cmd = 'git commit -m "$(cat <<\'EOF\'\nfix: call `get_doc(page)` once (was twice)\nEOF\n)"'
    from kavach.ministers.ast_parse import unquote_heredoc_delimiters
    tree = only(unquote_heredoc_delimiters(cmd))
    assert [p.word for p in tree.parts[:3]] == ["git", "commit", "-m"]
    inner = tree.parts[3].parts[0].command
    assert inner.parts[1].heredoc.value == "fix: call `get_doc(page)` once (was twice)\nEOF"


def test_new_parser_is_right__first_line_of_a_here_document_inside_a_loop():
    """The old parser dropped the first body line of a here-document that sits inside a loop body."""
    cmd = "for f in a b; do\n  python3 - \"$f\" <<PY\nimport sys\nprint(sys.argv[1])\nPY\ndone"
    loop = only(cmd).list[0]
    body = [p for p in loop.parts if p.kind == "command"][0]
    assert body.parts[-1].heredoc.value == "import sys\nprint(sys.argv[1])\nPY"


def test_new_parser_is_right__single_quotes_inside_a_double_quoted_part():
    """--flag="a 'b' c": the single quotes are inside double quotes, so they are part of the value.
    The old parser removed them when the word did not start with the double quote."""
    assert words("ssh host --command=\"sed -E 's/x/y/' f\"") == ["ssh", "host", "--command=sed -E 's/x/y/' f"]


def test_new_parser_is_right__no_substitution_inside_single_quotes():
    """'...$(cmd)...' is literal text. The old parser opened it as a substitution when the quoted part
    was not at the start of the word."""
    tree = only("ssh host --command='echo $(hostname)'")
    assert tree.parts[2].word == "--command=echo $(hostname)" and tree.parts[2].parts == []
