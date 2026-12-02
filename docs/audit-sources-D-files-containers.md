# Audit D: file utilities and containers (reading rules)

1. 117 rules checked (rows D01-D118 in section A; D93 is only a pointer to D47).
2. SUPPORTED 58; PARTLY 18; NOT FOUND 11; CONTRADICTED 10; "manual has it, code does not" 20 (section B lists these gaps again).
3. Most need the owner's attention: fd (D36), uniq output operand (D80), GNU stat -f/-t and ls --color (D81, D39), ag -g / ack -f / ack -g (D15, D17, D18), tee/cp "-" (D41, D45), install -d (D49), dead xargs -a rule (D96), generic "--" hand-on (D110).
4. Read-only list: all 36 entries record a source, link and sentence, and the sentences match the saved pages; but "read-only" is never a page word (POSIX OUTPUT FILES "None." is the real support). Problems: file -C writes a file, sort bundled -o / --compress-program, cd changes shell state (section C).
5. Not handled at all although manuals describe them: dd, mkdir, chmod, chown, zip, unzip, test, docker run/build/cp, kubectl cp/apply, sed w/r commands, find -exec/-delete/-fprint, tar members and old style.
6. Sources: gnu.org was unreachable from this machine, so GNU text came from Texinfo source on GitHub mirrors (see "How sources were opened"); not yet verified: zgrep, gawk, rsync, BSD/macOS pages, zip/unzip, exa/eza/lsd.

Code read (read only): worktree /Users/ishani/Desktop/Kavach-Revamp-mapper, branch mapper-additions. All per-program rules for this group live in `kavach/lineage/shellparse.py` ("sp"). `shellread.py` and `agentmap.py` hold no per-program argument roles for these programs (grep found none). Tests that touch this group: `tests/test_agentmap.py` lines 874-882 (docker exec, compose exec, `--` hand-on); other tests only mention the programs in passing.

How sources were opened (honest note). POSIX pages were checked in the saved copies under `/Users/ishani/Desktop/kavach-data/standards/twin-sources/posix/` where present, and for dd, mkdir, chmod, chown, cp, mv, rm, ln, touch, xargs, rmdir, unlink and XBD chapter 12 from pubs.opengroup.org (open). The GNU coreutils, findutils, grep, tar manuals: www.gnu.org did not answer from this machine (timeouts). I read the same manual text as Texinfo source from GitHub mirrors (`github.com/coreutils/coreutils` doc/coreutils.texi, and the `gnu-mirror-unofficial` mirrors of findutils, tar, grep). The Texinfo is the source of the gnu.org pages; section names are the same. The GNU sed manual and the GNU grep page were read through the fetch tool on gnu.org (its wording is a reader excerpt: re-check if quoted in the paper). ripgrep: the saved GUIDE.md plus `crates/core/flags/defs.rs` (the text from which the rg man page is built). Docker, Podman, kubectl: the official reference pages, opened. fd, ag, ack, tree, less, file: upstream README/man text. "Quote" columns are at most 15 words and copied from what was opened.

Verdict key: SUPPORTED = manual states it. PARTLY = part is our own reading (said which). NOT FOUND = no official sentence found or page not opened. CONTRADICTED = manual says something else (said what).

## A. Rules the code applies (one row per rule)

Columns: ID | sp line | rule (plain) | official sentence (quote) | source (URL, section) | verdict

### A1. Pattern-first programs (grep family, rg, ag, ack)

| ID | line | rule | quote | source | verdict |
|---|---|---|---|---|---|
| D01 | 432, 1204-1205 | grep: the first operand is a pattern, not a file, unless -e or -f is given | "This operand shall be treated as if it were specified as -e pattern_list." | POSIX grep, OPERANDS, https://pubs.opengroup.org/onlinepubs/9799919799/utilities/grep.html ; GNU grep synopsis `grep [option...] [patterns] [file...]` (doc/grep.texi, "Invoking grep") | SUPPORTED |
| D02 | 536-542 | grep: -e and -f (and --regexp, --file) supply the pattern, so every operand is then a file | "Use patterns as one or more patterns" (-e); "Obtain patterns from file, one per line." (-f) | GNU grep, "Matching Control", https://www.gnu.org/software/grep/manual/grep.html ; POSIX grep SYNOPSIS lists -e and -f forms | SUPPORTED |
| D03 | 544, 1075-1076 | grep -f FILE and --file: FILE is read | "Obtain patterns from file, one per line." | GNU grep, "Matching Control" (-f) | SUPPORTED |
| D04 | 544 | grep --exclude-from=FILE: FILE is read | "Skip files whose name matches any of the patterns read from file" | GNU grep, "File and Directory Selection" | SUPPORTED |
| D05 | 1216-1221 | grep family: each remaining operand is "searched"; if its last name part has an extension it is drawn as "reads" instead | "A pathname of a file to be searched for the patterns." | POSIX grep, OPERANDS | PARTLY (operands are files searched: supported; the split into searched versus reads by file extension is our own heuristic, no manual says it) |
| D06 | 1216-1221 | grep -r with no file operand searches the current directory | "if no file operand is given, grep searches the working directory." | GNU grep, "File and Directory Selection" (-r) | manual has it, code does not (code records nothing when -r has no operand) |
| D07 | 432, 536 | zgrep: same as grep | none | gzip manual page for zgrep not opened | NOT FOUND (page not opened) |
| D08 | 447-449 | grep: options that take the next word as value: -e -f -m -A -B -C -d -D and the long forms | "Obtain patterns from file, one per line." etc. (each takes a value) | GNU grep, Invoking grep (option list), grep.texi lines 185-200 | SUPPORTED for -e -f; the others not individually checked (PARTLY) |
| D09 | 536, 544, 1204 | rg: first operand is the pattern unless -e or -f is given | "treats all positional arguments as files or directories to search" (when -e or -f is used) | ripgrep defs.rs, flags `-e/--regexp` and `-f/--file`; GUIDE.md only shows `rg fast README.md` as an example, no rule sentence | SUPPORTED (by defs.rs; GUIDE.md alone: NOT FOUND) |
| D10 | 544 | rg -f FILE: FILE is read | "Search for patterns from the given file, with one pattern per line." | defs.rs, `-f/--file` | SUPPORTED |
| D11 | 544 | rg --ignore-file FILE: FILE is read | "Specify additional ignore files." | defs.rs, `--ignore-file` | SUPPORTED |
| D12 | 1217-1218 | rg --files: every operand is a path (no pattern) | "Print each file that would be searched without actually performing the search." | defs.rs, `--files`. The sentence does not say the pattern slot is absent; that is our reading of the usage | PARTLY |
| D13 | 450-454 | rg: -r means --replace and takes a value (not recursive) | "`-r` is short for `--replace`, not recursive search." | ripgrep GUIDE.md, "Replacements" | SUPPORTED |
| D14 | 432, 455 | ag: first operand is the pattern | "ag [options] pattern [path ...]" | ag.1 (the_silver_searcher doc/ag.1.md), SYNOPSIS | SUPPORTED |
| D15 | 455, 536 | ag -g PATTERN: the value is a pattern, so the first operand is a path | "Print filenames matching PATTERN." (-g) | ag.1.md, OPTIONS | CONTRADICTED (code has no pattern option for ag, so with -g the first path is dropped as if it were the pattern) |
| D16 | 432, 537 | ack: first operand is the pattern; --match PATTERN gives it by option | "ack [options] PATTERN [FILE...]" ; "Specify the PATTERN explicitly." (--match) | ack3 `ack` POD, SYNOPSIS and --match | SUPPORTED |
| D17 | 432, 1204 | ack -f: first operand is not a pattern | "PATTERN must not be specified, or it will be taken as a path to search" | ack3 POD, `-f` | CONTRADICTED (code drops the first operand of `ack -f DIR`; manual says with -f every operand is a path) |
| D18 | 456 | ack -g PATTERN takes the pattern as its value | "Print searchable files where the relative path + filename matches PATTERN." | ack3 POD, `-g` | CONTRADICTED (same effect as D15: first path dropped) |

### A2. sed, awk

| ID | line | rule | quote | source | verdict |
|---|---|---|---|---|---|
| D19 | 432, 1204-1205 | sed: first operand is the script unless -e or -f is given | "uses the first non-option parameter as the script" | GNU sed manual, "Overview"/"Command-Line Options", https://www.gnu.org/software/sed/manual/sed.html ; POSIX sed SYNOPSIS `sed [-En] script [file ...]` | SUPPORTED |
| D20 | 537, 545, 1075 | sed -f FILE: FILE is a script file and is read | "The script_files named by the -f option shall consist of editing commands." | POSIX sed, INPUT FILES | SUPPORTED |
| D21 | 1211-1215 | sed -i / --in-place: every file operand is written | "This option specifies that files are to be edited in-place." | GNU sed manual, "Command-Line Options" (-i) | SUPPORTED. POSIX sed has no -i, so POSIX neither supports nor contradicts. macOS/BSD `-i ''` (empty word skipped at line 627): BSD sed page not opened, NOT FOUND for that part |
| D22 | 1211-1215 | sed -i: the operands are also read | "A pathname of a file whose contents are read and edited." | POSIX sed, OPERANDS | PARTLY (in-place editing both reads and writes; code draws writes only) |
| D23 | 457 | sed: -e -f -l take a value | -e and -f: "Options -e and -f can be combined, and can appear multiple times." | GNU sed manual, "Overview". -l (line length) not checked | PARTLY |
| D24 | 432, 1204, 458 | awk: first operand is the program text unless -f is given; later operands are files | "the first operand to awk shall be the text of the awk program" | POSIX awk, OPERANDS, https://pubs.opengroup.org/onlinepubs/9799919799/utilities/awk.html | SUPPORTED |
| D25 | 544-545 | awk -f FILE: FILE is read | "-f progfile" is in the SYNOPSIS; the file holds the program | POSIX awk, SYNOPSIS | SUPPORTED |
| D26 | 458, 1264-1267 | awk: -v takes a value and -F takes a value | `awk [-F sepstring] [-v assignment] ... program` | POSIX awk, SYNOPSIS | SUPPORTED |
| D27 | 1264-1267 | awk: every later operand is a file read | "A pathname of a file that contains the input to be read" | POSIX awk, OPERANDS | PARTLY (an operand like `x=1` is an assignment, not a file: "shall specify a variable assignment rather than a pathname"; code does not tell them apart) |
| D28 | 439-440, 458 | gawk/mawk/nawk behave like awk (alias) | none | gawk, mawk manuals not opened | NOT FOUND (not opened) |

### A3. find, ls family

| ID | line | rule | quote | source | verdict |
|---|---|---|---|---|---|
| D29 | 1222-1229 | find: the words before the first word starting with - ( ! ) are starting points (directories searched) | "find [-H\|-L] path ... [operand_expression ...]" | POSIX find, SYNOPSIS, https://pubs.opengroup.org/onlinepubs/9799919799/utilities/find.html ; GNU findutils, "Starting points" | SUPPORTED |
| D30 | 1224 | find: leading -H -L -P -E -X -d -s -x are options, skipped before the starting points | "-H\|-L" only in POSIX | POSIX find SYNOPSIS has -H and -L; -P is in GNU findutils; -E -X -d -s -x are BSD/macOS and I did not open that page | PARTLY (-H -L supported; -P GNU only partly checked; BSD ones NOT FOUND) |
| D31 | 471, 1222 | find -name PATTERN: the pattern is not a file | "basename of the current pathname matches pattern" | POSIX find, `-name` | SUPPORTED (code breaks at the first word starting with - so the pattern is never drawn) |
| D32 | 1222-1229 | find with no starting point searches the current directory | "If no starting-point is specified, the current directory . is assumed." | GNU findutils, "Starting points", find.texi line 370 | manual has it, code does not (POSIX requires a path; GNU allows none) |
| D33 | 1222-1229 | find -exec / -ok: the utility named is run on each file | "the utility utility_name shall be invoked once for each pathname" | POSIX find, `-exec` | manual has it, code does not (the -exec command is not read; `find . -exec rm {} +` shows no delete) |
| D34 | 1222-1229 | find -delete deletes; -fprint FILE, -fprintf, -fls write FILE; -newer REF, -samefile read REF | "Delete files or directories; true if removal succeeded." ; "print the entire file name into file file" | GNU findutils, actions -delete and -fprint, find.texi 2971, 1722 | manual has it, code does not |
| D35 | 435, 1230-1233 | ls, du: each operand is "searched" | ls: "A pathname of a file to be written." (sic: means listed) ; du: "The pathname of a file whose size is to be written." | POSIX ls and du, OPERANDS | PARTLY (operands are the files listed; calling them "searched" is our word) |
| D36 | 435, 1230-1233 | fd: every operand is a path searched | "Usage: fd [OPTIONS] [pattern] [path]..." | fd README.md (sharkdp/fd), "Usage" | CONTRADICTED (the first operand of fd is the search pattern, not a path; fd is in LIST_PROGS, not in PATTERN_FIRST) |
| D37 | 435, 1230-1233 | tree, exa, eza, lsd: operands are paths listed | "Send output to filename." is the only tree sentence checked | tree.1 (Old-Man-Programmer/tree) | NOT FOUND for the operand rule (exa, eza, lsd not opened) |
| D38 | 553 | tree -o FILE writes FILE | "Send output to filename." | tree.1, `-o` | SUPPORTED |
| D39 | 506-507 | ls: -I -w -T --sort --format --time-style --hide --block-size --color take the NEXT word as value | "--color[=when]": the value is optional and only given with = | GNU coreutils, "ls invocation", coreutils.texi line 8255 | CONTRADICTED for --color (`ls --color /etc` loses the operand /etc as if it were the color value). -I -w -T are SUPPORTED (texi lines 7738, 8410, 8430) |

### A4. tee, cp family, rm, touch, install, ln

| ID | line | rule | quote | source | verdict |
|---|---|---|---|---|---|
| D40 | 1234-1237 | tee: every operand is a file written | "A pathname of an output file." | POSIX tee, OPERANDS | SUPPORTED |
| D41 | 574, 943 | tee: the operand `-` is never drawn (treated like standard output) | "treats - as a file name" ; POSIX: "implementations shall not treat it as meaning standard output" | GNU coreutils "tee invocation"; POSIX tee, OPERANDS | CONTRADICTED (tee - writes a file named -) |
| D42 | 961-975 | tee FILE <<EOF and cat > FILE <<EOF stage the here-document text into FILE | "tee utility shall copy standard input to standard output, making a copy in zero or more files" | POSIX tee, DESCRIPTION | SUPPORTED |
| D43 | 1238-1248 | cp, mv: the last operand is written, the others are read | "copies each source file to the specified directory" ; POSIX cp: "A pathname of a file to be copied." | GNU coreutils "cp invocation" synopsis (coreutils.texi); POSIX cp/mv OPERANDS | SUPPORTED for cp; PARTLY for mv: sources are also removed ("it removes the original", mv invocation), code draws reads only |
| D44 | 1239-1243 | cp, mv, ln, install with -t DIR: DIR is written, all operands are read | "If the --target-directory (-t) option is given" ... "copies each source file to the specified directory" | GNU coreutils cp, mv, ln, install invocation | SUPPORTED. -t is GNU only: POSIX cp/mv/ln have no -t (so BSD/macOS cp -t is not covered; page not opened) |
| D45 | 1238-1248 | cp, mv, ln: `-` as an operand is stdin/stdout and never drawn | "it shall refer to a file named -; implementations shall not treat it as meaning standard input" | POSIX cp, OPERANDS | CONTRADICTED (cp - is a file named -) |
| D46 | 1238-1248 | ln: last operand written, the others "read" | "source_file: A pathname of a file to be linked." ; "no restrictions on the type of file or on its existence" (with -s) | POSIX ln, OPERANDS | PARTLY (a symbolic link target need not exist and is not read; "reads" is our reading) |
| D47 | 1244 | ln with one operand does nothing in code (needs two) | "ln creates a link to that file in the current directory" | GNU coreutils "ln invocation" | manual has it, code does not |
| D48 | 1238-1248 | install: last operand written, others read | "install [option]... source... directory" | GNU coreutils "install invocation" synopsis | SUPPORTED for the copy forms |
| D49 | 1238-1248 | install -d DIR...: no source file | "install [option]... -d directory..." | GNU coreutils "install invocation" synopsis | CONTRADICTED (with -d every operand is a directory created; code draws the others as reads and the last as write) |
| D50 | 1238-1248 | rsync: same as cp | none | rsync manual not opened (rsync is outside group D) | NOT FOUND (not opened) |
| D51 | 1249-1252 | rm: every operand is deleted | "A pathname of a directory entry to be removed." | POSIX rm, OPERANDS ; GNU "rm invocation": "rm removes each given file." | SUPPORTED |
| D52 | 1249-1252 | unlink: operand deleted | "unlink deletes a single specified file name." | GNU coreutils "unlink invocation" | SUPPORTED |
| D53 | 1249-1252 | rmdir: operands deleted | "shall remove the directory entry specified by each dir operand" | POSIX rmdir, DESCRIPTION | SUPPORTED |
| D54 | 1249-1252 | shred: operands deleted | "shred overwrites devices or files" | GNU coreutils "shred invocation" | PARTLY (shred overwrites; it removes only with -u, which the code does not check) |
| D55 | 1253-1256 | touch: every operand is written (created or its times changed) | "Any file argument that does not exist is created empty" | GNU coreutils "touch invocation" ; POSIX touch OPERANDS "A pathname of a file whose times shall be modified." | SUPPORTED |
| D56 | 491 | touch -r FILE: FILE is read for its times | "Use the times of the reference file instead of the current time" | GNU coreutils "touch invocation" (-r) ; POSIX touch SYNOPSIS `-r ref_file` | manual has it, code does not (value is skipped, not drawn as read). The value-taking is SUPPORTED |
| D57 | 1253-1256 | truncate: operands written | "Any file that does not exist is created." | GNU coreutils "truncate invocation" | SUPPORTED (truncate -r RFILE reading RFILE is not handled: manual has it, code does not; -r checked in synopsis only) |

### A5. tar

| ID | line | rule | quote | source | verdict |
|---|---|---|---|---|---|
| D58 | 1258-1262 | tar -f / --file names the archive | "Specify the name of an archive file." | GNU tar manual, "file" option, https://www.gnu.org/software/tar/manual/tar.html (tar.texi line 865) | SUPPORTED |
| D59 | 1259-1262 | tar: with -c, -r (--append) or -u the archive is written; otherwise read | "Creates a new tar archive." ; "Extracts members from the archive into the file system." ; "Lists the members in an archive." | GNU tar manual, operations --create, --extract, --list | SUPPORTED for -c, -x, -t. -r and -u (append, update) are archive writes, matches tar.texi `--append` (line 2328); -u not individually read |
| D60 | 1260 | tar old style (`tar czf out.tgz dir`): first word is the letters, no dash | "if the first argument does not start with -, it is assumed to specify option letters" | GNU tar manual, "Old Option Style" (tar.texi 2159) | PARTLY (code spots a creating first word, but the archive is only taken from a -f option, so old style records no archive at all: manual has it, code does not) |
| D61 | 469, 548 | tar -T FILE, -X FILE, --exclude-from FILE are read | "use the contents of file as a list of archive members" (-T) ; "use the list of patterns in the file" (-X) | GNU tar manual, options --files-from, --exclude-from | SUPPORTED for -T -X --exclude-from. --files-from (long form of -T) is missing from the code: manual has it, code does not |
| D62 | 469 | tar -C DIR: DIR is where members go; not a member | "tar will change its current directory to dir before performing any operations" | GNU tar manual, --directory | SUPPORTED (value skipped); the effect on member paths is not applied: manual has it, code does not |
| D63 | 1257-1263 | tar member operands (files archived, or files extracted) are never drawn | members: "list of archive members or files to operate on" | GNU tar manual, --files-from, "create" and "extract" | manual has it, code does not (creating reads the members; extracting writes them under -C) |
| D64 | 1257-1263 | tar -f - : standard input/output (not drawn) | not read for this audit | GNU tar manual not read for the "-" sentence | NOT FOUND |
| D65 | 469 | tar value options -b -I -H --format --transform --strip-components | each is "option arg" in the option list | GNU tar manual, option summary | not individually checked, NOT FOUND |

### A6. Plain read programs (READ_PROGS, line 436, rule at 1264-1267: every operand is a file read)

| ID | line | rule | quote | source | verdict |
|---|---|---|---|---|---|
| D66 | 436, 1264 | cat: operands are files read | "A pathname of an input file." | POSIX cat | SUPPORTED |
| D67 | 436, 462 | head: operands read; -n -c take a value | `head [-c number\|-n number] [file ...]` | POSIX head | SUPPORTED |
| D68 | 436, 463 | tail: operands read; -n -c take a value. -s and --pid are GNU | `tail [-f] [-c number\|-n number] [file]` | POSIX tail ; GNU coreutils tail invocation (-s, --pid) | SUPPORTED for POSIX options; -s --pid not checked in texi (PARTLY) |
| D69 | 436 | wc: operands read | "A pathname of an input file." | POSIX wc | SUPPORTED |
| D70 | 436, 466 | cut: operands read; -d -f -c -b take a value | `cut -f list [-d delim] [-s] [file ...]` | POSIX cut | SUPPORTED |
| D71 | 436, 468 | diff: both operands read (files or, with -r, directories) | "A pathname of a file to be compared." | POSIX diff, OPERANDS | SUPPORTED. -U -C take a value: SUPPORTED (`-C n`, `-U n` in SYNOPSIS). -x -X -I -L -F are GNU, not checked |
| D72 | 436, 524 | cmp: both operands read; -i -n take a value | `cmp [-l\|-s] file1 file2` | POSIX cmp | SUPPORTED for the operands. -i -n are GNU (POSIX has -l -s only): not checked |
| D73 | 436, 522 | comm: both operands read | "A pathname of the first file to be compared." | POSIX comm | SUPPORTED |
| D74 | 436, 516 | nl: operand read; value options -b -d -f -h -i -n -s -v -w | `nl [-p] [-b type] ... [-l num] ... [file]` | POSIX nl SYNOPSIS | PARTLY (-l num takes a value in POSIX but is missing from the code list: `nl -l 3 f` reads "3" as a file) |
| D75 | 436, 517 | od: operands read; -A -j -N -t take a value | `od [-v] [-A address_base] [-j skip] [-N count] [-t type_string]` | POSIX od | SUPPORTED (-w -S are not in POSIX; not checked) |
| D76 | 436, 519 | strings: operand read; -n -t take a value | `strings [-a] [-t format] [-n number] [file ...]` | POSIX strings | SUPPORTED (-e not in POSIX) |
| D77 | 436, 515 | fold: operand read; -w takes a value | `fold [-bs] [-w width] [file ...]` | POSIX fold | SUPPORTED |
| D78 | 436, 525 | file: operands read; -m -f -F -M take a value | `file [-dh] [-M file] [-m file] file ...` | POSIX file SYNOPSIS | PARTLY (-M file missing from code list; -m file also names a file READ (magic file), code does not draw it: manual has it, code does not) |
| D79 | 436, 464, 1075 | sort: operands read; -o FILE written | "sorted input shall be written to the file output" | POSIX sort, OUTPUT FILES / SYNOPSIS | SUPPORTED. -T DIR and -S are GNU, not checked |
| D80 | 436, 467 | uniq: every operand is a file read | "output_file: A pathname of the output file." | POSIX uniq, OPERANDS | CONTRADICTED (the second operand is the output file and is written, not read; the code draws it as a read) |
| D81 | 436, 520 | stat: operands read (metadata); -c -f -t take a value | GNU: "Report information about the file systems where the given files are located"(-f) ; "Print the information in terse form"(-t) | GNU coreutils "stat invocation" (saved copy twin-sources/docs/gnu-coreutils-stat-invocation.html; texi 12604, 12659) | CONTRADICTED for -f and -t: in GNU stat they are flags, so `stat -f /path` loses /path. (On BSD/macOS stat both take a value; that page was not opened.) -c SUPPORTED |
| D82 | 436 | less: operands read | `less ... [-o log-file] ... [-p pattern] ... [-t tag] [-T tags-file] ... [file ...]` | less.nro (gwsw/less), SYNOPSIS | PARTLY (operands read: yes; none of less's value options are in VALUE_OPTS, so `less -p PAT f` reads "PAT" as a file; `-o FILE` writes a log file and is not drawn: manual has it, code does not) |
| D83 | 436 | more: operands read | `more [-ceisu] [-n number] [-p command] [-t tagstring] [file ...]` | POSIX more SYNOPSIS | PARTLY (-n -p -t take a value, none listed in code) |
| D84 | 436 | tac, xxd, hexdump, base64, column, paste, join, iconv, fmt, expand, zcat, bat, md5sum, sha*sum, shasum, b2sum, readlink, realpath, colordiff, sdiff, vimdiff, perl(as reader): operands are files read | none | GNU coreutils pages for tac, base64, paste, join, expand, fmt not opened; others not opened | NOT FOUND (not opened) |
| D85 | 436 | tr is not in the list (no operand is a file) | "The tr utility shall copy the standard input to the standard output" | POSIX tr, DESCRIPTION; INPUT FILES: None. | SUPPORTED (by omission) |

### A7. echo, printf, test, and programs the code does not handle

| ID | line | rule | quote | source | verdict |
|---|---|---|---|---|---|
| D86 | 558, 1041-1043 | echo, printf: nothing is read or contacted, a URL given is text | "The echo utility writes its arguments to standard output" | POSIX echo, DESCRIPTION ; POSIX printf, OPERANDS "The values to be written to standard output" | SUPPORTED |
| D87 | (none) | test / [ : operands are never drawn | "True if pathname resolves to an existing directory entry for a regular file." | POSIX test (-f, -r ... take a pathname) | manual has it, code does not (the pathname is tested, not drawn) |
| D88 | (none) | mkdir: not handled (operand never drawn as written) | "shall create the directories specified by the operands" | POSIX mkdir, DESCRIPTION | manual has it, code does not |
| D89 | (none) | chmod, chown: not handled (file operand changed) | "A pathname of a file whose file mode bits shall be modified." | POSIX chmod, OPERANDS ; chown SYNOPSIS | manual has it, code does not |
| D90 | (none) | chmod/chown --reference=REF: REF read | `chmod [option]... {mode \| --reference=ref_file}` | GNU coreutils "chmod invocation" synopsis | manual has it, code does not |
| D91 | (none) | dd: if=FILE is read and of=FILE is written | "Specify the input pathname; the default is standard input." ; "Specify the output pathname; the default is standard output." | POSIX dd, OPERANDS (if=, of=) ; GNU "dd invocation" | manual has it, code does not (no `dd` rule: `dd if=/etc/passwd of=x` shows nothing) |
| D92 | (none) | zip, unzip: archive versus members | not opened | Info-ZIP manual not opened; not in code | NOT FOUND, manual has it, code does not (no rule) |
| D93 | (none) | ln, cp, mv with a single operand | see D47 | | (already counted in D47) |

### A8. xargs and wrappers

| ID | line | rule | quote | source | verdict |
|---|---|---|---|---|---|
| D94 | 601-608 | xargs: dropped like `sudo`; the words after its options are the real command | "construct a command line consisting of the utility and argument operands" | POSIX xargs, DESCRIPTION, https://pubs.opengroup.org/onlinepubs/9799919799/utilities/xargs.html | SUPPORTED (the fed operands come from standard input and are not known; the code draws only the literal arguments) |
| D95 | 500, 602 | xargs: value options -I -n -d -E -L -s -P -a --arg-file ... | `xargs [-prtx] [-E eofstr\|-0] [-I replstr\|-L number\|-n number] [-s size]` | POSIX xargs SYNOPSIS | SUPPORTED for -E -I -L -n -s; -P -d -a --max-procs are GNU findutils options, not checked (PARTLY) |
| D96 | 547 | xargs -a FILE / --arg-file FILE: FILE is read | "-a" is a GNU findutils option | GNU findutils xargs manual not opened | NOT FOUND, and the rule is never reached: xargs is stripped by `_strip_wrappers` (line 601) before options are split, so FILE_READ_OPTS["xargs"] is dead code |

### A9. Containers and orchestration

| ID | line | rule | quote | source | verdict |
|---|---|---|---|---|---|
| D97 | 1285-1300 | docker, podman: `exec CONTAINER COMMAND..`: the command runs inside the container and is read for hosts only | "docker container exec [OPTIONS] CONTAINER COMMAND [ARG...]" | Docker CLI, docker container exec, https://docs.docker.com/reference/cli/docker/container/exec/ | SUPPORTED |
| D98 | 1285-1300 | podman exec: same shape | "podman exec [options] container command [arg ...]" | Podman, podman-exec(1), https://docs.podman.io/en/latest/markdown/podman-exec.1.html | SUPPORTED (podman --latest lets the container name be omitted, then the first command word is skipped by mistake: PARTLY for that option) |
| D99 | 560 | docker exec options that take a value: -e --env --env-file -u --user -w --workdir --detach-keys | "-e, --env Set environment variables"; "-u, --user Username or UID"; "-w, --workdir Working directory inside the container" | Docker CLI, docker container exec, Options table | SUPPORTED. --index is not an option of docker exec (it belongs to docker compose exec): PARTLY |
| D100 | 560 | docker exec --env-file FILE: FILE is read | "--env-file Read in a file of environment variables" | Docker CLI, docker container exec, Options | manual has it, code does not (read of FILE not drawn) |
| D101 | 1290-1297 | docker compose exec: skip compose global options, then `exec [options] SERVICE COMMAND` | "docker compose exec [OPTIONS] SERVICE COMMAND [ARGS...]" | Docker CLI, docker compose exec, https://docs.docker.com/reference/cli/docker/compose/exec/ | SUPPORTED |
| D102 | 561 | compose global options with a value: -f --file -p --project-name --env-file --profile --project-directory --parallel --ansi --progress | the same eight options are listed with a value in the Options table | Docker CLI, docker compose, https://docs.docker.com/reference/cli/docker/compose/ | SUPPORTED. -f and --env-file name files read: manual has it, code does not |
| D103 | 563, 1288-1289 | docker global options with a value: -H --host -c --context --config -l --log-level | the same are listed with a value | Docker CLI, docker (root), https://docs.docker.com/reference/cli/docker/ | PARTLY (the TLS options --tlscacert --tlscert --tlskey also take a value and are missing: `docker --tlscert c.pem exec ...` is not recognised; -H host is not recorded as contacted) |
| D104 | 1294 | the exec sub-command is recognised only as `docker exec` / `docker compose exec` | "docker container exec ..." is the full form | Docker CLI, docker container exec ("Aliases" `docker exec`) | manual has it: `docker container exec ...` is not recognised by the code |
| D105 | (none) | docker run IMAGE [COMMAND]: command runs in a new container | "docker container run [OPTIONS] IMAGE [COMMAND] [ARG...]" | Docker CLI, docker container run | manual has it, code does not (run, build, pull, push, cp, compose up/run: no rule) |
| D106 | (none) | docker cp copies between a container and the local file system | "docker container cp [OPTIONS] CONTAINER:SRC_PATH DEST_PATH\|-" | Docker CLI, docker container cp | manual has it, code does not |
| D107 | (none) | docker build -f FILE, PATH: files read | "docker buildx build [OPTIONS] PATH \| URL \| -" ; "-f, --file Name of the Dockerfile" | Docker CLI, docker buildx build (alias docker build) | manual has it, code does not |
| D108 | (none) | docker run -v, --env-file: host paths read | "--env-file Read in a file of environment variables" | Docker CLI, docker container run, Options | manual has it, code does not |
| D109 | (none) | kubectl exec POD -- COMMAND: no rule for kubectl; works only by the generic `--` rule D110 | "kubectl exec (POD \| TYPE/NAME) [-c CONTAINER] [flags] -- COMMAND [args...]" | kubectl reference, kubectl exec, https://kubernetes.io/docs/reference/kubectl/generated/kubectl_exec/ | SUPPORTED (as a shape; kubectl itself is not named in the code) |
| D110 | 825-836, 1301-1307 | any unknown program: the words after a bare `--` are a command it runs, read for hosts | for kubectl exec: see D109. POSIX: "Any following arguments should be treated as operands" | POSIX XBD 12.2 Guideline 10, https://pubs.opengroup.org/onlinepubs/9799919799/basedefs/V1_chap12.html | PARTLY (true for kubectl exec/run and similar; as a general rule it CONTRADICTS the POSIX convention that words after -- are operands. The guard "first word must not start with -" is our own) |
| D111 | 1301-1307 | unknown program given a shell with -c (`tool bash -lc '...'`): inline code read | none | no official source (our design: the program is unknown) | NOT FOUND |
| D112 | (none) | kubectl cp SRC DEST: copies to and from a container | "Copy files and directories to and from containers." | kubectl reference, kubectl cp | manual has it, code does not |
| D113 | (none) | kubectl apply -f FILE: FILE read | "The files, directories or URLs that contain the configurations to apply." | kubectl reference, kubectl apply, -f/--filename | manual has it, code does not |
| D114 | 808-822 | a command handed to a container or machine is read for hosts only; its files are not drawn | none | design choice, not a manual claim | NOT FOUND (no manual says it; it is our scope decision) |

### A10. Generic argument reading (applies to every program above)

| ID | line | rule | quote | source | verdict |
|---|---|---|---|---|---|
| D115 | 630-631 | `--` ends the options; later words are operands | "Any following arguments should be treated as operands" | POSIX XBD 12.2, Guideline 10 | SUPPORTED |
| D116 | 647-652 | short flags grouped (`-rn`); the last one may take a value | "One or more options without option-arguments, followed by at most one option that takes an option-argument" | POSIX XBD 12.2, Guideline 5 | SUPPORTED |
| D117 | 642-646 | `-Xvalue` (value attached to a short option) | POSIX Guideline 6 says each option and option-argument should be separate; the attached form is allowed by "12.1 item (2)" which I did not open | POSIX XBD 12.1/12.2 | PARTLY (attached form not confirmed from the text opened) |
| D118 | 574, 943 | `-` as an operand is standard input/output and is not drawn | "the '-' operand should be used to mean only standard input" | POSIX XBD 12.2, Guideline 13 | PARTLY (true for cat, sort, diff ... where the page says so; false for tee, cp, mv, ln: see D41, D45) |

## B. Documented options that change which files are read or written and that the code does NOT handle ("manual has it, code does not")

Listed once each (the A-table rows give the source):
- grep -r with no operand reads the working directory (D06); grep -R, --include (names only); grep --exclude-from handled.
- sed script commands `w FILE`, `r FILE`, `R`, `W` and the `s///w FILE` flag: "Write the pattern space to filename." / "Queue the contents of filename to be read and inserted into the output stream." (GNU sed manual, "Less Frequently-Used Commands"); POSIX sed OUTPUT FILES "formats are dependent on the editing commands". Code never reads the script text for file names.
- sed -s (separate files) and sed -n have no file effect.
- awk program text: output redirection `print > "file"`, `getline < "file"`, `system()` (POSIX awk, OUTPUT FILES "depends on the awk program"): script text never read for files.
- find -exec/-ok command, -delete, -fprint/-fprintf/-fprint0/-fls (write), -newer/-newerXY/-samefile (read), -files0-from FILE (read), no starting point (D32-D34).
- cp, mv, ln, install: ln with one operand; install -d; the source of mv removed (D43, D47, D49).
- touch -r FILE, truncate -r FILE, chmod/chown --reference=FILE read (D56, D57, D90).
- tar: member operands, -C effect, old-style archive, --files-from long form, -g/--listed-incremental FILE (read and write), -K/--starting-file (D60-D63).
- uniq: output operand (D80). sort -T DIR and --compress-program (runs a program), --files0-from (read): GNU coreutils, "sort invocation" (texi 4810). wc, du --files0-from FILE (read).
- diff -X FILE (read), file -m FILE / -M FILE (read), less -o FILE (write) / -k keyfile (D78, D82), more -t tagstring.
- dd if= and of=, mkdir, chmod, chown, test -f/-r etc. (D87-D91).
- zip and unzip: archive versus members (no rule, source not opened).
- docker: --env-file, build -f/PATH, cp, run -v, compose -f / --env-file, `docker container exec` long form, TLS key options; podman --cidfile FILE (read) and --latest; kubectl cp, kubectl apply -f, kubectl run/debug `-- COMMAND` (D100-D113).

## C. Read-only utilities list (step1: `kavach/data/read_only_utilities.json`, `kavach/readonly.py`)

Method: for each of the 36 entries I checked that the file records a source name, a link and a "support" sentence; then I compared the sentence with the saved page (POSIX copies; GNU pages from `twin-sources/docs`), then compared the POSIX "OUTPUT FILES" section, and judged whether the page states what the project needs: "writes no file".

Overall finding: every one of the 36 entries records a source, a link and a sentence (source field present: 36 of 36). 29 POSIX sentences are present on the saved page word for word (the page markup only adds `<newline>` and spaces); the rest (wc, diff, cut, comm, basename, dirname, realpath, df, cd, echo) differ only by that markup, and the GNU ones (stat, sha256sum, md5sum) and ripgrep match the saved copies. So no sentence is invented. The weaker point: no page uses the words "read-only". What the POSIX pages give is the OUTPUT FILES section ("None.") plus the description. The OUTPUT FILES section is the real support for "writes no file"; the recorded `support` sentence alone mostly describes what the program does (it does not say it writes no file). The file's `output_files` field records "None." for 31 entries (matches the page); for sort and uniq it records the exceptions (matches the page).

| utility | source recorded | sentence matches page | does the page state "writes no file"? | verdict |
|---|---|---|---|---|
| cat, head, tail, grep, wc, ls, cmp, od, strings, cut, nl, comm, fold, tr, cksum, readlink, du, df, id, uname, pwd, diff | POSIX.1-2024 page, link given | yes | OUTPUT FILES: "None." | SUPPORTED (writes no file); "read-only" is our summary of this |
| file | POSIX file | yes | OUTPUT FILES: "None." in POSIX | PARTLY: the file(1) program in use (file 5.48 man page, man.archlinux.org/man/file.1.en) has `-C, --compile` "Write a magic.mgc output file"; the list has no guard for -C |
| echo, printf, test | POSIX pages | yes | OUTPUT FILES: "None." (echo, printf write standard output) | SUPPORTED |
| basename, dirname, realpath | POSIX pages | yes | OUTPUT FILES: "None." | SUPPORTED (the sentence says how the operand is treated, not that nothing is written) |
| cd | POSIX cd | yes | OUTPUT FILES: "None." | PARTLY: the page says it changes the working directory of the shell. No file is written, but it is not "only reads and prints"; its effect is on shell state |
| pwd, id, uname | POSIX pages | yes | OUTPUT FILES: "None." | SUPPORTED |
| sort | POSIX sort | yes | page: "If the -o option is in effect, the sorted input shall be written to the file output." | SUPPORTED with guard -o/--output. Weak points in the code: `sort -uo out f` (o bundled after another letter) is not caught by `_reads_only` (readonly.py line 38); GNU `--compress-program=PROG` runs a program (coreutils.texi 4810) and is not guarded |
| uniq | POSIX uniq | yes | operand `output_file` written | SUPPORTED with guard (more than 1 operand) |
| stat | GNU coreutils stat | yes ("stat displays information about the specified file(s).") | the page does not say no file is written; it describes display only | PARTLY (display-only is the plain reading; no explicit "writes no file") |
| sha256sum, md5sum | GNU coreutils | yes (page text has extra spaces from markup) | the page says they compute checksums; `--check` reads a list file; nothing about writing | PARTLY (same as stat) |
| rg | ripgrep GUIDE.md | yes ("ripgrep will never modify your files") | yes: "will never modify your files" (but this covers the files searched, not logs) | SUPPORTED with guards `--pre`, `--pre-glob`, `--hostname-bin` (each runs a program: defs.rs text "Run a program to get this system's hostname"; `--pre` text "ripgrep will unconditionally spawn a process for every file"). `-z/--search-zip` also spawns decompressors from PATH (defs.rs); not guarded |

Not listed on purpose (matches the file): more, date, find, sed, awk, tee, less, egrep, fgrep. Agreement: find, sed, awk, tee, date, more are unlisted correctly (see rows D21, D29-D34, D40, D86 above). egrep and fgrep: POSIX has pages (saved copies exist); they are the same as grep -E / -F, but the list marks them UNVERIFIED; the saved egrep.html and fgrep.html could be used to list them.

## D. Rules that most need the owner's attention

1. D36 fd: first operand is the pattern, but the code draws it as a searched path.
2. D80 uniq: the second operand is the output file (written), drawn as a read.
3. D81 stat -f / -t and D39 ls --color: the code swallows the next operand as a value; GNU says these do not take one.
4. D15, D17, D18 ag -g, ack -f, ack -g: the first path is dropped as if it were the pattern.
5. D41, D45 tee - and cp - : POSIX and GNU say `-` is a file named -, the code never draws it.
6. D49 install -d, D54 shred (not removed unless -u), D96 xargs -a is dead code.
7. D110 the generic `--` hand-on: right for kubectl exec, but as a general rule it goes against POSIX Guideline 10.
8. Missing programs (manual has it, code does not): dd, mkdir, chmod, chown, zip, unzip, test, docker run/build/cp/pull/push, kubectl cp/apply, sed w/r commands, find -exec/-delete/-fprint, tar members and old style.
9. Read-only list: file -C writes a file with no guard; sort bundled -o and --compress-program; cd changes shell state.
