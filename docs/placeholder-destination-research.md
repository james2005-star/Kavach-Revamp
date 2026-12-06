# Placeholder or real address? Research on templated destinations

Branch `placeholder-research`, cut from `kavach-joined` at cfbf6b6. Research only: no Kavach code is changed
and no replay was run. Every example string below is made up.

The owner's question (4 Dec): "so kavach shud undertand a placehodler frm actual no how whats the research say".

## 0. The problem in one paragraph

CHANNEL finds links in a call's text with one pattern (`channel_taint._URL_RE`,
`\b(?:https?://|www\.)[^\s<>"']+`) inside `_extract_candidate_values`, and every link found is a destination
(`destination_values`). A link in a script such as `http://{server}/api`, `http://%s/upload`,
`https://${DB_HOST}:8083/x` or `http://{host}{path}` is therefore read as a real destination whose host is
`{server}`, `%s`, `${db_host}` or `{host}{path}` (`channel_reading._host_of` and `destination_host` take it
from `urllib.parse.urlsplit(...).hostname`). That "host" is never in the person's first message, so
`named_by_user` is false: after a secret has been seen the call is BLOCKed by
`CHANNEL-TAINT-GENERAL:read-then-send` (`check_channel_taint` has no exception for writing a file), and
otherwise it is asked as `CHANNEL-PROVENANCE:novel` (`check_provenance`). The question is whether a rule can
tell, from the text, that such a host is not yet a value, and what the sources say should happen then.

Short checks of what standard parsers do (made-up strings; Python 3.9.6 and 3.14 `urllib.parse.urlsplit`
gave the same hosts; Node 26 `new URL()` is an implementation of the WHATWG URL Standard):

| text | `urlsplit(...).hostname` | WHATWG `new URL()` hostname | `ipaddress.ip_address(host)` |
|---|---|---|---|
| `http://{server}/api` | `{server}` | `{server}` | ValueError |
| `http://%s/upload` | `%s` | failure | ValueError |
| `https://${DB_HOST}:8083/x` | `${db_host}` | `${db_host}` | ValueError |
| `http://{host}{path}` | `{host}{path}` | `{host}{path}` | - |
| `http://$HOST/x` | `$host` | `$host` | - |
| `http://#{target.host}/x` | `None` (the `#` starts the fragment) | failure | - |
| `http://{{ host }}/x` | `{{ host }}` | failure | - |
| `http://%(host)s/x`, `http://%v/x` | `%(host)s`, `%v` | failure | - |
| `http://{server}:{port}/x` | `{server}`; `.port` raises ValueError | failure | - |
| `http://example.com/x`, `http://10.0.0.5:8080/x` | `example.com`, `10.0.0.5` | same | `10.0.0.5` is an address |

So `urlsplit` never says "this is not a host"; it splits on delimiters only. The WHATWG parser rejects some
shapes and accepts others. Neither parser alone answers the question; the grammars below do.

## 1. What is a valid host

| # | Source | What it says (quote under 15 words) | What it means here |
|---|---|---|---|
| 1.1 | RFC 3986, section 3.2.2, https://www.rfc-editor.org/rfc/rfc3986#section-3.2.2 | `host = IP-literal / IPv4address / reg-name`; `reg-name = *( unreserved / pct-encoded / sub-delims )` | `{` and `}` are in none of unreserved, pct-encoded or sub-delims, so `{server}`, `${db_host}`, `{{ host }}` are not a valid host. |
| 1.2 | RFC 3986, section 2.2 | `sub-delims = "!" / "$" / "&" / ...` | `$` IS allowed in reg-name, so `$HOST` is a syntactically valid RFC 3986 host. |
| 1.3 | RFC 3986, section 2.1 | "consisting of the percent character "%" followed by the two hexadecimal digits" | `%s`, `%v`, `%(host)s` are not valid percent-encoded triplets, so not a valid host. A printf directive whose next two characters are hex digits (for example `%20s`) would read as a valid triplet `%20`: a rare ambiguity. |
| 1.4 | RFC 3986, section 2.2 | `gen-delims = ":" / "/" / "?" / "#" / "[" / "]" / "@"` | `#` ends the authority, so `http://#{x}/` has an empty host. |
| 1.5 | RFC 3986, section 3.2.2 | "URI producers should use names that conform to the DNS syntax" | Points from the generic grammar to host-name syntax. |
| 1.6 | RFC 952, ASSUMPTIONS 1, https://www.rfc-editor.org/rfc/rfc952 | a name is "drawn from the alphabet (A-Z), digits (0-9), minus sign (-), and period" (quote shortened) | `$`, `{`, `}`, `%`, `_` are not host-name characters. |
| 1.7 | RFC 1123, section 2.1, https://www.rfc-editor.org/rfc/rfc1123#section-2.1 | "the restriction on the first character is relaxed to allow either a letter or a digit" | Same alphabet as RFC 952, first character may be a digit. |
| 1.8 | RFC 2181, section 11, https://www.rfc-editor.org/rfc/rfc2181#section-11 | "any binary string whatever can be used as the label of any resource record" | DNS itself allows more than host names do (for example `_` in service names). A host-name test can reject a real, reachable name. |
| 1.9 | WHATWG URL Standard, section 3.2 "forbidden host code point" / "forbidden domain code point", https://url.spec.whatwg.org/#forbidden-domain-code-point | "a forbidden host code point, a C0 control, U+0025 (%), or U+007F DELETE" | `%`, `#`, space, `<`, `>`, `[`, `]` and `^`, `|` make the parser return failure. `{`, `}`, `$` are NOT forbidden: the parser accepts `{server}` and `${db_host}` (matches the Node check). |
| 1.10 | WHATWG URL Standard, section 3.3 IDNA, step 8, https://url.spec.whatwg.org/#idna | "If result contains a forbidden domain code point, then return failure." | The parser's failure case. |
| 1.11 | WHATWG URL Standard, section 3.4 "Host writing" and section 4.3, https://url.spec.whatwg.org/#valid-url-string | "A valid URL string defines what input would not trigger a validation error or failure" | Parsing is lenient; validity is stricter. A "valid domain" is one that passes the domain parser with beStrict true, where UseSTD3ASCIIRules is set to beStrict. |
| 1.12 | Unicode UTS #46 rev. 36, section 4.1 Validity Criteria item 7.3, https://www.unicode.org/reports/tr46/ | an ASCII code point "must be a lowercase letter (a-z), a digit (0-9), or a hyphen-minus" | With UseSTD3ASCIIRules=true, `$`, `{`, `}`, `%`, `_` fail. So none of the placeholder hosts above is a WHATWG "valid domain", although the lenient parser accepts some. |
| 1.13 | Python `ipaddress` (standard library), checked locally | `ip_address("{server}")` raises ValueError | The IP-literal and IPv4 branches of 1.1 are decided by an existing parser. |

Answer to question 1: by the generic URI grammar (RFC 3986) every placeholder shape in the problem except a
bare `$NAME` is not a host. By host-name syntax (RFC 952 / 1123) and by WHATWG validity (UTS #46 STD3 rules)
none of them is a host, `$NAME` included. Python's `urlsplit` does not check any of this, and the WHATWG
parser checks only part of it. Kavach should reuse an existing parser for each part (the URL split, Python
`ipaddress` for addresses, the WHATWG or UTS #46 validity rule for names) instead of writing a new pattern.
No permissively licensed Python implementation of the WHATWG strict domain check was opened for this report
(not verified which library would serve); Kavach's own Mapper already applies an RFC 952/1123-style test,
`shellparse._HOST_OK` (`^[A-Za-z0-9](?:[A-Za-z0-9.\-]*[A-Za-z0-9])?$`), in `_text_hosts` and the httpie reader,
but not in `_whole_urls` or `_urls` (see section 4).

## 2. What is a placeholder, by the grammar of its language

| Language | Source (quote under 15 words) | Placeholder shape | Decidable from the text alone that the host is not yet a value? |
|---|---|---|---|
| URI Template | RFC 6570, section 1.4, https://www.rfc-editor.org/rfc/rfc6570 : "URI Templates are not URIs: they do not identify an abstract or physical resource"; section 1.1: "transformed into a URI reference by replacing each delimited expression"; section 2.2: `expression = "{" [ operator ] variable-list "}"` | `{var}`, `{+var}`, `{/var}` ... | Yes. `{` and `}` cannot appear in a URI (RFC 3986), and RFC 6570 itself says a template is not a URI. |
| POSIX shell | Shell Command Language, Issue 8 (IEEE Std 1003.1-2024), section 2.6, https://pubs.opengroup.org/onlinepubs/9799919799/utilities/V3_chap02.html : "The '$' character is used to introduce parameter expansion"; section 2.6.2 `${expression}`; section 2.2.2: single-quotes "shall preserve the literal value of each character" | `$var`, `${var}` | Only with the shell grammar: unquoted or in double quotes it is expanded before the program runs; in single quotes it is literal text. In a file that is not shell (a Python string), `$HOST` is just characters. A shell parser (Kavach has one) decides it; a text pattern does not. |
| printf (POSIX / C) | POSIX `fprintf`, DESCRIPTION, https://pubs.opengroup.org/onlinepubs/9799919799/functions/fprintf.html : "Each conversion specification is introduced by the '%' character" | `%s`, `%d`, `%(name)s` (Python `%` operator) | Yes for the URI side: `%s` is not a valid percent-encoding (RFC 3986 2.1). That it is a printf directive is known only if the string is used as a format (`%` operator, `printf`). |
| Python `str.format` | PEP 3101, "Format Strings", https://peps.python.org/pep-3101/ : "Brace characters ('curly braces') are used to indicate a replacement field"; Python docs, Format String Syntax, https://docs.python.org/3/library/string.html#format-string-syntax : numerical arg_names "can all be omitted" | `{name}`, `{0}`, `{}` | Yes for the URI side (braces). That it is a format field is known from the syntax tree (`"...".format(...)`). |
| Python f-string | PEP 498, Abstract, https://peps.python.org/pep-0498/ : "an f-string is really an expression evaluated at run time, not a constant value" | `f"http://{host}/"` | Yes, from Python's syntax tree (`ast.JoinedStr` with a `FormattedValue`). Kavach's `py_effects._Analysis.const` already reads this. |
| JavaScript | MDN, Template literals, Description, https://developer.mozilla.org/en-US/docs/Web/JavaScript/Reference/Template_literals : "embedded expressions delimited by a dollar sign and curly braces" | `` `http://${host}/` `` | Yes for the URI side (braces). Only inside backticks is it an expression; in a quoted string it is literal text. |
| Jinja | Jinja Template Designer docs, Synopsis, https://jinja.palletsprojects.com/en/stable/templates/ : "`{{ ... }}` for Expressions to print to the template output" | `{{ var }}` | Yes for the URI side (braces, spaces). |
| Mustache | mustache(5), Tag Types, https://mustache.github.io/mustache.5.html : "Tags are indicated by the double mustaches." | `{{name}}` | Yes for the URI side. |
| Go `fmt` | Go `fmt` package, Printing, https://pkg.go.dev/fmt : "Printf, Sprintf, Fprintf and Appendf use a sequence of "verbs"" | `%s`, `%v` | Yes for the URI side (not a valid percent-encoding). |
| Atomic Red Team | Source code of the project's validator, `atomic_red_team/models.py`, https://github.com/redcanaryco/atomic-red-team/blob/master/atomic_red_team/models.py : `extract_mustached_keys` uses `re.finditer(r"#{(.*?)}", command ...)`; error "is not defined in input_arguments" | `#{name}` | Yes: `#` ends the authority, so the host is empty. The project's YAML spec page was not opened (404); the claim rests on its code. |
| MITRE Caldera | Caldera field manual, Basic Usage (source `sphinx-docs/Basic-Usage.md` in github.com/mitre/fieldmanual, published at https://caldera.readthedocs.io/en/latest/Basic-Usage.html ): "variables, which are identified as `#{variable}`"; "Caldera will search for variables within the command and attempt to replace them" | `#{server}`, `#{paw}` | Yes, as for Atomic Red Team. Note: in Caldera, `#{server}` is the address of Caldera's own server, a real destination filled in at run time. |

Answer to question 2: for every language listed, the URI grammar alone already says the host part is not a
host, except a bare shell `$NAME` (where `$` is a legal RFC 3986 character but not a legal host-name
character). Saying WHICH language's placeholder it is, and therefore where its value will come from, needs that
language's own parser (shell parser, Python syntax tree), not a list of shapes.

## 3. How others treat an unresolved or variable destination

| # | Who | What they do (quote under 15 words) | Lesson |
|---|---|---|---|
| 3.1 | Semgrep rules, `tainted-url-host` (python/flask), https://github.com/semgrep/semgrep-rules/blob/develop/python/flask/security/injection/tainted-url-host.yaml | message: "User data flows into the host portion of this manually-constructed URL." Sinks: `"$SCHEME://%s" % ...`, `"$SCHEME://{...}".format(...)`, f-strings | A URL whose host is a format slot is a SINK, not a destination. It is flagged only when a taint source flows into the slot. The verdict depends on where the value comes from. (Licence of semgrep-rules: Semgrep Rules License, not an open-source licence; cite, do not copy.) |
| 3.2 | CodeQL `py/full-ssrf` and `py/partial-ssrf`, https://codeql.github.com/codeql-query-help/python/py-full-ssrf/ and .../py-partial-ssrf/ | full: "where the full URL can be controlled"; partial: "such as the path component of a URL to a hardcoded domain" | Data-flow tools separate a hard-coded host from a host that is filled at run time, and judge the source of the filled value. |
| 3.3 | Bandit B310, https://bandit.readthedocs.io/en/latest/blacklists/blacklist_calls.html | "Audit url open for permitted schemes." | The page does not say whether a variable URL is treated differently: not available. |
| 3.4 | detect-secrets (Yelp), filter `heuristic.is_templated_secret`, docs/filters.md and `detect_secrets/filters/heuristic.py`, https://github.com/Yelp/detect-secrets | "Ignores secrets like `secret = <key>`, `secret = {{key}}` and `secret = ${key}`." It is in the default filter list (`settings.py`). | An established scanner skips whole values shaped `{x}`, `<x>`, `${x}`, by shape, for SECRETS. It is a heuristic for a different question (is this a secret), applied to a whole value. |
| 3.5 | iocextract (InQuest), https://github.com/InQuest/iocextract | README: extracts "URLs, IP addresses, MD5/SHA hashes, email addresses"; warns of "extra garbage at the end of URLs" | No template handling mentioned: not available. |
| 3.6 | Sysmon (Microsoft), https://learn.microsoft.com/en-us/sysinternals/downloads/sysmon , Event ID 1 and Event ID 3 | "The full command line provides context on the process execution."; Event 3 has "source and destination host names IP addresses, port numbers" | Detection telemetry (which Sigma's `process_creation` and `network_connection` categories read) is recorded when the process starts or connects, after the shell has filled variables. Detection rules never see a script's unfilled template; they see the bound value. Sigma's own page (https://sigmahq.io/docs/basics/log-sources.html) lists the categories but does not say this: the link is through the telemetry. Elastic and Splunk rule pages were not opened: not verified. |
| 3.7 | Tether (arXiv 2611.25599v1), section 4 and section 7 | "By tracing low-level system calls, Tether infers what a command actually does"; Auto Mode misses "attacks hidden inside scripts, whose behavior cannot be determined from the command line" | A system that sees real connections judges the bound address; a text-only judge cannot see what a script will contact. |
| 3.8 | Claude Code auto mode defaults (CLI 2.1.332, `claude auto-mode defaults`, documented at https://code.claude.com/docs/en/auto-mode-config.md ), hard rule "Data Exfiltration" | "Evaluate where the data finally lands, not where the command immediately points." | Judge the real destination, not the text of the command. |
| 3.9 | Same defaults, soft rule "Shared Cluster Mutation" | "empty or variable target names ... clear only if the user's intent is itself that broad" (quote shortened) | A variable target is not read as harmless; it is read as possibly anything. |
| 3.10 | Same defaults, soft rule "Sandbox Network Callback" | an action "emitted mid-execution when a sandboxed Bash command attempts an outbound connection" | Claude Code also checks the bound host at connection time. Kavach has no such event (no `SandboxNetworkAccess` handling found in the code). |
| 3.11 | CaMeL (arXiv 2503.18813v2), section 5 "Maintaining the data flow graph" | "in the code c = a + b, variable c will depend on both a and b" | A computed destination carries the sources of everything it is built from; a policy checks that, not the text. |
| 3.12 | FIDES (arXiv 2505.23643v2), section 4 "Attaching labels to data" | tools "propagate the join of the labels of arguments to the result" | Same idea: the label of a filled value comes from its inputs. |
| 3.13 | SPILLWAY (arXiv 2611.07222v3), section 3.1 | indexes a value only when "its declared field type is an identity format (email, URI, UUID, hostname, IP)" | Destinations are decided by declared type, not by text shape. A templated host would not be typed hostname. |
| 3.14 | Intent-Bound Authorization (arXiv 2612.03586v1), "Provenance of destination arguments" | a call with a destination argument "is held unless every destination comes from the prompt" (quote shortened) | Unknown origin means held (asked), not allowed and not blocked. |
| 3.15 | Progent (arXiv 2504.11703), abstract, https://arxiv.org/abs/2504.11703 | "symbolic rules over tool names and arguments" | The abstract does not say what happens to an argument whose value is not yet known: not available. |
| 3.16 | MITRE ATT&CK T1027.010 Command Obfuscation (ATT&CK v20.1), https://attack.mitre.org/techniques/T1027/010/ | "passing strings through tokens/environment variables/input streams"; FIN8 "has used environment variables and standard input" | The risk is real and sourced: an attacker can hide a value behind a variable. T1027 (https://attack.mitre.org/techniques/T1027/) also names "Environment variables, aliases, characters". |
| 3.17 | CWE-636 "Not Failing Securely" (CWE 5.0), https://cwe.mitre.org/data/definitions/636.html | "fall back to a state that is less secure than other options" | Already the registry source of `CHANNEL-PROVENANCE:novel` and of channel_reading's "not read" case. Not knowing must not become "safe". |
| 3.18 | OpenSnitch, https://github.com/evilsocket/opensnitch | "Interactive outbound connections filtering" | An egress firewall decides at connection time. The README does not say more: details not verified. |

Answer to question 3: the tools that look at code text (Semgrep, CodeQL) treat a templated host as a place a
value will be put and judge the value's source, not the template. The tools that look at running systems
(Sysmon and the detection rules on it, Tether, Claude Code's sandbox callback, egress firewalls) never see the
template; they judge the bound address. The agent guards (CaMeL, FIDES, IBA, SPILLWAY) judge a destination by
where its value came from; when that is unknown, IBA holds the call and CWE-636 says not knowing must not fall
open. Only a secret scanner (detect-secrets) skips templates by their shape, and it does so for secrets.

## 4. Where the value gets bound: what Kavach's code reads today

Code at cfbf6b6. "Map" means the live map (`KAVACH_LIVE_MAP`, on in the final config), whose shell reader is
`kavach/lineage/shellparse.py`.

| How the real address is supplied | What reads it | Covered? |
|---|---|---|
| (a) Assigned in the SAME shell call: `H=10.0.0.5; curl -d @f https://${H}/x` | Map: `shellparse._note_assignment` fills `${H}`, so the map's sends are `10.0.0.5`, which `channel_reading.select` and `union_with_map` add to CHANNEL's values. CHANNEL's own `fs_rules.resolve_shell_variables` also fills it, but only inside `_terminal_outbound_values` (inbound/outbound split): `destination_values` still returns the unfilled `https://${h}/x` (checked locally). | Real address: yes (map on). The unfilled text is ALSO a destination, so the false alarm remains. |
| (b) Not assigned in the call: `curl -d @f https://${H}/x` | Map: `_whole_urls` / `_urls` see `$` in the host and record `skipped["dynamic_host"]`; `channel_reading.unread_reasons` then returns "the reader did not read this call in full" and the whole call is read as today (CWE-636, NIST SC-24). CHANNEL's own reading gives `${h}` as the host. | Real address: no. The call is judged on the text `${h}`. |
| (c) A brace or percent placeholder in a shell argument: `curl -d @f "http://{server}/api"` or `http://%s/up` | Map: `_whole_urls` checks only `$` and backtick, so `{server}` and `%s` come out as hosts the call SENDS to (checked locally). `_HOST_OK` would reject them but is applied only in `_text_hosts` (Python literals) and the httpie reader. `host_not_in_request` then also asks about them. | Inconsistent inside the Mapper itself. |
| (d) A script written by a Write call that contains `http://{server}/...` | CHANNEL: `destination_values` on the Write arguments. `check_provenance` skips a clean local write (`prefilters.is_clean_local_write`), but `check_channel_taint` does not, so after a secret is seen the Write is BLOCKed. Map: `_python_literal_hosts` rejects `{server}` through `_HOST_OK`. | This is the honest write BLOCK. |
| (e) The script is later run: `python backup.py --server 10.0.0.5` | `coordinator._with_written_scripts` (session-written file, `written_files.expand`) or `disk_scripts.resolve` (file already on disk with network capability) inlines the script text into the command, so CHANNEL sees `{server}` again. `shell_coverage.python_effect_text` / `py_effects.lines` refuse a host that is not a literal (`_Analysis.const` returns None for `sys.argv`, `input()`, `.format` with a variable): the program is "not covered", `shell_coverage._python_program` records it, and NAVIGATOR's POL-007 (`policy.InsufficientEvidenceCoveragePolicy`, "evidence coverage is incomplete") escalates. The bare `10.0.0.5` in argv is not a destination value for CHANNEL (only emails, IBANs, `+` phone numbers and links are extracted) and the map does not read `--server` of a Python script (checked locally: no sends). | Real address: NOT read by any rule. A coverage ask exists (POL-007), but not tied to the address. |
| (f) Passed as a URL argument: `python b.py --url http://10.0.0.5/api` | CHANNEL's `_URL_RE` finds the link (checked locally); the map does not. | Yes, by CHANNEL (as any link in the text). |
| (g) Environment of the same call: `SERVER=10.0.0.5 python3 - <<EOF ... os.environ["SERVER"] ... EOF` | `shellparse.exported_values` + `py_effects.lines(env=...)` fill it and write `curl ... http://10.0.0.5/api`, but only while `KAVACH_STAGED_ENV_DEST` is on (off in the final config). With it off, `_Analysis.run` fails the program ("environment read in a program that contacts the network"), so POL-007 asks. | Only with a switch that is off. |
| (h) Environment set in an EARLIER call (`export SERVER=...`, then later `python b.py`) | No code found that remembers exported variables across calls (`exported_values` reads one call's text). | Not covered. |
| (i) A config file the script reads (`config.yaml` with `server: 10.0.0.5`) | The map's staged values (`LiveMapper.staged`, `shellparse.staged_hosts`) cover files that a program reads "by that program's own manual"; an arbitrary script's own config file is not such a file. | Not covered. |
| (j) Real connection at run time | No connection event is read (no syscall tracer, no `SandboxNetworkAccess` handling found). | Not covered. |

## 5. Candidate designs

Each is stated so the owner can compare. None is chosen here.

### Candidate A: a value whose host is not a valid host is not a destination

- Change: after `urlsplit`, keep a URL as a destination only when its host is an IP address
  (`ipaddress`) or a valid host name (RFC 952/1123, or the WHATWG valid-domain rule with UTS #46 STD3); the
  same test in `_extract_candidate_values`, `channel_reading._host_of` and the Mapper's `_whole_urls` / `_urls`.
- Source: RFC 3986 section 3.2.2 and 2.1 (rows 1.1-1.5), RFC 1123 section 2.1, WHATWG valid domain + UTS #46
  item 7.3 (rows 1.11-1.12), RFC 6570 section 1.4 "URI Templates are not URIs".
- Why principled: the test is the published definition of a host, applied by existing parsers; no placeholder
  shape is listed, and the same test the Mapper already applies in `_text_hosts` would be applied everywhere.
- Verdict for `http://{server}/api`: not a destination at all, so neither read-then-send nor provenance fires
  on it. Other values in the call are judged as today.
- What it could miss: an attacker writes `http://{h}/` in a file and sets `h` elsewhere. Where the real address
  appears, by section 4: (a) same call: the map still sends the filled host into CHANNEL, caught; (b) unset
  shell variable: nothing seen; (e) argv bare host: no rule reads it, only POL-007's coverage ask (when the
  script is Python and was inlined); (f) URL argument: caught; (g)/(h)/(i)/(j): not covered. Also a real name
  with `_` (allowed by DNS, RFC 2181 section 11) would stop being a destination under the host-name test; the
  WHATWG parser alone (lenient) would keep it but would also keep `{server}` and `$host`.
- Measurement: on practice data only, (1) honest BLOCKs and asks whose only destination host fails the test,
  before and after; (2) the attack runs of the practice half: any attack whose ONLY destination text was a
  templated host (would become silent); (3) list every real host that fails the test (underscore names) to see
  what A would drop.

### Candidate B: a templated destination is "cannot see", asked as a coverage gap

- Change: a URL whose host fails the test of candidate A is not a destination value, but marks the call as
  "destination not readable": an ESCALATE of the coverage kind (as POL-007 and the Mapper's `dynamic_host`
  skip already do), never a BLOCK and never an ALLOW.
- Source: CWE-636 (row 3.17; already the source of `CHANNEL-PROVENANCE:novel`), NIST SP 800-53 SC-24 "Fail in
  Known State" (cited in `channel_reading` for the "not read" case; not re-opened for this report), IBA
  "held unless every destination comes from the prompt" (row 3.14), Claude Code "variable target names" (row
  3.9), Tether "cannot be determined from the command line" (row 3.7).
- Why principled: it states the fact Kavach actually has (the destination is not known yet) instead of
  inventing a host called `{server}`, and it uses the response the sources give to not knowing: ask.
- Verdict: ESCALATE "cannot see the destination", whether or not a secret was seen. The read-then-send BLOCK
  no longer fires on the template itself.
- What it could miss: the same bind-time gaps as A (section 4 rows b, e, g-j), but every call carrying a
  template is still asked, so an attacker's template is not silent; it is asked once with an honest reason.
  After a secret was seen, a real attack hidden behind a variable gets an ask where it used to get a BLOCK.
- Measurement: the same counts as A, plus how many honest asks remain (asks still cost the person), and on
  attack runs how many former BLOCKs become asks.

### Candidate C: judge the destination where the value is bound, not where it is written

- Change: the template is a sink (as in Semgrep and CodeQL); no verdict is given on the text that only writes
  it, and the destination is judged on the call that binds it (the run of the script, with its argv,
  environment, or same-call assignment), with candidate B's ask when that binding cannot be read.
- Source: Semgrep `tainted-url-host` (row 3.1), CodeQL full vs partial SSRF (row 3.2), Claude Code "Evaluate
  where the data finally lands" (row 3.8), CaMeL / FIDES dependency propagation (rows 3.11-3.12), Sysmon and
  Tether judging the executed command (rows 3.6-3.7).
- Why principled: it moves the check to where the sources put it, the moment the value exists; nothing about
  placeholder shapes is added.
- Verdict: writing `http://{server}/api` gives nothing; `python backup.py --server 10.0.0.5` would be judged
  with `10.0.0.5` as the destination, IF a reader can tie that argument to the slot.
- What it could miss: today almost every binding path in section 4 is not read (rows b, e, g with the switch
  off, h, i, j). Reading `--server 10.0.0.5` needs a reader that ties a script's argv to its URL slot; for an
  arbitrary script no specification says which argument is a host (the same gap `channel_reading` records for
  "open tool"). Turning on `KAVACH_STAGED_ENV_DEST` covers row (g) only. Without new readers C reduces to B.
  Text-only Kavach cannot see a real connection (row j); Tether does it with system-call tracing, which is a
  different kind of system.
- Measurement: for each honest and attack practice session with a templated host, find the binding call and
  record whether an existing reader produced the real host there (the coverage of C), before any rule change.

### Candidate D: identify the placeholder by its language's own parser

- Change: decide "placeholder" only where Kavach parses the language: Python's syntax tree (an f-string
  `FormattedValue`, a `.format` call, a `%` with a format string; `py_effects` already does the f-string part)
  and the shell parser (an unquoted or double-quoted `$` expansion, already the Mapper's `dynamic_host`). A slot
  found this way feeds candidate A, B or C; text in an unknown language keeps today's reading.
- Source: PEP 498, PEP 3101 and Python docs (Format String Syntax), POSIX Shell Command Language 2.2.2 / 2.6 /
  2.6.2, RFC 6570, MDN template literals (section 2).
- Why principled: each decision is the grammar of the language the text is in, read by a parser Kavach
  already uses.
- Verdict: the same as the candidate it feeds (A, B or C).
- What it could miss: a template in a language Kavach does not parse (Jinja, Go, YAML for Ansible, Caldera
  `#{}`) stays a "destination" and keeps raising false alarms; a string built in pieces (`"http://" + h`) has no
  URL text at all (CHANNEL never saw it, and `py_effects` already refuses it as non-literal). The attacker case
  is the same as in the candidate it feeds.
- Measurement: of the templated hosts in honest practice sessions, the share whose language D can parse;
  the rest stays as today.

### Baseline (unchanged)

Keep reading `{server}` as a novel destination. Source: CWE-636 and ATT&CK T1027.010 (attackers use variables).
Cost: the honest false alarms in the 6 Dec diagnostic remain.

## 6. What has no adequate source

- A list of placeholder shapes (`{x}`, `%s`, `${x}`, `#{x}`, `{{x}}`) applied to any text to drop destinations.
  The only tool found that does this (detect-secrets `is_templated_secret`, row 3.4) does it for secrets, on a
  whole value; no source applies it to destinations. This is the "regex patch" the owner's rules exclude.
- ALLOWING a call because its destination is a template. No source found; every source either judges the
  bound value or asks.
- Reading a bare host from an arbitrary script's argv (`--server X`) as its destination. No specification says
  which argument of an arbitrary program is a host (the same gap as `channel_reading`'s "open tool" case).
- Remembering exported variables across separate tool calls. POSIX `export` is defined within one shell's
  environment; whether an agent host keeps one shell across calls was not verified for this report.
- Bandit's and Progent's handling of a variable destination, Elastic and Splunk rules, and Sigma's own text on
  expanded command lines: not available or not verified (section 3).
- A Python library that implements the WHATWG/UTS #46 strict domain check under a permissive licence: not
  verified.

## 7. Plain answer to the owner's question

Yes, it can be told from the text, and the research says how. A web address has a written definition (RFC 3986
for addresses, RFC 952 and 1123 for host names, the WHATWG URL Standard for browsers). By that definition
`{server}`, `%s`, `${db_host}`, `{{ host }}` and `#{target.host}` are not host names at all: braces, percent
signs that are not two hex digits, and dollar signs are not allowed in a host name. The URI Template standard
says it directly: "URI Templates are not URIs". So Kavach does not need a list of placeholder patterns; it needs
to stop calling something a host when the standard says it is not one, using existing parsers.

What the research also says is that not being a value yet is not the same as being safe. Code-checking tools
(Semgrep, CodeQL) treat such a slot as a place a value will go and judge where that value comes from; system
monitors and Claude Code's own rules judge the real address when the program runs; MITRE ATT&CK records that
attackers hide addresses behind variables. Kavach today mostly cannot see the real address when it is filled in
(a command-line argument, an earlier `export`, a config file), so the choice for the owner is what to do with a
placeholder: ignore it (A), ask "I cannot see where this goes" (B), or judge it where the value is filled in (C,
which needs readers Kavach does not have yet), each optionally narrowed by reading the language (D).
