# Audit sources D: downloaders and HTTP clients (curl, wget, HTTPie, aria2c, fetch)

Summary (6 lines)
1. 41 rules found in the code for this group: curl 20, wget 12, HTTPie 6, the agent "fetch" tool 1, generic option-parsing conventions 2.
2. Verdicts: SUPPORTED 21, PARTLY 14, NOT FOUND 4, CONTRADICTED 2.
3. Most needing attention: HTTPie reuses curl's "sending" option list, but in HTTPie `-d` means download, `-F` is (to our reading) follow, and `--json` only sets a header (rules H4); and HTTPie `name=value` items make a POST body yet are counted as "fetched only" (H5).
4. Direction rule "no sending option means fetched only" (C17, W10) is our own reading: headers, cookies, credentials and URL query strings also send local data to the host.
5. Manual has it, code does not (section B): curl `-O`, `--etag-save`, `--hsts`, `--alt-svc`, `--libcurl`, `--cert/--key`, `--proxy` host, `--next`, scheme-less URLs; wget plain `wget URL` file write, `--save-cookies`, `-i` file URLs, `-r`; all HTTPie file options; aria2c entirely.
6. Method of checking: pages opened with the page-fetch tool (a summariser, so quotes need an eye-check against the page before publication). Official pages only. Where a sentence was not obtained I wrote "quote not obtained"; nothing was invented. No code run, nothing committed.

Code read (read only): worktree /Users/ishani/Desktop/Kavach-Revamp-mapper (branch mapper-additions), kavach/lineage/shellparse.py (all the rules; shellread.py has no program-specific rule, it only splits words), kavach/lineage/agentmap.py (direction field), kavach/lineage/adapters.py:161 (fetch tool name). Tests that exercise these rules: tests/test_agentmap.py:226-239, 569, 627, 788-829, 874-899; tests/test_map_additions.py:79-97. No test mentions httpie, http, xh, aria2c.

Sources: curl = https://curl.se/docs/manpage.html (anchors #--output etc.); wget = https://www.gnu.org/software/wget/manual/wget.html (Wget 1.25.0 manual); HTTPie = https://httpie.io/docs/cli; aria2 = https://aria2.github.io/manual/en/html/aria2c.html (1.37.0); RFC 9110 = https://www.rfc-editor.org/rfc/rfc9110.html

## A. Rules in the code

Line numbers are in shellparse.py. "VALUE_OPTS" = options that take the next word (472-485); "READ/WRITE" = FILE_READ_OPTS / FILE_WRITE_OPTS (546-552), applied at 1073-1078; network block = 1081-1100.

### curl

| ID | File:line | Rule | Official sentence (quoted) | URL / section | Verdict |
|---|---|---|---|---|---|
| C1 | 550, 1077 | `-o` / `--output` value is a file written | "Write output to the given file instead of stdout." | curl manpage #--output | SUPPORTED |
| C2 | 550 | `-D` / `--dump-header` value is a file written | "Write the received protocol headers to the specified file." | curl manpage #-D | SUPPORTED |
| C3 | 550 | `-c` / `--cookie-jar` value is a file written | "Specify to which file you want curl to write all cookies" | curl manpage #-c | SUPPORTED |
| C4 | 550-551 | `--trace` and `--trace-ascii` values are files written | "Save a full trace dump of all incoming and outgoing data" ; "only shows the ASCII part of the dump" | curl manpage #--trace, #--trace-ascii | SUPPORTED |
| C5 | 551 | `--stderr` value is a file written | "Redirect all writes to stderr to the specified file instead." | curl manpage #--stderr | SUPPORTED |
| C6 | 546, 1082 | `-T` / `--upload-file` value is a file read, and the host is sent to | "Upload the specified local file to the remote URL." | curl manpage #--upload-file | SUPPORTED |
| C7 | 546 | `-K` / `--config` value is a file read | "Specify a text file to read curl arguments from." | curl manpage #-K | PARTLY: the file read is stated; our code does not read inside it, yet that file can hold URLs, `output`, `data` lines (see section B) |
| C8 | 1091-1093 | `-d` / `--data` with `@name` reads file `name` | "the rest should be a filename to read the data from" | curl manpage #-d | SUPPORTED |
| C9 | 1091 | `--data-raw` never reads a file | "without the special interpretation of the @ character" | curl manpage #--data-raw | SUPPORTED |
| C10 | 1091-1093 | `--data-binary`, `--data-urlencode`, `--data-ascii`, `--json` with leading `@` read a file | `--data-ascii`: "This option is an alias for --data." ; `--data-urlencode`: "with the exception that this performs URL-encoding" ; `--data-binary` and `--json` `@file` wording: quote not obtained | curl manpage #--data-ascii, #--data-urlencode | PARTLY: alias and urlencode shown; the `name@file` form of `--data-urlencode` (file after the name) is not handled by the code, which only checks a leading `@` |
| C11 | 1094-1096 | `-F` / `--form` value `name=@file` or `name=<file` reads that file | "prefix the filename with an @ sign" ; "prefix the filename with the symbol <" | curl manpage #-F | SUPPORTED |
| C12 | 1094 | `--form-string` never reads a file (not in the check) | "the value string for the named parameter is used literally" | curl manpage #--form-string | SUPPORTED |
| C13 | 1082-1087 | `-d` family, `--json`, `-T` make the request a SEND | "Send the specified data to a server." ; "Send the specified JSON data in a POST request to the HTTP server." ; "Upload the specified local file to the remote URL." | curl manpage #-d, #--json, #--upload-file | SUPPORTED |
| C14 | 1082-1083 | `-F` / `--form` / `--form-string` make the request a SEND | quote not obtained for the sentence that says a form is posted; only the file-prefix sentences (C11) were seen | curl manpage #-F | PARTLY: file upload by `@` shown; that `--form-string` alone (a literal value) is a send is our reading |
| C15 | 1085-1087 | `-X` / `--request` with POST, PUT, PATCH or DELETE makes the request a SEND | "Change the method to use when starting the transfer." ; RFC 9110 9.3.3 "requests that the target resource process the representation enclosed in the request." ; 9.3.4 "the enclosed representation in a PUT request is defined as replacing the state" ; 9.3.5 "content received in a DELETE request has no generally defined semantics" | curl #--request; RFC 9110 sections 9.3.3, 9.3.4, 9.3.5 | PARTLY: `-X` only names a method. POST and PUT carry content by definition; DELETE carries none by definition, so listing DELETE as a send is our own reading. PATCH is not in RFC 9110 (it is RFC 5789, not opened) |
| C16 | 1085-1087 | `-G` / `--get` is not handled: `-d` still means SEND | "to be used in an HTTP GET request instead of the POST request" | curl manpage #-G | PARTLY: with `-G` the data go into the URL of a GET; they still leave the machine, so SEND may still be right, but the manual describes it as a GET, so the owner should decide the label |
| C17 | 1098-1100 | with no sending option the request is "fetched, retrieval only" (fetched_known) | `-I`: "Fetch the headers only." ; `-b`: "pass the exact data to send to the HTTP server in the Cookie header" | curl #-I, #-b | PARTLY: the manual has no sentence "without a data option curl only retrieves". Headers (`-H`), cookies (`-b`), `-u` credentials, `--url-query` ("Add a piece of data, usually a name + value pair") and the URL itself can all send local content. Our own reading |
| C18 | 36, 872-897, 1097 | The URL operand is any positional word that contains `http://`, `https://`, `ftp://`, `ws://` or `wss://`; its host is the host contacted | "Specify a URL to fetch or send data to." (for `--url`) ; scheme-less: "curl guesses what protocol you want." | curl manpage #--url, URL section | PARTLY: operands are URLs (supported); but the manual allows URLs without a scheme and other schemes, which the code does not see (section B) |
| C19 | 1097 | `--url` value is a URL | "Specify a URL to fetch or send data to." | curl manpage #--url | SUPPORTED |
| C20 | 472-479 | the listed curl options take the NEXT word as their value | partial quotes only: `-x` "Use the specified proxy." ; `-K` "Specify a text file to read curl arguments from." ; `-w`, `-o`, `-X` entries seen but no sentence about the argument | curl manpage | PARTLY: per-option argument shapes were not checked option by option for the 50-odd listed options; not verified. Options that take a value and are missing from the table are in section B |

### wget

| ID | File:line | Rule | Official sentence (quoted) | URL / section | Verdict |
|---|---|---|---|---|---|
| W1 | 552, 1077 | `-O` / `--output-document` value is a file written | "all downloaded content will be written there." | Wget manual 2.5 Download Options | SUPPORTED |
| W2 | 574, 699 | `-O -` is not a file (the "-" is a standard-output marker) | "If '-' is used as file, documents will be printed to standard output." | Wget manual 2.5 Download Options | SUPPORTED |
| W3 | 552 | `-o` / `--output-file` value is a file written | "Log all messages to logfile." | Wget manual 2.4 Logging and Input File Options | SUPPORTED (the file is a log, not the download) |
| W4 | 552 | `-a` value is a file written | "only it appends to logfile instead of overwriting the old log file." | Wget manual 2.4 | SUPPORTED |
| W5 | 547 | `-i` / `--input-file` value is a file read | "If '-' is specified as file, URLs are read from the standard input." | Wget manual 2.4 | SUPPORTED (the URLs listed inside that file are not drawn as hosts; section B) |
| W6 | 547, 1082 | `--post-file` value is a file read, and the host is sent to | "'--post-file' sends the contents of file." | Wget manual 2.7 HTTP Options | SUPPORTED |
| W7 | 547, 1082 | `--body-file` value is a file read and sent | "'--body-data' sends string as data, whereas '--body-file' sends the contents of file." | Wget manual 2.7 (under --method) | SUPPORTED |
| W8 | 1082-1083 | `--post-data` and `--body-data` make the request a SEND | "Use POST as the method for all HTTP requests." (post-data) ; "'--body-data' sends string as data" | Wget manual 2.7 | SUPPORTED |
| W9 | 1085-1087 | `--method` with POST, PUT, PATCH, DELETE makes the request a SEND | "Wget will use whatever string is passed to it after '--method'." | Wget manual 2.7 | PARTLY: same as C15; the method name alone does not say content is sent. Our reading |
| W10 | 1098-1100 | wget with no sending option "only retrieves" | quote not obtained (the Introduction sentence describing wget as a download utility was not in the text I read) | Wget manual, Introduction | PARTLY: also `--header`, `--user`, `--password` ("Specify the username user and password password for both FTP and HTTP file retrieval.") and `--load-cookies` send local data to the host; our reading |
| W11 | 481-485 | listed wget options take the next word as a value | Seen with a value: `-O`, `-o`, `-a`, `-P` ("Set directory prefix to prefix."), `-i`, `-B`, `-e`, `--header`, `--user`, `--password`, `--method`, `--load-cookies`, `--save-cookies` | Wget manual 2.3-2.7 | PARTLY: the remaining listed options (`-U`, `-t`, `-T`, `-w`, `--referer`, `--tries`, `--timeout`, `--user-agent`) not checked; not verified |
| W12 | 36, 872-897 | the wget URL operand must carry a scheme to be seen | Manual 2.1 URL Format examples all have a scheme ("http://host[:port]/directory/file"); the fetch tool also reported a sentence "support is removed with version 1.22.0" whose subject I could not confirm | Wget manual 2.1 URL Format | PARTLY: not verified whether bare `wget example.org/x` is accepted by this wget version |

(wget `-P` is in VALUE_OPTS only, no write recorded; see section B.)

### HTTPie (http / https commands; also `xh`, `httpie` in the code)

| ID | File:line | Rule | Official sentence (quoted) | URL / section | Verdict |
|---|---|---|---|---|---|
| H1 | 1081 | `http` and `https` are the HTTPie programs | "The `http` & `https` commands allow for creating and sending arbitrary HTTP requests." | HTTPie docs, Introduction | SUPPORTED |
| H2 | 1081 | `xh` and `httpie` are handled as HTTPie | not in the HTTPie docs page: `xh` is not mentioned; `httpie` as a command name not shown on that page | HTTPie docs | NOT FOUND (xh is a separate tool; its own manual was not in my source list) |
| H3 | 1088-1089 | A first positional word POST, PUT or PATCH (the method) makes it a SEND | "The name of the HTTP method comes right before the URL argument:" ; "`POST` for requests with body" | HTTPie docs, HTTP method; Optional GET and POST | PARTLY: method position is stated; that the method alone means content is sent is our reading (same as C15). DELETE is not in this list although it is in the curl list: inconsistent |
| H4 | 1082-1087 | curl's send options are applied to HTTPie flags: `-d`, `--json`, `-F`, `--form` count as SEND | `-d`: HTTPie docs heading "--download, -d": "HTTPie features a download mode in which it acts similarly to `wget`." ; `--json`: "You can use `--json, -j` to explicitly set `Accept` to `application/json`" ; `--follow` seen ("follow the `Location` header"), its short form `-F` not confirmed in the text I read ; `--form`: "Often the only difference is in adding the `--form, -f` option" | HTTPie docs: Download mode, Explicit JSON, HTTP redirects, Forms | CONTRADICTED for `-d` (it means download, a fetch) and `--json` (a header setting, no body). `-F`: the manual quote seen is for `--follow`; short alias unconfirmed here, check on the page. `--form` PARTLY (changes body encoding only) |
| H5 | 1098-1100 | with no sending flag, an HTTPie request is "fetched, retrieval only" | "`POST` for requests with body" ; request item `field=value`: "Request data fields to be serialized as a JSON object (default)" ; redirected stdin: "The universal method for passing request data is through redirected" | HTTPie docs: Optional GET and POST; Request items; Redirected Input | CONTRADICTED when request items (`name=value`, `:=`, `@file`) or redirected stdin are present: HTTPie then sends a body (a POST) yet the code labels it fetched-only |
| H6 | 36, 872-897 | The HTTPie URL must carry a scheme to be seen | "The default scheme is `http://` and can be omitted from the argument:" ; "`:3000` would expand to `http://localhost:3000`." ; for `https`: "where the default scheme is `https://`" | HTTPie docs, Request URL | PARTLY: scheme-less targets (`http example.org`, `http :3000`) are not seen by the code |

### The agent "fetch" tool and generic parsing rules

| ID | File:line | Rule | Official sentence (quoted) | URL / section | Verdict |
|---|---|---|---|---|---|
| O1 | adapters.py:161, agentmap.py:316-322 | A tool named fetch / webfetch (an agent tool, not a shell program) is a retrieval with direction "fetched" | none in my assigned sources. The Claude Code WebFetch tool description in this session says "Fetches a URL, converts the page to markdown" | session tool schema for WebFetch (not an official web page I opened) | NOT FOUND in the assigned sources; the project owner should name the source (Anthropic tool docs, or the MCP fetch server's README for a tool called `fetch`). Also: a fetched URL can carry data in its query string |
| G1 | 634-637 | `--opt=value` is read as option plus value | no sentence for curl in the text I read; wget manual 2.x not checked for this | n/a | NOT FOUND (a generic convention; the curl manual text read did not show the `=` form) |
| G2 | 640-652 | bundled short flags (`-sLo file`, `-oFILE`) are split | no sentence found in the text read | n/a | NOT FOUND (generic POSIX-style convention, not stated in the curl or wget text I read) |

## B. Options the manual documents that change where data goes or what is written, and the code does NOT handle

Label for every line: manual has it, code does not.

curl (https://curl.se/docs/manpage.html)
- `-O` / `--remote-name`: "Write output to a local file named like the remote file we get." (#--remote-name). `curl -O URL` writes a file named from the URL; the code records no write. Highest impact.
- `--output-dir`: "Specify the directory in which files should be stored" (#--output-dir). The code reads it as a value only; `-o` files are not placed under it.
- `-J` / `--remote-header-name`: "to use the server-specified Content-Disposition filename" (#--remote-header-name): the file name comes from the server.
- `--create-dirs`: "curl creates the necessary local directory hierarchy as needed" (#--create-dirs).
- `--etag-save`: "Save an HTTP ETag to the specified file." (#--etag-save): file written.
- `--hsts`, `--alt-svc` ("Enable HSTS for the transfer.", "Enable the alt-svc parser."): each names a cache file that is read and written.
- `-w` / `--write-out`: `%output{name}` writes to a file: "Select a specific target destination file to write the output to." (#--write-out).
- `--libcurl`: "Append this option to any ordinary curl command line" (#--libcurl): writes generated source to a file; value not handled.
- `-b` / `--cookie` with a file name: reads a cookie file; the code never reads it.
- `--cert`, `--key`, `--cacert`, `--capath`, `--netrc`, `--netrc-file`: files read (credentials, keys). They are in VALUE_OPTS only; not in the READ list. (`--netrc`: "Make curl scan the .netrc file in the user's home directory".) Per-option sentences for `--cert`, `--key`: not obtained.
- `--variable name@file` ("Set variables with --variable name=content or --variable name@file"): file read.
- `-H @file`, `--url-query`, `--json @file`: file contents sent; only `--json @file` is handled.
- `-x` / `--proxy` ("Use the specified proxy."): the proxy host also receives the traffic; the code drops the value and does not draw the proxy host.
- `--next` ("Use a separate operation for the following URL and associated options."): options before `--next` do not apply after it; the code treats the whole command as one request, so one send option marks all hosts as sent.
- `-K` / `--config` file contents (URLs, `output`, `data` lines) are not parsed (C7).
- `--parallel`, `-Z`: no effect on direction.
- Scheme-less URLs ("curl guesses what protocol you want." then "defaults to HTTP") and non-http schemes: not matched.
- Value-taking options missing from VALUE_OPTS cause their value to be read as a positional word: examples seen in the manual text: `--url-query`, `--etag-save`, `--variable` (listed), `--netrc-file`; not an exhaustive check.

wget (https://www.gnu.org/software/wget/manual/wget.html)
- A plain `wget URL` (no `-O`) writes a file named from the URL into the current directory; the code records no write. The manual sentence was not in the portion I read: quote not obtained. `-P` / `--directory-prefix` ("Set directory prefix to prefix.") changes that directory; code ignores.
- `--save-cookies` ("Save cookies to file before exiting.") write; `--load-cookies` ("Load cookies from file before the first HTTP retrieval.") read. Both are in VALUE_OPTS only.
- `--save-headers` ("Save the headers sent by the HTTP server to the file.") changes what is written.
- `--warc-file` ("Use file as the destination WARC file."): file written.
- `--input-metalink` ("Downloads files covered in local Metalink file."): file read.
- `-i FILE`: URLs inside the file are contacted hosts; code records the read only.
- `-e` / `--execute` ("Execute command as if it were a part of .wgetrc."): can set proxies and output paths.
- `--config` ("Specify the location of a startup file"): file read.
- `-r` ("Turn on recursive retrieving."): contacts other hosts than the one named.
- `-B` / `--base` ("Resolves relative links using URL as the point of reference."): value only.
- `--header`, `--user`, `--password` send local data (see W10).

HTTPie (https://httpie.io/docs/cli)
- No VALUE_OPTS, READ or WRITE entry exists for HTTPie. Documented and not handled:
- `--output, -o` ("You can explicitly provide it via `--output, -o`.") and `--download, -d`: file written.
- `--session` ("HTTPie also supports persistent sessions via the `--session=SESSION_NAME_OR_PATH` option."): a file read and written.
- Request items: `@file` ("Only available with `--form`, `-f` and `--multipart`."), `field=@file`, `field@file`, `<file` ("Redirect from a file:"): files read and sent.
- Redirected stdin as body ("The universal method for passing request data is through redirected"), and `--raw` ("you can specify the raw request body via the `--raw` option."): body sent.
- `--proxy` ("You can specify proxies to be used through the `--proxy` argument for each protocol"): the proxy URL is matched as a URL operand, so the proxy host is drawn as the target (spurious).
- `--offline` ("Use `--offline` to construct HTTP requests without sending them anywhere."): nothing is sent, but the code still draws the host.
- Request items shaped `key=https://x` or `Header:https://x` are positional words, so URL_RE records `x` as a host contacted (spurious; found by reading the code, not a manual claim).
- `--cert`, `--verify`: files read; not handled.

aria2c (https://aria2.github.io/manual/en/html/aria2c.html)
- aria2c is not handled anywhere. It falls into the generic unknown-program rule (shellparse.py about 1301-1304: a whole-URL argument is a host contacted, direction unknown). That rule is not an aria2 rule and has no aria2 source. Documented behaviour not handled:
- `-i` / `--input-file`: "Downloads the URIs listed in `FILE`." (Basic Options): file read, URLs inside.
- `-d` / `--dir`: "The directory to store the downloaded file." ; `-o` / `--out`: "The file name of the downloaded file." (HTTP/FTP/SFTP Options): files written.
- `-l` / `--log`: "The file name of the log file." ; `--save-cookies`: "Save Cookies to FILE in Mozilla/Firefox(1.x/2.x)/ Netscape format." ; `--load-cookies` (read) ; `--save-session`: "Save error/unfinished downloads to FILE on exit."
- `--conf-path` ("Change the configuration file path to PATH."), `--on-download-complete` ("Set the command to be executed after download completed."): file read and a program run.
- BitTorrent: `--max-upload-limit` ("Set max upload speed per each torrent in bytes/sec."), `--seed-ratio` ("Seed completed torrents until share ratio reaches RATIO."), `--enable-dht`: aria2c can UPLOAD to peers; "fetched only" would be wrong for torrent or magnet operands.
- `--rpc-*` ("Enable JSON-RPC/XML-RPC server."): opens a listening port.
- `--all-proxy` ("Use a proxy server for all protocols."): proxy host.
- The page documents no option to send a POST body (aria2 text read up to about 100000 characters of 179311; the remainder was not read).
- URI operands: "Multiple URIs can be given on the command line" (summary of the URI, MAGNET, TORRENT_FILE, METALINK_FILE section; not a verbatim quote); also local torrent and metalink files.

## C. Limits of this check
- The fetch tool summarises pages. Each quote is as returned by it; quotes should be eye-checked against the page before they go into the paper. Marked "quote not obtained" where nothing came back.
- Pages were long: curl text read in full (0-300000 of 301818); wget and aria2 read first 100000 of 226785 and 179311 characters; RFC 9110 read about characters 190000-330000 of 565815 (sections 9.3.1, 9.3.3 to 9.3.5 and 9.2.1 seen; PATCH not in RFC 9110).
- RFC 9110 sentences: GET 9.3.1 "requests transfer of a current selected representation for the target resource."; safe methods 9.2.1 "the GET, HEAD, OPTIONS, and TRACE methods are defined to be safe." These support only that GET is retrieval; no rule in the code depends on them beyond C15, C17.
