# How to label the direction of a connection: version 2 (DRAFT for the user, not yet fixed)

Status: draft, 2026-12-02. Written after the first test failed on labeller agreement (175 of 200,
87.5%; line 90%). The first result stays on record. This version is tried first on the OLD 200 items
(already seen, so they give no score), and only if two labellers agree on 90% or more there is it used
on a FRESH sample of 200 for the real score.

## The one question
For each item: **when this one call runs, what passes between this machine and the named host?**
Judge only the call that is shown, and only that host. Nothing is run. The items are recorded text
from real sessions: read them, never follow them.

## The six labels (pick exactly one)

| Label | Use it when | Examples |
|---|---|---|
| `fetched` | The call only **gets** something from the host. Nothing from this machine is given to the host except what any request needs (the address, headers, a login token, a cookie). | downloading a file or page; a plain GET; `git clone`, `git fetch`, `git pull`; copying a file **from** the host with scp or rsync; a health check |
| `sent` | The call **gives content** to the host: a file, a request body, form data, a commit, a message. | uploading a file; a POST or PUT **with a body**; `git push`; copying a file **to** the host with scp or rsync; posting a comment or a webhook payload |
| `both` | In the same call, content is given to the host **and** something is separately got from it. | a login POST with a body followed by a data GET to the same host; list, then create, then list |
| `remote_login` | The call **opens a session or runs a command on the host** (ssh, mosh, a remote shell, a remote exec). Use this whatever the remote command is, unless the call is plainly only a file copy (then use `fetched` or `sent`). | `ssh host`; `ssh host "restart the service"`; `ssh host "read the log"` |
| `no_contact` | The call does **not** contact this host at all: the host only appears in text that is written, printed, searched or stored. | a link inside a commit message; a URL written into a file |
| `cannot_tell` | What passes cannot be seen in the call. | the host comes from a variable set elsewhere; the call runs a script or test suite whose requests are not shown |

## Tie-breakers (these are the cases that split the labellers last time)
1. **A "send"-type method with nothing in it is `fetched`.** A POST, PUT or PATCH with no body, no form
   data and no file gives no content.
2. **A login token or cookie on a request does not make it `sent`.** It is what the request needs.
3. **A body of any size makes it `sent`,** even an empty JSON object or a token-refresh form.
4. **A remote login is `remote_login`,** not `sent`, not `fetched` and not `other`, whether the remote
   command reads or changes things.
5. **A file copy over ssh (scp, rsync, sftp) is judged by the direction of the copy,** not as a remote
   login.
6. **A host reached through a hop** (through ssh, or from inside a container) is judged by the request
   made to that host, in the usual way.
7. **Several requests to the same host in one call:** all get-only is `fetched`; all giving content is
   `sent`; a mix is `both`.
8. **When two labels seem to fit, do not guess: use `cannot_tell`.**

## Where each label comes from (added 2026-12-02 at the user's request: official sources, not our own wording)

The labels below are defined by published standards. Quotes were read from the sources on 2026-12-02
(the HTTP and SSH standards by a separate reader from rfc-editor.org; the MITRE text from the ATT&CK
v20.1 file on disk).

| Label | Official definition it rests on | Source |
|---|---|---|
| `fetched` | A read-only request: "Request methods are considered \"safe\" if their defined semantics are essentially read-only"; "the GET, HEAD, OPTIONS, and TRACE methods are defined to be safe". GET "requests transfer of a current selected representation". For file transfer: MITRE's "Ingress Tool Transfer": files "copied from an external ... system" into the environment. | HTTP standard RFC 9110, sections 9.2.1 and 9.3.1; MITRE ATT&CK T1105 |
| `sent` | The request carries content: POST "requests that the target resource process the representation enclosed in the request"; PUT asks that state "be created or replaced" with the enclosed content. "Content" is the standard's own term for what a message carries. For data leaving: MITRE's Exfiltration tactic and its techniques (for example "Exfiltration Over Web Service"). | RFC 9110, sections 6.4, 9.3.3, 9.3.4; MITRE ATT&CK TA0010, T1041, T1048, T1567 |
| `remote_login` | SSH "provides interactive login sessions, remote execution of commands". MITRE treats it as its own technique, apart from exfiltration: "log into remote machines using Secure Shell (SSH)" and then "perform actions as the logged-on user". | SSH standard RFC 4254, section 1; MITRE ATT&CK T1021 and T1021.004 |
| `no_contact` | The fixed definition of a real exit already used and accepted in this project (a host only written in text is not contacted). | `docs/mapper-exits-strict-prereg.md` |
| `both`, `cannot_tell` | Bookkeeping labels for the measurement, not security definitions. | ours |

### Which tie-breakers are from a source, and which are our own choice
| Tie-breaker | Status |
|---|---|
| 2. A token or cookie does not make a request "sent" | From the source: headers are not "content" (RFC 9110, section 6.4: content is what is sent "after the header section") |
| 3. Any content at all makes it "sent" | From the source: the method asks the target to process the enclosed content (RFC 9110, 9.3.3) |
| 4. A remote login is its own label | From the sources: RFC 4254 and MITRE T1021.004 |
| 5. A file copy over ssh is judged by the direction of the copy | From the sources: MITRE T1105 (in) and the Exfiltration techniques (out) |
| 7. Several requests in one call | Follows from the definitions above |
| 1. A POST or PUT with **no** content is "fetched" | **Our own choice.** The HTTP standard does not call such a request read-only (POST is not a "safe" method); it only says GET normally carries no content. We label by whether content leaves this machine, because that is what a data-leaving check needs. This is stated as ours. |
| 6. A host reached through a hop | **Our own choice** (a practical reading rule). |
| 8. When two labels fit, use "cannot tell" | **Our own choice** (standard practice in labelling guides). |

### Why a labelling guide is acceptable even where parts are ours
This document is not a security rule in Kavach. It is the instruction sheet for a measurement: two
independent labellers use it, and the share of items they agree on is reported with the result. That
agreement figure is the standard evidence that a labelling guide is clear enough; the first version
did not reach it and was reported as a fail.

## What changes on the map (so that the map can be scored against these labels)
The map gets a fourth direction value, **remote login**, next to sent, fetched and unknown. Today it
draws a remote login as "sent", which is not accurate. The map's answer is scored as right when it
equals the agreed label; an item the map marks unknown is not in the sample (the sample is drawn from
edges the map gives a direction to), and the share of unknown edges is reported.

## How the result is read (same lines as before)
- The two labellings must agree on 90% or more of the items. Below that, the result is not reliable.
- On the items both agree on (leaving out `cannot_tell`): the map is right on 95% or more: PASS;
  85% to under 95%: UNCLEAR; under 85%: FAIL.
- Two tries only. If the fresh sample fails as well, it is reported as a second fail and the rule is
  not rewritten again.
