# kavacham

**A TLS configuration auditor whose grading rubric ships inside the tool, so every grade can be recomputed by hand from the findings.**

Most TLS scanners hand you a letter and keep the arithmetic. kavacham prints its rubric, applies it in the same run that probes the host, and shows the deduction behind every point lost. Standard library only, Python 3.9+, no account, no key, no service to pay for.

[**Audit a host now →**](https://samrudh2006.github.io/kavacham/) · [rubric](#the-rubric) · [measured numbers](#measured-on-real-hosts) · [controls](#every-check-proved-on-an-input-built-to-fire-it) · [API](#the-public-endpoint)

![The kavacham workspace: github.com graded A+ 100/100 above expired.badssl.com graded F 20/100](docs/workspace-600.png)

*Two captures of the page's own workspace, taken 2026-12-29T04:55Z: `github.com` graded by the service at commit
`56bcb98` and `expired.badssl.com` graded by `7480d86`, each card stamped with the commit that graded it. They are
captures at the width they are displayed at, not wide shots shrunk to fit, and the phone files are separate 390px
captures. Neither is a measurement any guard reads - the numbers in the table below come from
`results/measurement.json` - and [`docs/screenshots.json`](docs/screenshots.json) records what each file is a picture
of and the scale it is shown at, so a stale one can be told from a current one.*

Two hosts audited from the page in the same session: the left one fires three checks and shows the arithmetic that lands on 20, the right one fires none and lands on 100. Both cards are stamped with the commit the service was serving.

---

## What it is

kavacham connects to a host, records what actually negotiated, and grades the configuration against twelve checks with fixed point costs. The costs are a dict in `kavacham.py`, printed by `kavacham.py rubric`, and re-addable by a reader: `100 - sum(deductions)`, floored at 0.

Three things follow from that design and are the reason it exists:

- **A grade is an argument, not an opinion.** Every finding carries its cost and the reason it costs that, so a report can be argued with line by line.
- **The HSTS header is read twice.** A load-balanced edge can answer two connections differently; `paypal.com` answered one with `max-age=300` and the next with no header at all in the run recorded in
`results/hsts-reads.json` (2026-12-28T17:23Z): four of its six reads carried the header and two carried none. A single-read scanner reports whichever node it hit. kavacham reports `HSTS_INCONSISTENT`.
- **A check that cannot ask is not a pass.** When the local OpenSSL cannot offer a weak suite, the weak-cipher check is published as untested rather than clean, and the run records how many weak suites the interpreter could offer.

## The finding that made the tool worth using

`uidai.gov.in` was being reported **unreachable** and silently dropped from the measurement. It offers no ephemeral suite and no TLS 1.3, so a modern client cannot complete a handshake with it — and the audit used to stop there. A check that removes a host instead of judging it is the same disease as a check that cannot fire.

The audit now falls through to a static-RSA probe. `uidai.gov.in` is reached and graded **B**, with `NO_FORWARD_SECRECY` (-15) and `NO_HSTS` (-10) — a real finding about a real government site, from a check that had been quietly deleting it.

## The rubric

| check | cost | meaning |
| --- | --- | --- |
| `CHAIN_INVALID` | -50 | the default trust store rejected the chain |
| `CERT_EXPIRED` | -40 | certificate expired or not yet valid |
| `REFUSES_TLS12` | -100 | the host would not negotiate TLS 1.2 or above: only a deprecated version completed a handshake |
| `TLS_BELOW_12` | -30 | TLS 1.0 or 1.1 completed a handshake |
| `WEAK_CIPHER` | -25 | RC4, 3DES, DES, NULL, EXPORT, aNULL, eNULL or MD5 accepted (only when the local OpenSSL can offer one) |
| `WEAK_KEY` | -20 | RSA key under 2048 bits, or an EC key under 224 |
| `SHA1_SIGNATURE` | -20 | leaf certificate signed with SHA-1 |
| `NO_FORWARD_SECRECY` | -15 | the negotiated suite is not ephemeral |
| `CERT_EXPIRING` | -10 | under 14 days left |
| `NO_HSTS` | -10 | no `Strict-Transport-Security` header on either read |
| `SHORT_HSTS` | -5 | HSTS `max-age` under six months |
| `HSTS_INCONSISTENT` | -5 | the two reads of the header disagreed |

Grades: A+ 95+, A 85+, B 70+, C 55+, D 40+, F below.

```
$ python3 kavacham.py audit example.org

example.org:443  grade C  score 60/100
  TLSv1.3 TLS_AES_256_GCM_SHA384 256 bits, cert example.org from SSL Corporation, 56 days left
  -30  TLS_BELOW_12       TLS 1.0 or 1.1 accepted (accepted TLSv1.1)
  -10  NO_HSTS            No Strict-Transport-Security header (header absent)
```

## Install and use

```
git clone https://github.com/Samrudh2006/kavacham
cd kavacham
python3 kavacham.py --version

python3 kavacham.py audit github.com                     # one host
python3 kavacham.py audit --hosts-file hosts.txt --json --csv out.csv --fail-on A
python3 kavacham.py rubric                               # the arithmetic, printed
python3 kavacham.py selftest                             # 30 offline cases
```

Targets are whatever gets pasted: `example.org`, `example.org:8443`, `https://example.org/path` and `[2001:db8::1]:8443` all resolve to a host and a port. `--fail-on A` exits non-zero when a host grades below the floor, so the tool drops into CI as a gate rather than a report.

## How it works

```
kavacham.py      the auditor: probes, rubric, grading, MISP export, selftest
server.py        the small public API behind the page's workspace
measure.py       the 24-host measurement behind the published numbers
controls.py      one input built to fire each check, and one built not to
discriminate.py  offers TLS 1.0/1.1/1.2 one version at a time, to show refusals are real
hsts_reads.py    reads one host's HSTS header several times, to show the spread
fixtures/        certificates for the local controls: valid, expiring, RSA-1024, SHA-1
results/         measurement.json, controls.json, misp.json, hsts-reads.json, probe-discrimination.json
index.html       the page; app.js renders the committed results, workspace.js runs the live audit
```

Per host the audit opens six connections: the verified handshake, a weak-cipher probe, a legacy probe (TLS 1.0/1.1), a static-RSA probe, and two HSTS header reads. They run in parallel, so a host that blackholes the port costs one timeout rather than five (40 s → 8 s), and the 24-host measurement runs in 6.4 s.

The certificate is parsed from its DER bytes, not from `getpeercert()`, because that returns an empty dict whenever verification is off — which is exactly when the certificate is the thing under suspicion.

## Measured on real hosts

`measure.py`, 2026-12-29T03:42:15Z, 24 public hosts each audited twice, eight hosts in flight, 4.4 s:

| | | read from |
| --- | --- | --- |
| hosts that completed a handshake | 24 of 24 | `results/measurement.json` -> `hosts` |
| names with no DNS record | none | `results/measurement.json` -> `hosts.unresolved` |
| grades | A+ 13 of 24 graded, A 6, B 2, C 3 | `results/measurement.json` -> `grades`, `results/measurement.json` -> `hosts.reachable` |
| findings | 17 across 13 hosts | `results/measurement.json` -> `findings`, `results/measurement.json` -> `hosts_with_findings` |
| still accept TLS 1.1 | 4 (`adityauniversity.in`, `google.com`, `cloudflare.com`, `example.org`) | `results/measurement.json` -> `hosts_with.legacy_tls` |
| determinism | 0 grade mismatches, 0 finding mismatches across 24 hosts | `results/measurement.json` -> `determinism` |
| runs recorded | 22 | `results/measurement.json` -> `history.runs` |
| MISP export | 34 attributes, read back 8/8 | `results/misp.json` -> `attributes`, `results/misp.json` -> `checks_passed` |
| the host set | `nic.in` was replaced by `www.nic.in` on 2026-12-29: the bare name has no DNS record at all | `results/hostset.json` -> `changes` |

Every figure has its reproducing command in [FACTS.md](FACTS.md), and every figure published here is an entry in
[`results/figures.json`](results/figures.json) - the file, the key inside it, and the value read back from that file.

The host list has a history, and a rate computed today was not computed over the names that were there before a change:
[`results/hostset.json`](results/hostset.json) records every change with its date, the names added and dropped, why, and the
evidence, and the page prints the newest entry beside the run. `scripts/render_figures.py --check` fails if that record and
the measured set disagree - a name recorded as dropped that is still being measured, or a change dated after the run.
CI runs `scripts/render_figures.py --check`, so a number that stops matching its own source fails the build. It also runs
`scripts/check_readme_numbers.py`, which reads the table above row by row against the file each row names - a row whose
number its own source does not carry fails, and a row that names no source is reported as unowned rather than passed. `paypal.com` is the one host that can go either way between runs: its edge answers the HSTS read differently per connection, which is the behaviour `HSTS_INCONSISTENT` exists to name.

## Every check proved on an input built to fire it

A measurement over real hosts cannot tell a working check from a dead one: both print "no finding". That is exactly how three bugs hid in this repo until 2026-12-28 — `CHAIN_INVALID`, `CERT_EXPIRED` and `WEAK_CIPHER` could not fire at all, and the page was publishing their absence as cleanliness.

`controls.py` closes that hole. Most controls are local TLS servers the script starts itself, with the certificate, protocol ceiling, cipher list and HSTS header chosen on purpose, so the answer does not depend on the internet:

| check | input built to fire it | input that must stay quiet |
| --- | --- | --- |
| `REFUSES_TLS12` | server pinned below TLS 1.2 | server pinned at TLS 1.2; github.com: a host that grades A+ |
| `TLS_BELOW_12` | server pinned below TLS 1.2 | server pinned at TLS 1.2; github.com: a host that grades A+ |
| `WEAK_CIPHER` | a server that only speaks a NULL cipher | — |
| `NO_FORWARD_SECRECY` | static-RSA suite only | — |
| `CERT_EXPIRED` | certificate that expired in 2015 | a 90-day self-signed certificate; github.com: a host that grades A+ |
| `CERT_EXPIRING` | certificate expiring in five days | a 90-day self-signed certificate; github.com: a host that grades A+ |
| `CHAIN_INVALID` | a 90-day self-signed certificate | github.com: a host that grades A+ |
| `WEAK_KEY` | RSA-1024 certificate | a 90-day self-signed certificate; github.com: a host that grades A+ |
| `SHA1_SIGNATURE` | SHA-1 signed leaf | a 90-day self-signed certificate; github.com: a host that grades A+ |
| `NO_HSTS` | no HSTS header | HSTS max-age one year; github.com: a host that grades A+ |
| `SHORT_HSTS` | HSTS max-age=100 | HSTS max-age one year; github.com: a host that grades A+ |
| `HSTS_INCONSISTENT` | HSTS header on one connection and not the next | HSTS max-age one year; github.com: a host that grades A+ |

14 of 15 controls passed, 1 skipped (this OpenSSL builds no cipher it needs), 12 of 12 checks proven, 1.6 s. Generated 2027-01-01T10:39:20Z.

**14 of 15 controls passed, 1 skipped (no OpenSSL here builds 3DES), 12 of 12 checks proven.** The table above is generated by `python3 controls.py --markdown` from `results/controls.json`, so it cannot drift from the run. A check with no control that fires is published as unproven with the reason instead of being counted as working.

```
$ python3 controls.py
pass  local: server pinned below TLS 1.2                   TLS_BELOW_12
pass  local: a server that only speaks a NULL cipher       WEAK_CIPHER
pass  local: static-RSA suite only                         NO_FORWARD_SECRECY
...
14/15 controls passed, 1 skipped (no 3DES in this OpenSSL), 12/12 checks proven, 1.6 s
```

## Tests

| what | command | count |
| --- | --- | --- |
| grading arithmetic, HSTS rule, cipher string, target parsing, certificate parser | `python3 kavacham.py selftest` | 70 cases, no network |
| every check fires on an input built to fire it | `python3 controls.py` | 14 controls, 12 checks |
| determinism and distribution | `python3 measure.py` | 24 hosts × 2 passes |

CI runs the first two: the offline job on Python 3.9 and 3.12, and the controls job on 3.12 with network. A third job runs `chaincheck.py` on 3.13, the oldest interpreter that can read the served chain, and proves it both ways: a SHA-1 intermediate is named, and a clean chain is read and stays quiet. If that job cannot do it - no chain support, no network, badssl unreachable - it exits 2 and the job raises a warning that says why rather than passing quietly.

## Interop

Findings export as a MISP event: one `hostname` attribute per finding for searching by host, one `text` attribute carrying the finding and its detail, tagged `kavacham:<CHECK>`. The export is parsed back and structurally checked before its count is published.

Sigma is not emitted, and that is deliberate: a configuration audit is a point-in-time probe with no log line behind it, so a Sigma rule would be a claim the tool cannot support.

## The public endpoint

`server.py` is what the page's workspace calls. It runs the same `kavacham.audit()` the CLI runs — not a second implementation that would drift — and every response carries the commit it is serving.

```
GET /health                      -> {"ok": true, "serving_commit": "..."}
GET /audit?host=example.org      -> the full result, with the rubric and the commit
```

It is a public endpoint that opens outbound connections, so it is fenced:

- port 443 only, hostnames only (no IP literals)
- the name is resolved first and refused if it points at a private, loopback, link-local or reserved address
- 6 audits a minute and 60 an hour per client, 4 concurrent
- the submitted host is never written to a log line

## Limits, stated rather than hidden

- **TLS 1.0/1.1 is probed at `SECLEVEL=0`, and that is a claim about the server, confirmed by hand.** On 2026-12-28, `openssl s_client -tls1 -cipher 'DEFAULT@SECLEVEL=0'` completed a handshake with `Protocol: TLSv1` against `google.com`, `cloudflare.com` and `example.org`; the same command at the default security level fails, because OpenSSL 3 refuses to offer those versions, not because the servers refuse them. `TLS_BELOW_12` means "this server will still complete a handshake at that version with a client that asks", not "a modern browser would be served TLS 1.1". That is the condition a downgrade tool exploits, and it is a weaker claim than the headline suggests.
- **`SHA1_SIGNATURE` reads the leaf, and the chain when the runtime exposes it.** `get_unverified_chain()` arrived in Python 3.13; on an older interpreter the tool reports `chain_visible: false` and says so, rather than implying the chain was clean. On the deployed service (Python 3.14) `sha1-intermediate.badssl.com` now reports `SHA1_SIGNATURE` with the detail `chain link 1 (COMODO SSL CA) sha1WithRSAEncryption`; on 3.10 the same host reports only `CHAIN_INVALID`.
- **`WEAK_CIPHER` depends on the local OpenSSL.** Ubuntu's OpenSSL 3 is built without RC4, 3DES, DES-CBC and EXPORT, and the run names those families as absent rather than folding them into "untested": the probe offered 18 suites, all NULL-family, and the controls prove the check fires against a NULL-only server. The 3DES control needs an OpenSSL that still builds 3DES, and no stock one does: this interpreter's OpenSSL 3 has no DES suites at all, and Debian's OpenSSL 1.1.1w in a `python:3.9-bullseye` container has none either, which was measured rather than assumed. So the control is offered to any interpreter that has one (`controls.py` asks the interpreter for its suite names and runs the case when a 3DES name is there, prints `SKIP` with the OpenSSL version when it is not, and `--require-legacy-ciphers` turns that skip into a failure for anyone who wants it enforced). The half that no local server can prove here is the naming, so the selftest proves it directly: `weak_cipher_name()` names DES-CBC3-SHA, RC4, single DES, EXPORT and MD5 as weak and an AEAD suite as clean, and that same function decides the finding.
- **The free instance sleeps.** The first request after a quiet period can take up to a minute while the service wakes. The page says so before you type.
- **A host that never completes a handshake is not graded.** A grade is a statement about a configuration the tool saw, so a name that does not resolve, or a host that refuses the connection, comes back as `graded: false` with the reason and no score, and the CLI exits 2 when nothing was measured at all. Printing F 0/100 was a statement about TLS made about a host that may not exist - and it meant the tool could emit a finding (`UNREACHABLE`) that is not in the rubric, so a grade could no longer be re-added from the published checks.
- **One port.** 443, unless you pass `host:port` on the CLI.
- **What you paste is normalised, not rejected.** A URL, a trailing dot, `user@host`, `host:port`, an IPv6 literal in brackets and an internationalised name all reach the auditor as a host: `münchen.de` is encoded to `xn--mnchen-3ya.de` because that is what DNS takes, and the answer names the name that was audited. The endpoint still refuses an IP literal, so a visitor cannot aim it at an address directly.
- **The endpoint resolves a name once and probes the addresses it checked.** It refuses a name that resolves anywhere private, and it refuses an IP literal outright, so a visitor cannot aim the auditor at an address directly. The probes then connect to the checked addresses rather than resolving the name again, which is what stops a name that answers publicly for the check and privately a moment later. `open_socket()` takes those addresses and the offline selftest proves the pin is real: an unresolvable name with a pinned address fails on the address, not on DNS.
- **The rate limit is politeness, not defence.** It is keyed on the forwarded client address, and a scripted client can set that header itself and get a fresh bucket. Browsers cannot set it, which is why the limit does its job for the audience it has; anything stronger would need a real gateway.
- **A host whose grade moves is a regression too, and the page shows it.** Each run records every host's grade and reachability; the next run reports any host that dropped a grade, stopped answering, or came back, next to the check fire rates.
- **A check that stops firing is a regression, and the page shows it.** `measure.py` records which checks fired on each run in `results/history.json`; a check that fired in an earlier run and fires on nothing in the current one is flagged rather than counted as a clean internet.

## What next

- `WEAK_CIPHER` on a legacy family: the local control proves it on NULL-family suites, and this interpreter's OpenSSL builds no 3DES or RC4, so those families are named as untested rather than proven. Proving them needs an OpenSSL that still offers them, and a control that is skipped for lack of one has to say so in red, not pass quietly.
- The host set is 24 fixed names. A name that does not resolve is now counted apart from a host that refused (`hosts.unresolved`), the set-change record reports added and dropped names separately from a host that recovered, and the page carries the newest change with its date. What is still missing is a periodic re-check of the whole list against the DNS, so a name that dies between runs is noticed by the run that follows rather than by a reader.
- The two-pass determinism check compares a run with itself. Comparing a host's grade with its grade in the previous run is recorded, but only for the hosts that answered both times.

## Committing

Commits go through `scripts/commit.sh -m "..."`. It stages, then runs `scripts/check_staged.py --intends-all`, which
compares `git hash-object` against `HEAD`'s blob for every file that differs from `HEAD`: after a sandbox restart a
restored file can keep an older mtime, so `git add` skips it and `git status` reports a clean tree while the commit ships
without the edit. The check prints what `core.checkStat` is set to, because that setting is what makes a same-size edit
invisible, and it fails on an empty list rather than passing.

There is also `.githooks/pre-commit` doing the same thing, kept in the repository so a fresh clone gets it, and this
clone's `core.hooksPath` is set to `.githooks`. It does not run in the sandbox that builds this repository: every git
command there carries `-c core.hooksPath=/dev/null`, which outranks the local setting, so a raw `git commit` here is
not gated by the hook. The explicit call in `commit.sh` is what gates commits in this environment; the hook is for a
clone that runs hooks.

The check is worth watching work once. With an unstaged edit in the tree, `.githooks/pre-commit` exits 1 and names the
files ("STAGING: README.md differs from HEAD but is not staged"), and `HEAD` does not move. A bare
`python3 scripts/check_staged.py` compares every tracked file against its index blob - 49 files in this repository - so
the sweep cannot examine nothing and call it a pass.

## Licence

MIT. See [LICENSE](LICENSE).
