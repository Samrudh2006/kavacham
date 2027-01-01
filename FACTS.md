# FACTS

Every number on the page, with the command that reproduces it. Run from a clone on
2026-12-29; the measurement below was generated at `2026-12-29T03:42:15Z` by the tool as recorded in
`results/measurement.json` in commit `3d83540`, and took 4.4 s, with eight hosts in flight and one host's probes run in parallel.

**Two kinds of line live here, and they are marked as they appear.** A line whose command you
can run today reproduces its number from the host it names. A line that records a read of a live
host - `paypal.com`'s alternating HSTS header, `uidai.gov.in`'s grade, a certificate's days left -
is a record of that read and will not reproduce: those are marked *recorded*, and each cites the
file in `results/` that holds the run it came from. Where the two disagree, the file wins and this
page is wrong.

## What is checked in this file, and what is not

`docs/facts-coverage.json` carries one row for every line here that states a figure, and says for
each whether a command in this repository re-derives it, whether a committed run in `results/`
holds it, or whether nobody checks it yet. `scripts/check_facts_coverage.py` fails when a line
with a figure has no row and when a row points at a line that is gone, so the table cannot drift
behind this file. It prints the split every run rather than a pass: most lines are unchecked
today, and that number is in the summary rather than in nobody's head.

The unchecked rows are sorted into two kinds. *Reproducible but not wired* is a line whose
command runs offline today and would print the same number - a guard could check it and does not.
*Recorded or live* is a line whose number depends on a host's current answer, a certificate's days
left, or a header that alternates: those can only ever be cited to the run that saw them, never
re-checked. The first kind is deliberately left unwired for now: there are a handful of them, and
a guard over a handful costs more to keep than the drift it would catch. That is a judgement, and
it is written here so a later pass can revisit it with the count in hand.

One warning about this file: the figures hide in the commands too. A `# 13, 24` comment at the end
of a `jq` line is a figure nobody re-reads, and one of those was wrong by the time it was found.
Check the comments, not only the prose.

## The host list

24 public hosts, fixed in `measure.py`, audited live on 2026-12-29T03:42Z. All 24 completed
a handshake. The reachability count is true as of that run, not as a property of the set.

`nic.in` was in the set until 2026-12-29 and never answered. The reason was not its TLS:
the bare name has no DNS record at all (`socket.getaddrinfo("nic.in", 443)` raises
`gaierror`), while `www.nic.in` completes a TLSv1.3 handshake. A slot in the set was
therefore spending every run reporting a name that could not be a host. It was replaced
by `www.nic.in`, which is audited like any other host and grades A 90/100 with `NO_HSTS`.
That is a correction of the list, not a recovery: the run record reports a name that
leaves the set as dropped, never as newly reachable.

`uidai.gov.in` used to be reported unreachable, and the honest reading is that the tool
changed rather than the server. It still refuses a modern client today:

```
openssl s_client -connect uidai.gov.in:443 -servername uidai.gov.in
# -> sslv3 alert handshake failure, Cipher is (NONE)

openssl s_client -tls1_2 -cipher 'AES128-SHA:AES256-SHA:@SECLEVEL=0' -connect uidai.gov.in:443
# -> Protocol: TLSv1.2, Cipher: AES256-SHA
```

It offers no ephemeral suite and no TLS 1.3, so the audit used to stop at the failed
handshake and drop the host from the measurement. It now falls through to a static-RSA
probe, reaches it, and grades it B with `NO_FORWARD_SECRECY` (-15) and `NO_HSTS` (-10).

```
python3 measure.py
jq '.hosts' results/measurement.json
```

## Grade distribution

A+ 13, A 6, B 2, C 3 over the 24 hosts that answered, as of 2027-01-01. Unreachable hosts are not graded, and these counts move when a host renews a certificate or changes its edge; `results/history.json` keeps every run.

```
jq '.grades' results/measurement.json
```

The A+ count with its denominator, and the one host checked by hand:

```
jq '.grades["A+"] , .hosts.reachable' results/measurement.json   # 13, 24
jq '.spot_check' results/measurement.json                        # github.com, A+, 100, no findings, TLSv1.3
jq '.silent' results/measurement.json                            # empty now: every name in the set answers
```

## Findings

17 findings across 13 hosts, as of 2027-01-01. A host that renews a certificate or changes its edge moves this number; the run-by-run record is in `results/history.json`.

| check | fired on | cost each |
| --- | --- | --- |
| `TLS_BELOW_12` | 4 hosts | -30 |
| `NO_HSTS` | 10 hosts | -10 |
| `SHORT_HSTS` | 1 host | -5 |
| `HSTS_INCONSISTENT` | 1 host (`paypal.com`) | -5 |
| `NO_FORWARD_SECRECY` | 1 host (`uidai.gov.in`) | -15 |

```
jq '.by_check' results/measurement.json
```

Confirmed by hand with a stock client, not only by kavacham's probe, because a probe at
`SECLEVEL=0` could in principle negotiate something a normal client would not:

```
openssl s_client -tls1   -cipher 'DEFAULT@SECLEVEL=0' -connect google.com:443 -servername google.com
openssl s_client -tls1_1 -cipher 'DEFAULT@SECLEVEL=0' -connect google.com:443 -servername google.com
```

All three of `google.com`, `cloudflare.com` and `example.org` answer with `Protocol : TLSv1`
or `TLSv1.1` and `Cipher : ECDHE-*-AES128-SHA`. The same command at the default security
level fails, which is OpenSSL 3 refusing to offer those versions, not the servers refusing
them.

The four hosts that still completed a TLS 1.1 handshake:
`adityauniversity.in`, `google.com`, `cloudflare.com`, `example.org`.

```
jq '.hosts_with.legacy_tls' results/measurement.json
```

No host accepted a weak cipher suite, and the probe that asked was capable of asking:
it offered 18 weak suites, all from the NULL family. The families it could not offer are
named in the result rather than folded into "untested" - `RC4`, `3DES`, `DES-CBC` and
`EXPORT` are not built into this OpenSSL at all.

```
jq '.hosts_with.weak_cipher, .weak_probe' results/measurement.json
```

Ubuntu's OpenSSL 3 is compiled without RC4 and 3DES, so a probe here cannot offer
them. Those suites are recorded as **untested**, not as clean, and `WEAK_CIPHER` can
only fire when `.weak_probe.suites_offered` is greater than zero. To exercise them,
run the tool on an interpreter whose OpenSSL still ships the legacy provider.

## Determinism

Every host is audited twice in the same run. Grade, score and finding set matched on
24 of 24 in this snapshot. `paypal.com` is the host that can go either way: its edge
answers some connections with `Strict-Transport-Security: max-age=300` and some with no
header, so on another run it records `SHORT_HSTS` on one pass and `HSTS_INCONSISTENT` on
the other. That is the server being unstable, not the tool, and it is the reason the
check exists. That is
the server being unstable, not the tool: the check exists to make that visible instead
of reporting whichever node it happened to hit.

```
jq '.determinism' results/measurement.json
```

The two counts are published apart, because a grade that moves is worse than a finding
that is named differently: `.determinism.grade_mismatches` and
`.determinism.finding_mismatches`.

```
python3 kavacham.py audit paypal.com
```

## The rubric

Eleven checks with fixed point costs, printed by the tool:

```
python3 kavacham.py rubric
```

Grades: A+ at 95+, A at 85+, B at 70+, C at 55+, D at 40+, F below. A score is
`100 - sum(deductions)`, floored at 0.


## Probe discrimination

The legacy probe has to tell "the server refused" from "my client could not ask".
Five hosts, each offered TLS 1.0, 1.1 and 1.2 one version at a time, at
`SECLEVEL=0`:

```
python3 discriminate.py
```

- 3 of 5 completed a handshake at TLS 1.0 and 1.1: `google.com`, `cloudflare.com`, `example.org`
- 2 of 5 refused both with a protocol_version alert: `wikipedia.org`, `github.com`
- 5 of 5 completed TLS 1.2, so a refusal below it is the server's answer, not a broken client

Generated `2026-12-27T04:47:06Z`, in `results/probe-discrimination.json`.

## The HSTS read spread

The header is read twice per audit, and this is why. Six fresh connections to
`paypal.com` on 2026-12-27:

```
python3 hsts_reads.py
```

- `paypal.com`: 4 reads with `max-age=300`, 2 reads with no header at all
- `github.com` and `cloudflare.com`: identical on all 3 reads each

Generated `2026-12-27T04:47:16Z`, in `results/hsts-reads.json`. A single-read
scanner reports whichever it hit; kavacham reports `HSTS_INCONSISTENT`.

## Interop

The MISP export carries 36 attributes (18 `hostname`, 18 `text`) covering the 18
findings on 13 hosts, and is read back before it is counted: 8 of 8 structural checks
pass. `measure.py` writes it from the run it just measured, and its summary names that
run (`source_measurement`); `scripts/render_figures.py --check` fails if the export and
the measurement beside it come from different runs, which they did until this was fixed
- the export was two runs stale and the page showed both.

```
python3 kavacham.py misp --from results/measurement.json --out results/misp-event.json --summary results/misp.json
```

Sigma is not claimed for this tool. A configuration audit is a point-in-time probe and
produces no log line for a Sigma rule to match, so there is nothing honest to emit.

## Measurement caveat

The TLS 1.0/1.1 probe runs with OpenSSL `SECLEVEL=0` and `minimum_version=TLSv1`,
`maximum_version=TLSv1_1`, because a default OpenSSL 3 client refuses to offer those
versions at all. A host is marked `TLS_BELOW_12` only when the handshake actually
completes at TLS 1.0 or 1.1 and the negotiated version is reported back. The cost of
that choice is stated: a modern browser would not negotiate those versions, so the
finding means "this server will still speak them to a client that asks", which is what
an attacker with a downgrade tool asks for.

```
python3 kavacham.py audit --json example.org | jq '.results[0] | {tls10_11_accepted, legacy_version}'
```

## Checks that used to be unreachable, and the proof they now fire

Three defects were found on 2026-12-28 by reading the probe code and then testing it.
All three were silent: the tool kept printing grades.

1. **`CHAIN_INVALID` and `CERT_EXPIRED` could never fire.** A certificate that failed
   verification made the audit return early as `unreachable`, score 0, grade F, so the
   two heaviest deductions in the rubric were dead code. A verification failure is now
   a graded finding, and the certificate is read from its DER bytes (which is also the
   only way to get its dates when verification is off).
2. **`WEAK_CIPHER` could never fire.** The weak cipher list was set and then
   overwritten by a second `set_ciphers()` call carrying `SECLEVEL=0`, so the probe
   offered no weak suite at all. The level now rides inside the same cipher string, and
   the run records how many weak suites the interpreter could offer.
3. **`HSTS_INCONSISTENT` could be invented.** When the second header read errored, the
   empty result was compared against the first and the disagreement was reported as an
   edge behaving inconsistently. The two reads are now compared only when both
   succeeded.

Reproduce the first two against hosts built to be wrong:

```
python3 kavacham.py audit expired.badssl.com
python3 kavacham.py audit self-signed.badssl.com
```

`expired.badssl.com` grades F 20/100 with `CERT_EXPIRED -40` (certificate expired
4278 days ago). `self-signed.badssl.com` grades F 10/100 with `CHAIN_INVALID -50`.
Before the fix both printed `unreachable`, score 0.

## Speed, and a host that cannot answer

`measure.py` audits eight hosts at a time, and one host's three handshakes run in
parallel, so a host that blackholes the port costs one timeout instead of three. The
24-host run went from 65 s to 3.7 s. A single dead host went from about 40 s to 8 s:

```
time python3 kavacham.py audit 10.255.255.1
```

Targets are also accepted as pasted: `kavacham.py audit https://example.org/path`,
`example.org:8443` and `[2001:db8::1]:8443` all resolve to a host and a port.

## Each check proved on a host built to be wrong

The 24-host measurement says what real hosts look like. `controls.py` says whether a
check can fire at all: badssl.com serves hosts with one deliberate defect each, and two
of the controls are the other direction, where a finding would be a false positive.

```
python3 controls.py
```

14 of 15 controls passed and 12 of 12 checks are proven, in 1.6 s, with 1 control skipped. Most controls are
local servers started by the script with the certificate, the protocol ceiling, the
cipher list and the HSTS header chosen on purpose; two are real hosts.

| check | input built to fire it | input that must stay quiet |
| --- | --- | --- |
| `TLS_BELOW_12` | local server pinned to TLS 1.1 | local server pinned to TLS 1.2, `github.com` |
| `WEAK_CIPHER` | local server offering only a NULL suite | a local server with modern suites |
| `NO_FORWARD_SECRECY` | local server offering only static-RSA suites | a local server offering ECDHE |
| `CERT_EXPIRED` | `expired.badssl.com` (expired 2015) | a 90-day local certificate |
| `CERT_EXPIRING` | local certificate with 5 days left | a 90-day local certificate |
| `CHAIN_INVALID` | local self-signed certificate | `github.com` |
| `WEAK_KEY` | local RSA-1024 certificate | a 90-day local certificate |
| `SHA1_SIGNATURE` | local certificate signed with SHA-1 | a 90-day local certificate |
| `NO_HSTS` | local server sending no header | local server sending `max-age=31536000` |
| `SHORT_HSTS` | local server sending `max-age=100` | local server sending one year |
| `HSTS_INCONSISTENT` | local server sending the header on one connection and not the next | local server sending one year |

`SHA1_SIGNATURE` reads the leaf, and the chain the server actually sent when the
interpreter exposes it (`SSLSocket.get_unverified_chain()`, Python 3.13+). Where it does
not, the result carries `chain_visible: false` and the reason, so a leaf-only run cannot
be mistaken for a clean chain.

The difference is visible on one host:

```
# on Python 3.14 (the deployed service)
GET /audit?host=sha1-intermediate.badssl.com
  "chain_visible": true, "chain_links": 1
  SHA1_SIGNATURE: chain link 1 (COMODO SSL CA) sha1WithRSAEncryption

# on Python 3.10
  "chain_visible": false, "chain_note": "this interpreter has no get_unverified_chain"
  no SHA1_SIGNATURE; CHAIN_INVALID only
```

```
jq '.passed, .total, .controls' results/controls.json
```

## Fire rates across runs

A check that fires on real hosts and then stops firing is the same disease as a
check that cannot fire: the tool keeps reporting what it used to find. `measure.py`
appends every run to `results/history.json` and flags any check that fired in an
earlier run and fires on nothing in the current one.

```
jq '.history' results/measurement.json
jq '.runs | length' results/history.json
```

21 runs are recorded so far. `TLS_BELOW_12`, `NO_FORWARD_SECRECY`, `CERT_EXPIRING`,
`NO_HSTS` and `SHORT_HSTS` fired in all nineteen. `HSTS_INCONSISTENT` fired in five of the
nineteen (`paypal.com`, whose edge answers the header read differently per connection),
which is why it is reported as intermittent rather than as a clean result. `CERT_EXPIRED`,
`CHAIN_INVALID`, `WEAK_KEY`, `SHA1_SIGNATURE` and `WEAK_CIPHER` fired in none of them,
which is expected on a clean internet and is exactly why each of those has a control
that makes it fire on purpose.

## A name with no DNS record is not a host that refused

```
python3 -c "import measure, kavacham; print(measure.not_resolves(kavacham.audit('nic.in', 443, 5)))"   # True
```

The measurement counts these apart, in `hosts.unresolved` rather than `hosts.unreachable`, because
the fix is different: a host that refuses is a fact about the host, a name that does not resolve is a
defect in the fixed list. `nic.in` sat in that list for seven runs before anyone asked which of the two
it was. `measure.py --selfcheck` proves the classification on the three error strings it must separate:
no such name, a timeout, and a refused connection.

## What an unreachable host reports now

```
python3 kavacham.py audit this-host-does-not-exist-9x.invalid; echo "exit $?"
#   not graded
#   no TLS handshake completed: connection error: [Errno -2] Name or service not known
#   exit 2
python3 kavacham.py audit nope.invalid --fail-on F; echo "exit $?"   # 1: below every floor
```

Until 2026-12-29 this printed `grade F  score 0/100` and exited 0. Two things were
wrong with that: a grade was being published about a host the tool never measured, and
the synthetic `UNREACHABLE` finding was not in the rubric, so the page's promise that a
grade can be re-added from the published checks did not hold for it. The old behaviour
is left in the sections above as history, because the entries that describe it are about
checks that used to fail, not about what the tool prints today.

## The host set's own record

```
jq '.changes' results/hostset.json                 # every change, newest first
python3 scripts/render_figures.py --check          # fails if the record and the measured set disagree
```

The check is not decoration: putting `google.com` in the dropped list while it is still
measured makes it exit 1 with "google.com is recorded as dropped and is still in the
measured set".

## Which weak-cipher families are tested, and which are only named

```
python3 kavacham.py selftest | grep 'weak cipher'      # the naming half, offline
python3 controls.py | grep -E 'WEAK_CIPHER|3DES'        # the handshake half, where a 3DES suite exists
python3 -c "import ssl;print(ssl.OPENSSL_VERSION);c=ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER);c.set_ciphers('ALL:@SECLEVEL=0');print([x['name'] for x in c.get_ciphers() if 'DES' in x['name']])"
```

The third command is the honest measure of the limit: on OpenSSL 3.0.2 and on
Debian's OpenSSL 1.1.1w it prints an empty list, so no local server can offer 3DES
here and the handshake half of the check is proven on the NULL family only.

## What the endpoint does with the name you give it

```
python3 -c "import server; print(server.check_host('127.0.0.1'))"     # refused: not an IP
python3 -c "import server; print(server.resolve_public('localtest.me'))"  # refused: private address
python3 -c "import kavacham, socket
print(kavacham.tls_connect('example.org', 443, 5, addresses=['127.0.0.1'])[2])"  # connection refused, not DNS
```

The second command proves the address check; the third proves the pin, because the
name resolves fine and the connection still goes to the address it was given. When a
name has more than one address the probe tries each and reports the first one's
failure, with the count: `smtp.gmail.com` answers with `timed out (tried 2 addresses)`
rather than the IPv6 attempt's `Network is unreachable`, which was true of this
machine's routing and said nothing about the host.

## How the chain read landed, wrong turns included

Three attempts, two of which would have shipped as silent no-ops:

1. The first version assumed `get_unverified_chain()` returns certificate objects with
   `public_bytes()`. On the deployed runtime it returned nothing usable, and the result
   was an empty chain - which reads exactly like "this server sends no chain".
2. The second version stopped guessing and put the reason in the response. It came back
   `public_bytes raised AttributeError: 'bytes' object has no attribute 'public_bytes'`:
   the runtime hands back DER bytes.
3. The third accepts either shape, and the chain appeared.

The lesson is the middle step. A behaviour that fails silently and a behaviour that works
look identical in the output; a behaviour that fails and says why is a one-line fix.
`chain_visible: false` plus `chain_note` exists so a leaf-only run can never be read as a
clean chain.

The regression test is `chaincheck.py`, run by CI on 3.13+ in both directions: a SHA-1
intermediate is named as `chain link 1`, and `github.com` reads its chain and stays quiet.
Where the runtime cannot do it, the script exits 2 and the job raises a warning saying
why - a skip that says why, not a skip that looks like a pass.

## A host that moves between runs

Fire rates catch a check that stops working. They do not catch a host whose grade
drops while every check still fires somewhere. Each run therefore records every host's
grade and reachability, and the next run reports what moved:

```
jq '.history.host_changes' results/measurement.json
```

The detector has its own control, because a regression detector that cannot detect is
the same disease one level up:

```
python3 measure.py --selfcheck
```

It feeds a synthetic previous run with a dropped grade, a host that stopped answering
and a host that came back, and checks that each is reported and that an unchanged run
reports nothing. It also separates an intermittent check from a regression: a check that
fired on one run and not the next is reported as intermittent, and only a check that
fired on every one of the last three runs and then fired on nothing is called a
regression. That distinction came from watching the detector cry wolf on
`HSTS_INCONSISTENT`, which comes and goes with paypal.com's edge. Seven cases, no
network, and CI runs it with the offline job.

## Every figure, with the file it lives in

`results/figures.json` is generated by `scripts/render_figures.py` and holds one entry per
published number: the value, the file, the key inside it, and the value read back from
that file. Four entries are not derivable from a file - the selftest case count, the CI
chain checks, the rate limit and the uidai.gov.in grade - and each says where it comes
from instead.

```
python3 scripts/render_figures.py
python3 scripts/render_figures.py --check   # fails if the committed file is stale
```

29 figures: 25 derivable from a file, 4 stated with their source.
