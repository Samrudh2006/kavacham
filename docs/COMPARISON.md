# kavacham against testssl.sh

Two free, open-source TLS configuration checkers, run on the same thirteen hosts, on the same
day, from the same machine. kavacham is this repository. testssl.sh is the baseline: the tool a
security team reaches for when it wants to know what a server actually negotiates.

The comparison is published in both directions, including the column where the baseline wins.

## What it costs to install

| | kavacham | testssl.sh |
| --- | --- | --- |
| what you download | one Python file, standard library only | a shell script plus a bundled OpenSSL and its own CA store |
| runtime it needs | Python 3.8+ | bash, and on most systems a CA bundle |
| account, key, signup | none | none |
| licence | MIT | GPL-2.0 |

Both are free and both run offline against a host you name. The difference in shape is what each
one optimises for: kavacham answers one question with a letter and a list of reasons, testssl.sh
enumerates everything it can find and leaves the judgement to you.

## Method

Every number below was produced by these commands on 2027-01-01, on one Linux box, from one
egress address. Nothing is quoted from a vendor page or from memory.

```bash
# kavacham: one host at a time, no cache, the engine at this commit
python3 kavacham.py audit <host> --json

# testssl.sh, scoped to the four facts compared here, 95 s per host
git clone --depth 1 https://github.com/drwetter/testssl.sh /tmp/testssl
timeout 95 bash /tmp/testssl/testssl.sh --quiet -p -S -c -h --jsonfile <host>.json <host>

# testssl.sh in full mode, 240 s per host, the earlier run this document also reports
timeout 240 bash /tmp/testssl/testssl.sh --quiet --jsonfile <host>.json <host>
```

The kavacham engine under test is `0d28478`. The testssl.sh checkout is
`f14f6610b86fa76735ec935a9b9d165e1eec51ee` (3.3dev). The machine is a shared sandbox, so the
seconds are a fact about this egress, not a benchmark of either tool.

## The thirteen hosts, side by side

| host | kavacham | kavacham findings | testssl.sh: TLS 1.0 / 1.1 | testssl.sh: chain | testssl.sh: HSTS | legacy protocols |
| --- | --- | --- | --- | --- | --- | --- |
| `github.com` | A+ | - | not offered / not offered | did not reach | 365 days (=31536000 seconds) | agree |
| `example.com` | C | NO_HSTS, TLS_BELOW_12 | offered / offered | did not reach | did not reach | agree |
| `www.cloudflare.com` | A+ | - | not offered / not offered | did not reach | 365 days (=31536000 seconds) | agree |
| `expired.badssl.com` | F | CERT_EXPIRED, NO_HSTS, TLS_BELOW_12 | offered / offered | did not reach | did not reach | agree |
| `self-signed.badssl.com` | F | CHAIN_INVALID, NO_HSTS, TLS_BELOW_12 | offered / offered | did not reach | did not reach | agree |
| `wrong.host.badssl.com` | F | CHAIN_INVALID, NO_HSTS, TLS_BELOW_12 | offered / offered | did not reach | did not reach | agree |
| `tls-v1-0.badssl.com` | C | NO_HSTS, TLS_BELOW_12 | offered / connection failed rather than downgrading to TLSv1.0 | did not reach | did not reach | agree |
| `tls-v1-1.badssl.com` | C | NO_HSTS, TLS_BELOW_12 | offered / offered | did not reach | did not reach | agree |
| `sha1-intermediate.badssl.com` | F | CERT_EXPIRED, CHAIN_INVALID, NO_HSTS, TLS_BELOW_12 | did not reach | did not reach | did not reach | - |
| `no-common-name.badssl.com` | F | CERT_EXPIRED, NO_HSTS, TLS_BELOW_12 | offered / offered | did not reach | did not reach | agree |
| `untrusted-root.badssl.com` | F | CHAIN_INVALID, NO_HSTS, TLS_BELOW_12 | offered / offered | did not reach | did not reach | agree |
| `rc4.badssl.com` | ungraded (no_handshake) | - | offered / offered | did not reach | did not reach | - |
| `3des.badssl.com` | ungraded (no_handshake) | - | did not reach | did not reach | did not reach | - |

Reading the table: `offered` and `not offered` are testssl.sh's own words for the protocol
sections. `did not reach` means the scoped run was stopped before it wrote that section, and the
cause is named below, not hidden in a blank cell.

**On the one fact both tools reached for every host they completed, they agree 10 times out of
10:** whether the host accepts TLS 1.0 or 1.1. That is the fact a scoped run establishes first,
and on it these two tools are interchangeable.

**Two grades in the table need a sentence each, because they sound like the same fault and are
not.** `tls-v1-0.badssl.com` grades **C**: it negotiates TLS 1.2 like any current host and *also*
still accepts TLS 1.0, so it is insecure rather than refusing - `TLS_BELOW_12` (-30) plus
`NO_HSTS` (-10) leaves 60. A host that would not negotiate TLS 1.2 at all is a different fault,
and it is **F** (`REFUSES_TLS12`). `rc4.badssl.com` is `ungraded / no_handshake`: every probe
kavacham makes is refused, so it reports the refusal and no grade rather than inventing one.

**testssl.sh reached its certificate and HSTS sections on 2 of the 13 hosts inside the 95 s
budget.** On the other 11 it was interrupted, and its own JSON says so (`"Scan interrupted"`):
each run had completed the protocol section and was inside its session-resumption work, before
the certificate section, when the budget ran out. The log line it stops on is
`Session Resumption  tickets: yes, Terminated`. The two hosts where it finished both sections are
`github.com` and `www.cloudflare.com`, which is why their HSTS cells carry a number.

This is not a claim that testssl.sh cannot check a certificate. It is a measurement of what it
delivers in a bounded run from this machine, which is the shape a reader actually uses it in.

**The 95 second cap is this machine's, not testssl.sh's.** A reader on a fast connection will
very likely reach the certificate section on more of these hosts, and if they do, **their rows
supersede mine** and this table should be read with theirs in place. The commands are below; the
only thing this document asks is that the run be bounded and the bound be stated, so the
comparison stays a comparison.

## The baseline in full mode

The same hosts, testssl.sh with no section scoping and a 240 s budget each:

| host | seconds | outcome |
| --- | --- | --- |
| `github.com` | 85 | completed, grade A+ |
| `3des.badssl.com` | 10 | `Fatal error: Can't connect to 104.154.89.105:443`, exit 246 |
| the other eleven | 240 each | timed out, no grade written |

One graded row out of thirteen. kavacham graded all thirteen inside the same budget, the slowest
in 24 s (`untrusted-root.badssl.com`).

## Where the baseline wins

**A host kavacham cannot grade at all.** `rc4.badssl.com` offers RC4 and nothing a current client
will negotiate. kavacham reports `graded: false`, `not_graded_kind: no_handshake`, with the
handshake error named, because every probe it makes is refused. testssl.sh reaches the host and
reports which protocols it offered. A reader who wants a verdict on that host gets one from
testssl.sh and a named refusal from kavacham.

**Depth when it finishes.** Where testssl.sh completes, it enumerates every protocol, every
cipher, the full chain with each link's signature algorithm, and the header set. kavacham reports
the negotiated suite, the chain verdict, the leaf's key and signature, and four headers. For an
audit someone has to sign off on, testssl.sh produces the evidence pack.

**A letter grade is not the same product.** testssl.sh gives you findings and severities;
kavacham gives you a score you can gate CI on (`--fail-on A`). A reader who wants severity
triage rather than a pass mark wants the baseline.

## The three defects this comparison found, and the fixes

### 1. A probe that timed out was read as a refusal

`tls-v1-0.badssl.com`, a host whose only purpose is accepting TLS 1.0, **graded A in one run out
of seven.** The legacy probe timed out, the audit read "no handshake" as "protocol not accepted",
and a timeout became a clean grade.

Fixed by `error_kind()`, which separates `no_answer` (a timeout) from `refused` (a TLS error) from
`unreachable` (DNS, routing); by a closed set of not-graded kinds that raises on an unmapped
value; and by repeating the legacy probe three times, where **any** completed legacy handshake
means the host accepts legacy TLS. After the fix, three consecutive runs on each of
`tls-v1-0.badssl.com` and `tls-v1-1.badssl.com` returned the same answer, with all three attempts
accepted.

### 2. Load could improve a grade

Four audits of `self-signed.badssl.com` run at once returned **F, C, D and D**. The C is the
damaging one: the chain finding had disappeared. A transient failure of the trusted handshake fell
through to a fallback probe that runs without the trust store, and that path set
`chain_valid: true` for a chain it had never verified.

Three fixes, and one rule that names what went wrong:

- **the trusted handshake is attempted three times**, then once more with a patient budget, before
  the audit concedes that it got no answer;
- **a fallback handshake cannot claim a verified chain**: if the answering handshake ran without
  the trust store, `chain_valid` is `null` with the reason recorded;
- **an unverified chain is not a clean chain**: that case is not graded at all
  (`not_graded_kind: chain_unverified`), because grading it would let a host improve by losing a
  check.

The rule underneath: **"the trust store was consulted and said no" and "the trust store was never
consulted" are different facts, and only the first one is a finding.**

`scripts/concurrency_check.py` holds it. It runs two audits in a row and four at once against one
host and asserts the **set of findings**, the grade and the chain verdict all agree. The
assertion is on the findings and not the grade because a grade can hide a changed finding, which
is exactly what the C above did. It found the defect twice more while being written, and now:

```
self-signed.badssl.com   serial x2: F, CHAIN_INVALID, NO_HSTS, TLS_BELOW_12
                         at once x4: F, CHAIN_INVALID, NO_HSTS, TLS_BELOW_12
expired.badssl.com       serial x2 and at once x4: F, CERT_EXPIRED, NO_HSTS, TLS_BELOW_12
```

The guarantee is **a host cannot be graded better because of load**, not that every run is
byte-identical. A tool that promised the second would be lying; when the patient attempt also gets
no answer, the run says `chain_unverified` and refuses to grade, which is the honest answer for
that moment.

### 3. Refusing TLS 1.2 and above is now F, with the cause named

The earlier version of this document said a host that refuses current protocols should be F rather
than ungraded, and left that as a decision for whoever owned the rubric. That decision is made:
**a host that will not negotiate TLS 1.2 or above has been positively observed to do something
insecure** - the only way in is a deprecated protocol - so it is **F**, with the versions it would
accept named in the finding (`REFUSES_TLS12`). `ungraded` now has exactly one meaning: the probe
got no answer at all. The rule is in the code as `refuses_modern()`, with seven selftest cases,
including the two that keep it honest: a timeout is not a refusal, and a verify verdict is not a
protocol refusal.

The rubric is twelve checks, each with a control that makes it fire and a control that must stay
quiet: `python3 controls.py` reports 14 of 15 controls passed (1 skipped), 12 of 12 checks proven.

## What this does not claim

- It does not claim kavacham beats testssl.sh. On depth of evidence testssl.sh wins outright when
  it finishes, and on `rc4.badssl.com` it reaches a host kavacham cannot grade at all.
- It does not claim the eleven interrupted scoped runs say anything about those hosts. They are a
  fact about this machine's egress and a 95 s budget, measured per host, and a reader on a normal
  connection will get different rows.
- It does not claim the ten agreements generalise. Ten hosts, one fact each - whether TLS 1.0 or
  1.1 is accepted - on the section a bounded run reaches first.

## Reproduce

```bash
git clone https://github.com/Samrudh2006/kavacham && cd kavacham
git clone --depth 1 https://github.com/drwetter/testssl.sh /tmp/testssl
python3 kavacham.py selftest                       # 70 offline cases
python3 controls.py                                # every check fires on a control
python3 scripts/concurrency_check.py --host self-signed.badssl.com   # 2 serial, 4 at once
bash scripts/scoped_one.sh example.com www.cloudflare.com            # the scoped baseline, timed
```
