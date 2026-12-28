# kavacham

A TLS configuration auditor whose grading rubric ships inside the tool, so every
grade can be recomputed by hand from the findings.

Most TLS scanners give you a letter and keep the arithmetic. kavacham prints its
rubric (`python3 kavacham.py rubric`), applies it in the same run that probes the
host, and shows the deduction behind every point lost. Ten checks, fixed costs,
each with a stated reason.

Standard library only. Python 3.9+. No API key, no account, no paid service.

## What it does not share with the obvious alternatives

- **The rubric is the product.** `sslyze` and `testssl.sh` are excellent probes and
  both can be scripted, but their grades come from opinionated internal logic; the
  point arithmetic is not the thing you read first. Here the arithmetic is a dict in
  the source, printed by a subcommand, and the page's numbers are re-addable by a
  reader.
- **The HSTS header is read twice.** A load-balanced edge can answer two connections
  differently. On 2026-12-27 `paypal.com` did: `max-age=300` on one read, no header on
  the next. A single-read scanner reports whichever node it hit. kavacham reports
  `HSTS_INCONSISTENT` and says so.
- **Every run audits twice and compares**, so a grade that changes between passes is
  visible rather than hidden in a flaky single sample. The published determinism
  number is that comparison.
- **The legacy probe discriminates.** `discriminate.py` shows the difference on real
  hosts: three of five complete handshakes at TLS 1.0 and 1.1, two refuse with a
  protocol_version alert, and all five complete TLS 1.2. A refusal is recorded as a
  refusal, never as a finding, and a client that cannot ask is never counted as a
  server that refused.

## Install

```
git clone https://github.com/Samrudh2006/kavacham
cd kavacham
python3 kavacham.py --version
```

## Use

```
# one host
python3 kavacham.py audit github.com

# a list, with JSON and CSV output, failing if anything scores below A
python3 kavacham.py audit --hosts-file hosts.txt --json --csv out.csv --fail-on A

# the rubric
python3 kavacham.py rubric

# MISP export, with the export read back
python3 kavacham.py misp --from results/measurement.json --out results/misp-event.json --summary results/misp.json

# the measurement behind the published numbers
python3 measure.py
```

Output for one host:

```
$ python3 kavacham.py audit example.org

example.org:443  grade C  score 60/100
  TLSv1.3 TLS_AES_256_GCM_SHA384 256 bits, cert example.org from SSL Corporation, 57 days left
  -30  TLS_BELOW_12       TLS 1.0 or 1.1 accepted (accepted TLSv1.1)
  -10  NO_HSTS            No Strict-Transport-Security header (header absent)
```

`--fail-on A` exits non-zero when any host grades below A, so the tool drops into CI
as a gate rather than a report.

CI runs `python3 kavacham.py selftest`, which grades seven synthetic finding sets,
checks the score and the band for each, and exercises the offline logic that decides a
finding: a verification failure classified as a chain verdict, the two HSTS reads only
compared when both succeeded, the cipher string keeping its weak list, and the
certificate parser on real DER whose validity window has closed. It needs no network,
so a red build means the arithmetic or a parser broke, not that a host was down.

## The rubric

| check | cost | meaning |
| --- | --- | --- |
| `CHAIN_INVALID` | -50 | the default trust store rejected the chain |
| `CERT_EXPIRED` | -40 | certificate expired or not yet valid |
| `TLS_BELOW_12` | -30 | TLS 1.0 or 1.1 completed a handshake |
| `WEAK_CIPHER` | -25 | RC4, 3DES, DES, NULL, EXPORT, aNULL, eNULL or MD5 accepted (only when the local OpenSSL can offer one) |
| `WEAK_KEY` | -20 | RSA key under 2048 bits |
| `SHA1_SIGNATURE` | -20 | certificate signed with SHA-1 |
| `NO_FORWARD_SECRECY` | -15 | negotiated suite is not ephemeral |
| `CERT_EXPIRING` | -10 | under 14 days left |
| `NO_HSTS` | -10 | no Strict-Transport-Security header on either read |
| `SHORT_HSTS` | -5 | HSTS max-age under six months |
| `HSTS_INCONSISTENT` | -5 | the two reads of the header disagreed |

Grades: A+ 95+, A 85+, B 70+, C 55+, D 40+, F below. Score is `100 - deductions`,
floored at 0.

## Measured

From `measure.py` on 2026-12-28T17:33:58Z over 24 real public hosts, each audited
twice with eight hosts in flight (6.4 s wall clock): 23 answered, grades A+ 13 / A 4 /
B 3 / C 3, 17 findings across 12 hosts, 4 hosts still accept TLS 1.1. Grade and score
matched on all 24 between the two passes; one host, `paypal.com`, named a different
finding on the second pass because its edge answers the HSTS read differently per
connection, which is the reason that check exists. MISP export 30 attributes read back
8/8. The same numbers with the commands that reproduce them are in [FACTS.md](FACTS.md).

`controls.py` proves the other direction, and it is the part that makes the rest
believable: every check in the rubric gets an input built to fire it and, where it
matters, an input built not to. Most of those inputs are local servers this script
starts itself, with the certificate, the protocol ceiling, the cipher list and the HSTS
header chosen on purpose, so the answer does not depend on the internet being in the
mood. 14 of 14 controls pass and 11 of 11 checks are proven in 1.5 s, and CI runs it.

A check that could not be asked is not a pass. The weak-cipher probe offers only the
weak suites the local OpenSSL has, and the measurement records how many that was (18
here, the NULL family). Ubuntu's OpenSSL 3 is built without RC4 and 3DES, so those
suites are reported as untested rather than as clean.

## Caveat worth knowing before you trust a grade

The TLS 1.0/1.1 probe runs at OpenSSL `SECLEVEL=0`, because a default OpenSSL 3
client will not offer those versions at all. `TLS_BELOW_12` therefore means "this
server will still complete a handshake at that version with a client that asks",
not "a modern browser would". That is the condition a downgrade tool exploits, but
it is a weaker claim than "users are being served TLS 1.1", and the difference
should be kept in mind when the finding lands in a report.

## Interop

Findings export as a MISP event: one `hostname` attribute per finding for searching
by host, one `text` attribute carrying the finding and its detail, tagged
`kavacham:<CHECK>`. The export is parsed back and structurally checked before the
count is published.

Sigma is not emitted. A configuration audit is a point-in-time probe with no log
line behind it, so a Sigma rule would be a claim the tool cannot support.

## Layout

```
kavacham.py    the auditor: probes, rubric, grading, MISP export
measure.py     the measurement behind the published numbers
controls.py    every certificate check, on a host built to be wrong
discriminate.py  offers TLS 1.0/1.1/1.2 one version at a time, to show refusals are real
hsts_reads.py  reads one host's HSTS header several times, to show the spread
results/       measurement.json, misp.json, misp-event.json, hsts-reads.json,
               probe-discrimination.json (the page reads these)
index.html     the page
app.js         renders every figure from results/
FACTS.md       the numbers with reproducing commands
```

## Licence

MIT. See [LICENSE](LICENSE).
