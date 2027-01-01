# kavacham against testssl.sh

kavacham grades a host's TLS and HSTS against a published rubric. `testssl.sh` is the field's
reference: it implements the published SSL Labs rating guide, so it is the comparator because
it is the standard, not because it is easy to beat.

## What it costs to install

`testssl.sh` is not a package. It is `git clone --depth 1 https://github.com/drwetter/testssl.sh`
plus `bash` and `openssl`. That is the honest install story and it is why the method below says
which build was used: 3.3dev, commit `f14f6610b86fa76735ec935a9b9d165e1eec51ee`.

## Method

- Hosts: three ordinary sites and ten `badssl.com` hosts built to fail in specific ways. Each
  was probed from this machine on 1 January 2027 between 14:42 and 15:10 IST; every row in
  `results/comparison.json` carries its own `probed_at`.
- The baseline ran in **full** mode (`testssl.sh --quiet --jsonfile`), 240 seconds per host,
  because `overall_grade` is emitted only by a complete run - a scoped `-p -S -c -h` run
  produces 170 entries and no grade at all, which was measured rather than assumed.
- Only the checks kavacham claims are compared: protocol versions offered, certificate expiry,
  chain validity, HSTS, weak ciphers.
- Where a full run did not complete, a scoped run of the same sections was made and is reported
  separately, in its own table, with its own timings.
- kavacham's column is the current engine, re-measured for every host after the fixes below, one
  host at a time. That detail matters: probing four hosts concurrently produced short reads - a
  missing `TLS_BELOW_12` finding moved `self-signed.badssl.com` from F to C - so the column was
  measured serially and the affected rows re-measured by hand.

## The baseline in full mode

| host | baseline | seconds | kavacham | what the baseline did |
| --- | --- | --- | --- | --- |
| github.com | **A+** | 85 | A+ (100/100) | completed, grade produced |
| 3des.badssl.com | none | 10 | ungraded, `no_handshake` | completed, no grade: `Fatal error: Can't connect to 104.154.89.105:443` (exit 246) |
| example.com | none | 240 | C | did not complete, timed out at 240 s |
| www.cloudflare.com | none | 240 | A+ | did not complete, timed out at 240 s |
| expired.badssl.com | none | 240 | F | did not complete, timed out at 240 s |
| self-signed.badssl.com | none | 240 | F | did not complete, timed out at 240 s |
| wrong.host.badssl.com | none | 240 | F | did not complete, timed out at 240 s |
| tls-v1-0.badssl.com | none | 240 | C | did not complete, timed out at 240 s |
| tls-v1-1.badssl.com | none | 240 | C | did not complete, timed out at 240 s |
| sha1-intermediate.badssl.com | none | 240 | F | did not complete, timed out at 240 s |
| no-common-name.badssl.com | none | 240 | F | did not complete, timed out at 240 s |
| untrusted-root.badssl.com | none | 240 | F | did not complete, timed out at 240 s |
| rc4.badssl.com | none | 240 | ungraded, `no_handshake` | did not complete, timed out at 240 s |

One grade in thirteen rows. That is the finding about this machine, not about the hosts: given
240 seconds each, eleven hosts still did not finish, and one more could not be connected to at
all. github.com completes in 62 s idle and 85 s here; the `badssl.com` hosts do not complete a
`--fast` run in 55 s from this box.

## The baseline in scoped mode, where it completed

| host | seconds | checks compared | agreement |
| --- | --- | --- | --- |
| example.com | 64 | TLS 1.0/1.1 offered (both: yes), expiry (both: not expired, 52 days), chain (both: valid), HSTS (both: absent) | 4 of 4 |
| www.cloudflare.com | 57 | TLS 1.0/1.1 offered (both: no), expiry (both: not expired, 87 days), chain (both: valid), HSTS (both: present, 365 days) | 4 of 4 |

Eight checks on two hosts, eight agreements. This is the only part of the comparison where the
two tools can be read side by side, and on it they do not disagree.

## Where the baseline wins

**A host that will not speak TLS 1.2 at all.** `rc4.badssl.com` and `3des.badssl.com` offer only
obsolete configurations. kavacham reports `reachable: false` with the cause named -
`tls error: SSLV3_ALERT_HANDSHAKE_FAILURE` - and, since the fix below, `graded: false` with
`not_graded_kind: no_handshake`. testssl produces a grade for such a host. A reader wants the
grade, so this is a gap, but it is a gap in **output shape**, not in detection: the tool knows
the host is unusable and says why, it just does not turn that into a letter.

The fix, named and not yet made: a handshake failure with a named cause should map to **F with
that cause as the reason**, not to "ungraded". That is a product decision about what a grade
means, and it belongs to whoever owns the rubric.

## The defect this comparison found, and the two fixes

Repeating a run exposed it: `tls-v1-0.badssl.com`, a host whose only purpose is accepting TLS
1.0, **graded A in one run out of seven**. The legacy probe timed out, the audit read "no
handshake" as "protocol not accepted", and a timeout became a clean grade.

Two commits fix it:

1. `71279d1` - `error_kind()` separates `no_answer` (a timeout) from `refused` (a TLS error) from
   `unreachable` (DNS, routing). The legacy probe now has three states, and a probe that got no
   answer leaves the host **ungraded** rather than graded well, with the reason recorded.
2. `d218b17` and `8ffac1b` - the ungraded kind is a closed set (`no_handshake`, `unreachable`,
   `probe_no_answer`) that raises on an unmapped value, and the legacy probe is repeated three
   times: **if any attempt completes a legacy handshake the host accepts legacy TLS**, and only
   when none succeed does a refusal mean anything.

After the fix: `tls-v1-0.badssl.com` and `tls-v1-1.badssl.com` returned **C with all three
attempts accepted in three consecutive runs each**. Those clean runs are not the proof - a rate
of one in seven would not show up in three - **the proof is the code path plus the selftest
cases that walk it**: a synthetic `no_answer` through the same decision, an unmapped kind
raising, and the aggregation of repeated attempts. `python3 kavacham.py selftest` runs 56 cases.

## What this does not claim

- It does not claim kavacham beats testssl. One graded row out of thirteen is not a comparison
  of grading, and the paragraph above says where the baseline is better.
- It does not claim the eleven timeouts say anything about those hosts. They are a fact about
  this machine's egress to `badssl.com`, measured at 240 s per host, and a reader on a normal
  connection will get different rows.
- It does not claim the eight agreements generalise. Two hosts, four checks each, on the
  sections a scoped run reaches.

## Reproduce

```bash
git clone https://github.com/Samrudh2006/kavacham && cd kavacham
git clone --depth 1 https://github.com/drwetter/testssl.sh /tmp/testssl
python3 scripts/compare_testssl.py --budget 100     # probe the next hosts that fit
python3 scripts/compare_testssl.py --report         # build results/comparison.json and print the table
python3 kavacham.py selftest                        # the logic, offline
```
