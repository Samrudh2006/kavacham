# FACTS

Every number on the page, with the command that reproduces it. Run from a clone on
2026-12-27; the measurement below was generated at `2026-12-27T04:36:49Z`.

## The host list

24 public hosts, fixed in `measure.py`, audited live. 22 completed a handshake;
`uidai.gov.in` and `nic.in` did not.

```
python3 measure.py
jq '.hosts' results/measurement.json
```

## Grade distribution

A+ 13, A 4, B 2, C 3 over the 22 hosts that answered. Unreachable hosts are not graded.

```
jq '.grades' results/measurement.json
```

## Findings

15 findings across 11 hosts.

| check | fired on | cost each |
| --- | --- | --- |
| `TLS_BELOW_12` | 4 hosts | -30 |
| `NO_HSTS` | 8 hosts | -10 |
| `SHORT_HSTS` | 1 host | -5 |
| `HSTS_INCONSISTENT` | 1 host | -5 |
| `CERT_EXPIRING` | 1 host | -10 |

```
jq '.by_check' results/measurement.json
```

The four hosts that still completed a TLS 1.1 handshake:
`adityauniversity.in`, `google.com`, `cloudflare.com`, `example.org`.

```
jq '.hosts_with.legacy_tls' results/measurement.json
```

No host accepted a weak cipher suite (RC4, 3DES, DES, NULL, EXPORT, aNULL, eNULL, MD5).

```
jq '.hosts_with.weak_cipher' results/measurement.json
```

## Determinism

Every host is audited twice in the same run. 0 of 24 differed between the two passes.

```
jq '.determinism' results/measurement.json
```

This number was 1 before the tool was fixed. The first run recorded `paypal.com` as
`NO_HSTS` on the first pass and `SHORT_HSTS` on the second, because that edge answers
some connections with `Strict-Transport-Security: max-age=300` and some with no header.
The tool now reads the header twice and reports `HSTS_INCONSISTENT` when the two reads
disagree, instead of reporting whichever node it hit.

```
python3 kavacham.py audit paypal.com
```

## The rubric

Ten checks with fixed point costs, printed by the tool:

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

The MISP export carries 30 attributes (15 `hostname`, 15 `text`) covering the 15
findings on 11 hosts, and is read back before it is counted: 8 of 8 structural checks
pass.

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
