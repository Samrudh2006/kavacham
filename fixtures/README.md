# Test certificates

These exist so `controls.py` can prove each certificate check fires without
depending on the internet. They are self-signed test material; nothing here is a
secret and none of it is trusted by anything.

| file | what it is |
| --- | --- |
| `valid.pem` / `.key` | 2048-bit RSA, 90 days, `SAN IP:127.0.0.1, DNS:localhost` |
| `expiring.pem` / `.key` | the same, issued with 5 days |
| `weakkey.pem` / `.key` | 1024-bit RSA, 90 days |
| `sha1.pem` / `.key` | 2048-bit RSA signed with SHA-1 |
| `expired.pem` / `.key` | issued 2014-01-01, expired 2015-01-01, by the test CA below |
| `ca.pem` / `.key` | the test CA that signed `expired.pem` |

Regenerate:

```
cd fixtures
openssl req -x509 -newkey rsa:2048 -keyout valid.key -out valid.pem -days 90 -nodes \
  -subj "/CN=localhost" -addext "subjectAltName=IP:127.0.0.1,DNS:localhost"
# expiring: the same with -days 5
# weakkey:  the same with -newkey rsa:1024
# sha1:     the same with -sha1
```

`expired.pem` needs a start and end date in the past, which `openssl req -x509`
cannot set, so it goes through a throwaway CA:

```
mkdir -p ca/newcerts && touch ca/index.txt && echo 1000 > ca/serial
openssl req -x509 -newkey rsa:2048 -keyout ca.key -out ca.pem -days 3650 -nodes -subj "/CN=kavacham test CA"
openssl req -new -newkey rsa:2048 -keyout expired.key -out expired.csr -nodes -subj "/CN=localhost"
openssl ca -batch -config ca.cnf -extensions v3 -in expired.csr -out expired.pem \
  -startdate 20140101000000Z -enddate 20150101000000Z
```

`ca.cnf` and the `ca/` working directory are build artifacts; only `ca.pem` and
`ca.key` are kept, because the server has to present the chain it signed.
