Test PKI, made with the openssl CLI (100-year validity). Test use only.

- `ca.crt` / `ca.key`: the test CA
- `server.crt` / `server.key`: CN dns.test, SAN dns.test, localhost, 127.0.0.1 (signed by ca)
- `client.crt` / `client.key`: client certificate for mutual TLS (signed by ca)
- `other-ca.crt`, `rogue.crt` / `rogue.key`: dns.test signed by another CA (untrusted)

SPKI pin of server.crt: `openssl x509 -in server.crt -pubkey -noout | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`
