# dns-backend-dot

DNS over TLS (RFC 7858) for [dns-protocol](https://github.com/egao1980/dns-protocol):
the Android "Private DNS" model. Queries go to port 853 over TLS
(io-socket/tls, cl-stack-ssl's OpenSSL), the server's certificate is checked
against its name, and nothing is sent in clear unless you ask for it.

```lisp
(asdf:load-system "dns-backend-dot")

(let ((r (dns-backend-dot:make-dot-resolver
          '(("dns.quad9.net" :addresses ("9.9.9.9" "149.112.112.112"))
            ("one.one.one.one" :addresses ("1.1.1.1" "1.0.0.1"))))))
  (dns-protocol:resolve "example.com" :mx :resolver r))
```

Loading the system does not touch `*dns-resolver*`; bind or set it to a
DoT resolver to make it the default.

## Servers

A server is a name, `("name" :addresses (…) :port 853 :pins (…))`, or a
`dot-server` (`make-dot-server`).

- The name is the authentication name (RFC 8310 §8): sent as SNI, checked
  against the certificate (chain and name).
- `:addresses`: bootstrap IPs. With them the resolver's own name needs no
  plain DNS lookup. Without them the name is dialled (the OS resolves it).
- `:pins`: SPKI SHA-256 pins, base64 (RFC 7858 §4.2, the RFC 7469 form). The
  server's key must be one of them. `spki-pin` computes one from a
  certificate file or DER octets, with crypto-protocol; it matches
  `openssl x509 -pubkey | openssl pkey -pubin -outform der | openssl dgst -sha256 -binary | base64`.
- `:certificate-address`: an IP the certificate must also list as an IP
  address entry (the name is still checked). Set by DDR, below.

## Designated resolvers (DDR, RFC 9462)

With dns-backend-dot loaded, `dns-protocol:make-designated-resolver` turns a
`dot-designation` (from `discover-designated-resolvers`, or used by
`make-ddr-resolver`) into a `dot-resolver`: the TargetName as the server name,
its port and addresses.

- `:verified`: privacy `:strict` whatever the caller asked; the certificate
  must name the TargetName and list the plain resolver's IP (RFC 9462 §4.2).
- `:opportunistic`: privacy `:opportunistic`, same checks; when they fail the
  query goes on encrypted with a `dns-privacy-downgrade`.
- Other keys go to `make-dot-resolver`.

```lisp
(make-ddr-resolver plain "192.168.1.1" :initargs '(:timeout 2))
```

## Options (`make-dot-resolver`)

| Key | |
|-----|--|
| `:ca-file` | trust these CAs instead of the OS store |
| `:certificate`, `:key`, `:password` | client certificate (mutual TLS) |
| `:pins` | pins for every server without its own |
| `:padding` | query padding block, default 128 (RFC 7830 / 8467); NIL for none |
| `:privacy` | `:strict` (default) or `:opportunistic` |
| `:fallback` | plain resolver for opportunistic mode |
| `:cache` | `nil` (default), `t` or a `dns-protocol:dns-cache`: dns-protocol's answer cache *(0.3.0)* |
| `:timeout`, `:attempts`, `:lifetime`, `:rotate`, `:search`, `:ndots` | as `dns-protocol:server-resolver` |

The failover across servers, retries, search list, padding and privacy modes
are dns-protocol's `server-resolver` (0.3.0); this backend implements its
`resolver-exchange`.

**Privacy.** Strict mode (RFC 8310 §5): a server that does not authenticate
is a failure; the query never goes out in clear, and a `:fallback` is an
error. Opportunistic mode, only when asked: an authentication failure goes on
encrypted but unchecked, and when every server failed the `:fallback`
resolver is asked. Each step warns with `dns-privacy-downgrade`.

**Connections.** One TLS connection per server, kept and reused (RFC 7766).
Queries on it are pipelined: each gets its own id and the answers are matched
by id in whatever order they come (RFC 7858 §3.3). Threads share the
connection. A reused connection the server closed meanwhile is redialled
once. `query-pipelined` sends a list of queries before reading any answer.
`close-dot-resolver` closes the connections.
Ids come from dns-protocol's `random-message-id` (a CSPRNG). Every waiter
on a connection is woken when an answer is filed or the connection dies; a
failed call drops the ids it sent. `dot-resolver-in-flight` counts the
queries still in flight. A reply with no question is taken only as a bare
FORMERR / NOTIMP / SERVFAIL / REFUSED.

## Conditions

dns-protocol's: `dns-tls-authentication-error` (untrusted chain, wrong name),
`dns-tls-pin-error`, `dns-tls-error` (handshake), `dns-transport-error`
(connection refused or lost, mutual TLS refused), `dns-timeout`. Each failed
exchange is announced with `dns-exchange-failed`; when every server failed,
`dns-no-nameservers` lists them.

## Tests

A loopback DoT server inside the suite (io-socket `tls-accept`, a test CA in
`tests/certs/`) answers from a small zone: padding on the wire, reuse,
pipelining out of order, threads on one connection, wrong name, untrusted CA,
pins, mutual TLS, failover from a dead server, timeouts, strict and
opportunistic mode, search list, DDR designations (verified and
opportunistic).

Live queries to Cloudflare and Quad9 only with `DNS_LIVE_TESTS=1`.

## Not yet

- DNS over QUIC (RFC 9250).
- Authentication name as an IP address (SNI is a host name).

## Changes

- 0.4.1: the client handshake is io-socket's `wrap-tls-client` (one call, both transports); io-socket 0.15.0 floor (#13).
- 0.4.0: `make-designated-resolver` for `dot-designation` (DDR, RFC 9462); `:certificate-address` on servers; dns-protocol 0.11.0, cl-stack-ssl 3.5.9.19 floors (#11).
- 0.4.0: the client handshake runs over cl+ssl's Lisp BIO where the socket has no descriptor, so the backend and its tests run on Miser, CCL and the other non-SBCL Lisps; io-socket 0.13.0 floor (#6).
- 0.3.0: `:cache` (#8); responses checked with dns-protocol's `response-matches-query-p`, local copy dropped, dns-protocol 0.9.0 floor (#9).
- 0.2.0: all waiters woken on hand-over and on a dead connection; ids of a failed call no longer leak (#3); CSPRNG ids (dns-protocol 0.4.0); question-less replies refused unless bare errors; `dot-resolver-in-flight`; locks and condition variables from concurrency-protocol.
- 0.1.0: first release.
