"""A small DNS over TLS server on dnspython, for our client.

argv: cert key count. Prints its port, then answers COUNT connections: every
A query gets 192.0.2.53, padded to 468 octets (RFC 8467).
"""
import socket
import ssl
import struct
import sys

import dns.message
import dns.rrset

sys.stdout.reconfigure(newline="\n")
cert, key, count = sys.argv[1], sys.argv[2], int(sys.argv[3])
ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
ctx.load_cert_chain(cert, key)
srv = socket.socket()
srv.bind(("127.0.0.1", 0))
srv.listen(5)
print(srv.getsockname()[1], flush=True)


def read_exactly(conn, n):
    buf = b""
    while len(buf) < n:
        chunk = conn.recv(n - len(buf))
        if not chunk:
            return None
        buf += chunk
    return buf


for _ in range(count):
    raw, _ = srv.accept()
    with ctx.wrap_socket(raw, server_side=True) as conn:
        while True:
            head = read_exactly(conn, 2)
            if head is None:
                break
            q = dns.message.from_wire(read_exactly(conn, struct.unpack("!H", head)[0]))
            r = dns.message.make_response(q, pad=468)
            name = q.question[0].name
            r.answer.append(dns.rrset.from_text(name, 60, "IN", "A", "192.0.2.53"))
            wire = r.to_wire()
            conn.sendall(struct.pack("!H", len(wire)) + wire)
