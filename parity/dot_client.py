"""dnspython's DNS over TLS client against our test server.

argv: port ca-file name type. Prints "rcode answer-rdata..." and the query's
wire length.
"""
import ssl
import sys

import dns.message
import dns.query

sys.stdout.reconfigure(newline="\n")
port, ca, name, rtype = int(sys.argv[1]), sys.argv[2], sys.argv[3], sys.argv[4]
q = dns.message.make_query(name, rtype, use_edns=0, pad=128)
ctx = ssl.create_default_context(cafile=ca)
r = dns.query.tls(q, "127.0.0.1", port=port, server_hostname="dns.test",
                  ssl_context=ctx, timeout=5)
answers = [rd.to_text() for rrset in r.answer for rd in rrset]
print(dns.rcode.to_text(r.rcode()), *answers)
print(len(q.to_wire()))
