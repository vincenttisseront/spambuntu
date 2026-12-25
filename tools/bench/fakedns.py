"""DNS simulé du banc : répond avec /bench/zone.json ({"nom": {"TYPE": ["valeur", ...]}}), relu à chaque requête."""
import json, socketserver, threading
import dns.flags, dns.message, dns.rcode, dns.rdatatype, dns.rrset


def answer(data):
    query = dns.message.from_wire(data)
    reply = dns.message.make_response(query)
    reply.flags |= dns.flags.RA | dns.flags.AA
    try:
        zone = json.load(open("/bench/zone.json"))
    except (OSError, ValueError):
        zone = {}
    q = query.question[0]
    name, rtype = str(q.name).rstrip(".").lower(), dns.rdatatype.to_text(q.rdtype)
    records = zone.get(name)
    if records is None:
        reply.set_rcode(dns.rcode.NXDOMAIN)
    else:
        for kind in ([rtype] if rtype in records else ["CNAME"]):
            values = records.get(kind, [])
            if kind == "TXT":
                values = [" ".join('"%s"' % v[i:i + 250].replace('"', '\\"') for i in range(0, len(v), 250)) for v in values]
            if values:
                reply.answer.append(dns.rrset.from_text(q.name, 60, "IN", kind, *values))
    return reply


class UDP(socketserver.BaseRequestHandler):
    def handle(self):
        data, sock = self.request
        try:
            sock.sendto(answer(data).to_wire(max_size=4096), self.client_address)
        except Exception as exc:  # noqa: BLE001
            print(exc, flush=True)


class TCP(socketserver.StreamRequestHandler):
    def handle(self):
        size = int.from_bytes(self.rfile.read(2), "big")
        out = answer(self.rfile.read(size)).to_wire()
        self.wfile.write(len(out).to_bytes(2, "big") + out)


socketserver.ThreadingTCPServer.allow_reuse_address = True
threading.Thread(target=socketserver.ThreadingTCPServer(("127.0.0.1", 53), TCP).serve_forever, daemon=True).start()
socketserver.ThreadingUDPServer(("127.0.0.1", 53), UDP).serve_forever()
