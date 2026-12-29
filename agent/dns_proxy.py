import socket
from dnslib import DNSRecord, QTYPE, RR, A, AAAA, TXT, RCODE
from dnslib.server import BaseResolver, DNSServer

# NT6: Danh sách miễn chặn thống nhất với server (bao gồm dịch vụ cứu hộ & giáo dục)
ALWAYS_ALLOW = {
    "111.gov.vn",
    "tongdai111.vn",
    "chinhphu.vn",
    "moet.gov.vn",
    "olm.vn",
    "khanacademy.org",
    "wikipedia.org",
    "hocmai.vn",
    "vio.edu.vn",
    "police.gov.vn",
    "bocongan.gov.vn",
    "moh.gov.vn",
    "113.gov.vn",
    "114.gov.vn",
    "115.gov.vn",
}

DOH_PROVIDERS = {
    "dns.google",
    "cloudflare-dns.com",
    "dns.quad9.net",
    "doh.opendns.com",
    "mozilla.cloudflare-dns.com",
    "dns.adguard.com",
    "dns.nextdns.io",
    "1dot1dot1dot1.cloudflare-dns.com",
    "doh.cleanbrowsing.org",
    "dns.sb",
    "dns.controld.com",
    "doh.pub",
    "use-application-dns.net",
}

# F2: Cưỡng chế SafeSearch cho Google, Bing, DuckDuckGo, YouTube
SAFESEARCH_A = {
    "google.com": "216.239.38.120",
    "www.google.com": "216.239.38.120",
    "google.com.vn": "216.239.38.120",
    "www.google.com.vn": "216.239.38.120",
    "google.co.uk": "216.239.38.120",
    "www.google.co.uk": "216.239.38.120",
    "bing.com": "204.79.197.220",
    "www.bing.com": "204.79.197.220",
    "duckduckgo.com": "52.142.124.215",
    "www.duckduckgo.com": "52.142.124.215",
    "youtube.com": "216.239.38.120",
    "www.youtube.com": "216.239.38.120",
    "m.youtube.com": "216.239.38.120",
}

class SafeDNSResolver(BaseResolver):
    def __init__(self, blocked_domains=None, upstream="8.8.8.8", block_doh=True, safesearch=True, block_page_ip="127.0.0.1", on_event=None):
        self.blocked_domains = {d.lower().strip(".") for d in (blocked_domains or [])}
        self.upstream = upstream
        self.block_doh = block_doh
        self.safesearch = safesearch
        self.block_page_ip = block_page_ip
        self.on_event = on_event

    def update_rules(self, blocked_domains, block_doh=True, safesearch=True):
        self.blocked_domains = {d.lower().strip(".") for d in (blocked_domains or [])}
        self.block_doh = block_doh
        self.safesearch = safesearch

    def is_blocked(self, qname: str) -> tuple:
        q = qname.lower().strip(".")
        for safe in ALWAYS_ALLOW:
            if q == safe or q.endswith("." + safe):
                return False, ""
        if self.block_doh:
            for d in DOH_PROVIDERS:
                if q == d or q.endswith("." + d):
                    return True, "DoH bị chặn theo chính sách gia đình"
        for b in self.blocked_domains:
            if q == b or q.endswith("." + b):
                return True, f"Tên miền '{q}' thuộc danh sách hạn chế"
        return False, ""

    def resolve(self, request, handler):
        qname = str(request.q.qname).rstrip(".")
        qtype = request.q.qtype
        reply = request.reply()

        # Firefox DoH canary MUST return NXDOMAIN to disable DoH
        if self.block_doh and qname.lower().strip(".") == "use-application-dns.net":
            reply.header.rcode = RCODE.NXDOMAIN
            return reply

        blocked, reason = self.is_blocked(qname)
        if self.on_event:
            try:
                self.on_event(qname, blocked, reason)
            except Exception:
                pass
        if blocked:
            # NT4: Trả IP trang giải thích cục bộ kèm bản ghi TXT lý do
            if qtype == QTYPE.A:
                reply.add_answer(RR(qname, QTYPE.A, rdata=A(self.block_page_ip), ttl=60))
            elif qtype == QTYPE.TXT:
                reply.add_answer(RR(qname, QTYPE.TXT, rdata=TXT(reason), ttl=60))
            else:
                reply.header.rcode = RCODE.NXDOMAIN
            return reply

        if self.safesearch and qname.lower() in SAFESEARCH_A:
            if qtype == QTYPE.A:
                reply.add_answer(RR(qname, QTYPE.A, rdata=A(SAFESEARCH_A[qname.lower()]), ttl=300))
                return reply
            elif qtype == QTYPE.AAAA:
                return reply

        try:
            proxy_r = request.send(self.upstream, 53, timeout=2)
            return DNSRecord.parse(proxy_r)
        except Exception:
            reply.header.rcode = RCODE.SERVFAIL
            return reply

def start_dns_proxy(blocked_domains=None, port=53, fallback_port=5353, on_event=None):
    resolver = SafeDNSResolver(blocked_domains=blocked_domains, on_event=on_event)
    for p in (port, fallback_port):
        try:
            server = DNSServer(resolver, port=p, address="127.0.0.1")
            server.start_thread()
            print(f"[OGK-DNS] Đang chạy DNS proxy tại 127.0.0.1:{p} (SafeSearch + chống DoH + NT4).")
            return server, resolver, p
        except PermissionError:
            continue
        except OSError:
            continue
    return None, resolver, None
