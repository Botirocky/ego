import json
import re
import socket
import ssl as ssl_lib
import time
import urllib.error
import urllib.request
from datetime import datetime, timezone
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..tool import ToolError, choice, line, required, table, tool

UA = "ego/0.1 (+https://github.com/Botirocky/ego)"
DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
TRACKING = re.compile(r"^(utm_\w+|fbclid|gclid|dclid|gbraid|wbraid|msclkid|mc_eid|mc_cid|igshid|yclid|_hsenc|_hsmi|mkt_tok|ref_src|twclid|ttclid|si)$", re.I)


def _domain(value: str) -> str:
    s = required(value, "domain").lower()
    if "://" in s:
        s = urlsplit(s).hostname or ""
    s = s.split("/")[0].split(":")[0].rstrip(".")
    try:
        s = s.encode("idna").decode()
    except UnicodeError:
        raise ToolError(f"Invalid domain: {value}") from None
    if not DOMAIN.match(s):
        raise ToolError(f"Invalid domain: {value}")
    return s


def fetch(url: str, *, max_bytes=2_000_000, timeout=10):
    req = urllib.request.Request(url, headers={"User-Agent": UA})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return r.status, r.geturl(), r.headers, r.read(max_bytes)
    except urllib.error.HTTPError as e:
        return e.code, url, e.headers, e.read(max_bytes)
    except (urllib.error.URLError, TimeoutError, OSError) as e:
        raise ToolError(f"Unreachable: {url} ({getattr(e, 'reason', e)})") from None


def records(d: str, rtype: str) -> list[str]:
    import dns.exception
    import dns.resolver

    r = dns.resolver.Resolver()
    r.lifetime = 6
    try:
        return [x.to_text() for x in r.resolve(d, rtype)]
    except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
        return []
    except dns.exception.Timeout:
        raise ToolError("The DNS query timed out") from None


@tool("dns", "roots", "DNS records", "domain", "A, AAAA, CNAME, MX, NS, TXT, SOA and CAA at once", line("domain", "Domain"), network=True)
def dns(domain):
    d = _domain(domain)
    rows = [(t, r[:120]) for t in ("A", "AAAA", "CNAME", "MX", "NS", "TXT", "SOA", "CAA") for r in records(d, t)]
    if not rows:
        raise ToolError(f"No DNS records for {d} (it does not exist or does not answer)")
    return f"{d}\n\n" + table(rows, ("type", "value"))


@tool("tls", "seal", "TLS certificate", "domain", "Issuer, validity, alternative names, TLS version",
      line("domain", "Domain"), line("port", "Port", "443"), network=True)
def tls(domain, port):
    d = _domain(domain)
    ctx = ssl_lib.create_default_context()
    try:
        with socket.create_connection((d, int(port)), timeout=8) as s, ctx.wrap_socket(s, server_hostname=d) as t:
            c = t.getpeercert()
            version, cipher = t.version(), t.cipher()[0]
    except ssl_lib.SSLCertVerificationError as e:
        raise ToolError(f"The certificate is NOT trusted: {e.verify_message}") from None
    except (OSError, ValueError) as e:
        raise ToolError(f"Could not open a TLS connection: {e}") from None
    expires = datetime.fromtimestamp(ssl_lib.cert_time_to_seconds(c["notAfter"]), timezone.utc)
    days = (expires - datetime.now(timezone.utc)).days
    subject = dict(x[0] for x in c["subject"])
    issuer = dict(x[0] for x in c["issuer"])
    san = [v for k, v in c.get("subjectAltName", ()) if k == "DNS"]
    rows = [("subject", subject.get("commonName", "")), ("issuer", f"{issuer.get('organizationName', '')} {issuer.get('commonName', '')}".strip()),
            ("valid from", c["notBefore"]), ("expires", f"{c['notAfter']} (in {days} days)"), ("TLS", f"{version}, {cipher}"),
            ("names", ", ".join(san[:12]) + (f" … +{len(san) - 12}" if len(san) > 12 else ""))]
    out = table(rows)
    if days < 14:
        out += f"\n\nWarning: expires in {days} days"
    return out


SECURITY_HEADERS = [
    ("strict-transport-security", "HSTS: reachable over https only"),
    ("content-security-policy", "CSP: where the page may load code from"),
    ("x-frame-options", "no framing (clickjacking protection)"),
    ("x-content-type-options", "no content-type sniffing"),
    ("referrer-policy", "what links reveal to other sites"),
    ("permissions-policy", "limits camera, microphone, location"),
]


@tool("http-headers", "facade", "HTTP headers", "domain", "Response headers and a security score", line("url", "URL"), network=True)
def http_headers(url):
    u = required(url, "URL")
    if "://" not in u:
        u = "https://" + u
    code, final, headers, _ = fetch(u, max_bytes=0)
    rows = [(k.lower(), v[:100]) for k, v in headers.items()]
    present = {k for k, _ in rows}
    score = []
    for k, what in SECURITY_HEADERS:
        ok = k in present or (k == "x-frame-options" and "frame-ancestors" in headers.get("content-security-policy", ""))
        score.append(("present" if ok else "MISSING", k, what))
    out = f"{code} {final}\n\n" + table(rows) + f"\n\nSecurity headers: {sum(s[0] == 'present' for s in score)}/{len(score)}\n" + table(score)
    leaks = [f"{k}: {headers[k]}" for k in ("server", "x-powered-by", "x-aspnet-version") if headers.get(k)]
    if leaks:
        out += "\n\nReveals versions: " + "; ".join(leaks)
    return out


@tool("mail-audit", "envelope", "Email domain audit", "domain", "MX, SPF, DMARC and DKIM: can mail be forged in this domain's name",
      line("domain", "Domain"), line("selector", "DKIM selector (optional)"), network=True)
def mail_audit(domain, selector):
    d = _domain(domain)
    mx = records(d, "MX")
    spf = [r.strip('"') for r in records(d, "TXT") if r.strip('"').lower().startswith("v=spf1")]
    dmarc = [r.replace('" "', "").strip('"') for r in records(f"_dmarc.{d}", "TXT") if "v=dmarc1" in r.lower()]
    rows = [("MX", ", ".join(mx) or "none")]
    advice = []
    if not spf:
        rows.append(("SPF", "none"))
        advice.append("No SPF: anyone can send mail as this domain")
    else:
        rows.append(("SPF", spf[0][:110]))
        last = spf[0].split()[-1]
        if last in ("+all", "all"):
            advice.append("SPF ends in +all: it accepts everything, as if there were no SPF")
        elif last == "?all":
            advice.append("SPF ends in ?all: neutral, it does not protect")
        if len(spf) > 1:
            advice.append("More than one SPF record, which makes all of them invalid")
    if not dmarc:
        rows.append(("DMARC", "none"))
        advice.append("No DMARC: receivers do not reject forged mail")
    else:
        rows.append(("DMARC", dmarc[0][:110]))
        policy = dict(x.strip().split("=", 1) for x in dmarc[0].split(";") if "=" in x).get("p", "").strip()
        if policy == "none":
            advice.append("DMARC p=none: it only monitors, it does not reject")
    if selector.strip():
        rows.append(("DKIM", "found" if records(f"{selector.strip()}._domainkey.{d}", "TXT") else "no such selector"))
    return table(rows) + ("\n\n" + "\n".join(advice) if advice else "\n\nSPF and DMARC are in order")


@tool("rdap", "registry", "Domain registration", "domain", "Registrar, dates, status, name servers (RDAP)", line("domain", "Domain"), network=True)
def rdap(domain):
    d = _domain(domain)
    code, _, _, data = fetch(f"https://rdap.org/domain/{d}")
    if code == 404:
        raise ToolError(f"No RDAP data for {d} (some registries, like .hu, do not offer RDAP)")
    try:
        j = json.loads(data)
    except json.JSONDecodeError:
        raise ToolError("The RDAP server did not return JSON") from None
    rows = [("domain", j.get("ldhName", d)), ("status", ", ".join(j.get("status", [])))]
    rows += [(e.get("eventAction", ""), e.get("eventDate", "")[:10]) for e in j.get("events", [])]
    for ent in j.get("entities", []):
        if "registrar" in ent.get("roles", []):
            name = next((v[3] for v in ent.get("vcardArray", [None, []])[1] if v[0] == "fn"), ent.get("handle", ""))
            rows.append(("registrar", name))
    rows.append(("name servers", ", ".join(n.get("ldhName", "") for n in j.get("nameservers", []))))
    return table(rows)


@tool("robots", "rules", "robots.txt and sitemap", "domain", "What it tells crawlers, and how many pages the sitemap lists",
      line("domain", "Domain"), network=True)
def robots(domain):
    d = _domain(domain)
    code, _, _, data = fetch(f"https://{d}/robots.txt", max_bytes=500_000)
    if code != 200:
        return f"No robots.txt ({code})"
    rows = [tuple(x.split(":", 1)) for x in data.decode(errors="replace").splitlines() if ":" in x and not x.lstrip().startswith("#")]
    rows = [(k.strip(), v.strip()) for k, v in rows]
    out = table(rows[:150])
    for sitemap in [v for k, v in rows if k.lower() == "sitemap"][:3]:
        try:
            out += f"\n\n{sitemap}: {fetch(sitemap, max_bytes=5_000_000)[3].count(b'<loc>')} URLs"
        except ToolError as e:
            out += f"\n\n{sitemap}: {e}"
    return out


@tool("url-inspect", "route", "URL inspector", "domain", "Parts, tracking parameters removed, defanged copy", line("url", "URL"))
def url_inspect(url):
    u = required(url, "URL")
    r = urlsplit(u if "://" in u else "https://" + u)
    params = parse_qsl(r.query, keep_blank_values=True)
    clean = [(k, v) for k, v in params if not TRACKING.match(k)]
    host = r.hostname or ""
    rows = [("scheme", r.scheme), ("host", host), ("port", r.port or "default"), ("path", r.path or "/"), ("fragment", r.fragment or "–")]
    if r.username:
        rows.append(("user in URL", f"{r.username} (suspicious: used to disguise the real destination)"))
    if any(p.startswith("xn--") for p in host.split(".")):
        rows.append(("punycode", f"{host} → {host.encode().decode('idna')}"))
    out = table(rows)
    if params:
        out += "\n\nParameters\n" + table([(k, v[:80], "tracking" if TRACKING.match(k) else "") for k, v in params])
    clean_url = urlunsplit((r.scheme, r.netloc, r.path, urlencode(clean), r.fragment))
    return out + f"\n\nClean: {clean_url}\nDefanged: " + clean_url.replace("http", "hxxp", 1).replace(".", "[.]")


@tool("website", "reflection", "Website overview", "domain", "Title, description, redirects, response time, technology hints",
      line("url", "URL"), network=True)
def website(url):
    u = required(url, "URL")
    if "://" not in u:
        u = "https://" + u
    t0 = time.perf_counter()
    code, final, headers, data = fetch(u, max_bytes=1_500_000)
    ms = (time.perf_counter() - t0) * 1000
    h = data.decode(errors="replace")
    title = re.search(r"<title[^>]*>(.*?)</title>", h, re.S | re.I)
    desc = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']*)', h, re.I)
    hints = [n for n, m in (("WordPress", "wp-content"), ("Next.js", "__NEXT_DATA__"), ("React", "data-reactroot"), ("Vue", "data-v-"),
                            ("Cloudflare", "cf-ray"), ("Google Analytics", "googletagmanager"), ("Shopify", "cdn.shopify"),
                            ("Bootstrap", "bootstrap"), ("jQuery", "jquery")) if m in h or m in str(headers).lower()]
    rows = [("status", code), ("final URL", final), ("response time", f"{ms:.0f} ms"), ("size", f"{len(data) // 1024} KB"),
            ("title", re.sub(r"\s+", " ", title.group(1)).strip()[:100] if title else "–"),
            ("description", desc.group(1)[:100] if desc else "–"), ("server", headers.get("server", "–")),
            ("hints", ", ".join(hints) or "–"), ("links", h.count("<a "))]
    return table(rows)


@tool("subdomains", "lineage", "Subdomains from certificates", "domain", "Every name ever issued a public TLS certificate (Certificate Transparency)",
      line("domain", "Domain"), network=True)
def subdomains(domain):
    d = _domain(domain)
    code, _, _, data = fetch(f"https://crt.sh/?q=%25.{d}&output=json", max_bytes=20_000_000, timeout=45)
    if code != 200:
        raise ToolError(f"crt.sh answered {code}, try again in a minute")
    try:
        entries = json.loads(data)
    except json.JSONDecodeError:
        raise ToolError("crt.sh returned no readable data, try again in a minute") from None
    names = {}
    for e in entries:
        for n in e.get("name_value", "").lower().splitlines():
            n = n.strip().lstrip("*.")
            if n.endswith(d):
                names[n] = max(names.get(n, ""), e.get("not_before", "")[:10])
    rows = sorted(names.items())
    return f"{len(rows)} names under {d}\n\n" + table(rows, ("name", "latest certificate"))


@tool("redirects", "detour", "Redirect chain", "domain", "Every hop a link takes before it lands, with status codes", line("url", "URL"), network=True)
def redirects(url):
    import http.client

    u = required(url, "URL")
    if "://" not in u:
        u = "https://" + u
    rows = []
    for _ in range(15):
        r = urlsplit(u)
        if r.scheme not in ("http", "https") or not r.hostname:
            raise ToolError(f"Not an http(s) URL: {u}")
        cls = http.client.HTTPSConnection if r.scheme == "https" else http.client.HTTPConnection
        t0 = time.perf_counter()
        try:
            c = cls(r.hostname, r.port, timeout=10)
            c.request("GET", (r.path or "/") + (f"?{r.query}" if r.query else ""), headers={"User-Agent": UA})
            resp = c.getresponse()
        except (OSError, http.client.HTTPException) as e:
            rows.append(("error", u, str(e)[:60]))
            break
        rows.append((resp.status, u, f"{(time.perf_counter() - t0) * 1000:.0f} ms"))
        loc = resp.getheader("location")
        c.close()
        if resp.status not in (301, 302, 303, 307, 308) or not loc:
            break
        from urllib.parse import urljoin

        u = urljoin(u, loc)
    return f"{len(rows)} hops\n\n" + table(rows, ("status", "url", "time"))


@tool("security-txt", "contact", "security.txt", "domain", "Whether the site says how to report a vulnerability (RFC 9116)", line("domain", "Domain"), network=True)
def security_txt(domain):
    d = _domain(domain)
    for p in ("/.well-known/security.txt", "/security.txt"):
        code, final, _, data = fetch(f"https://{d}{p}", max_bytes=200_000)
        body = data.decode(errors="replace")
        if code == 200 and "contact:" in body.lower():
            rows = [tuple(x.split(":", 1)) for x in body.splitlines() if ":" in x and not x.startswith(("#", "-----"))]
            out = f"{final}\n\n" + table([(k.strip(), v.strip()[:90]) for k, v in rows])
            exp = re.search(r"(?im)^expires:\s*(\S+)", body)
            if exp:
                try:
                    if datetime.fromisoformat(exp.group(1).replace("Z", "+00:00")) < datetime.now(timezone.utc):
                        out += "\n\nThis security.txt has expired"
                except ValueError:
                    pass
            return out
    return f"No security.txt on {d}: there is no published way to report a vulnerability"


RESOLVERS = [("Cloudflare", "1.1.1.1"), ("Google", "8.8.8.8"), ("Quad9", "9.9.9.9"), ("OpenDNS", "208.67.222.222"), ("Mullvad", "194.242.2.2")]


@tool("dns-propagation", "chorus", "DNS propagation", "domain", "The same record asked from five public resolvers, to see if a change has spread",
      line("domain", "Domain"), choice("rtype", "Type", "A", "AAAA", "CNAME", "MX", "TXT", "NS"), network=True)
def dns_propagation(domain, rtype):
    import dns.exception
    import dns.resolver

    d = _domain(domain)
    rows = []
    for name, ip in RESOLVERS:
        r = dns.resolver.Resolver(configure=False)
        r.nameservers, r.lifetime = [ip], 4
        try:
            ans = sorted(x.to_text() for x in r.resolve(d, rtype))
            rows.append((name, ip, ", ".join(ans)[:90]))
        except (dns.resolver.NoAnswer, dns.resolver.NXDOMAIN, dns.resolver.NoNameservers):
            rows.append((name, ip, "no record"))
        except dns.exception.Timeout:
            rows.append((name, ip, "timeout"))
    same = len({r[2] for r in rows if r[2] != "timeout"}) <= 1
    return table(rows, ("resolver", "address", rtype)) + ("\n\nAll resolvers agree" if same else "\n\nResolvers disagree: the change is still spreading, or answers rotate")


@tool("punycode", "idn", "International domains", "domain", "Unicode domain to punycode and back, with a look-alike warning", line("domain", "Domain"))
def punycode(domain):
    s = required(domain, "domain").strip().lower()
    try:
        ascii_ = s.encode("idna").decode() if not s.startswith("xn--") and "xn--" not in s else s
        uni = ascii_.encode().decode("idna")
    except UnicodeError as e:
        raise ToolError(f"Not a valid international domain: {e}") from None
    out = table([("unicode", uni), ("punycode", ascii_)])
    if ascii_ != uni and any(ord(c) > 127 for c in uni):
        out += "\n\nThis name contains non-ASCII letters. Check it is not a look-alike of a familiar site"
    return out
