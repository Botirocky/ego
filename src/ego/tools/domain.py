import json
import re
import socket
import ssl as ssl_lib
import time
import urllib.error
import urllib.request
from datetime import UTC, datetime
from urllib.parse import parse_qsl, urlencode, urlsplit, urlunsplit

from ..tool import ToolError, choice, line, required, table, text, tool

UA = "ego/0.1 (+https://github.com/Botirocky/ego)"
DOMAIN = re.compile(r"^(?=.{1,253}$)(?!-)[a-z0-9-]{1,63}(?<!-)(\.(?!-)[a-z0-9-]{1,63}(?<!-))+$")
TRACKING = re.compile(r"^(utm_\w+|fbclid|gclid|dclid|gbraid|wbraid|msclkid|mc_eid|mc_cid|igshid|yclid|_hsenc|_hsmi|mkt_tok|ref_src|twclid|ttclid|si)$", re.IGNORECASE)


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
    expires = datetime.fromtimestamp(ssl_lib.cert_time_to_seconds(c["notAfter"]), UTC)
    days = (expires - datetime.now(UTC)).days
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
    title = re.search(r"<title[^>]*>(.*?)</title>", h, re.DOTALL | re.IGNORECASE)
    desc = re.search(r'<meta[^>]+name=["\']description["\'][^>]+content=["\']([^"\']*)', h, re.IGNORECASE)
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
    names = _ct_names(d)
    rows = sorted(names.items())
    return f"{len(rows)} names under {d}\n\n" + table(rows, ("name", "latest certificate"))


def _ct_names(d: str) -> dict[str, str]:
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
    return names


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
                    if datetime.fromisoformat(exp.group(1).replace("Z", "+00:00")) < datetime.now(UTC):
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


FANG = re.compile(r"\b(?:https?://)?(?:[\w-]+\.)+[a-z]{2,}(?:/[^\s<>\"']*)?|\b\d{1,3}(?:\.\d{1,3}){3}\b|\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+", re.IGNORECASE)


@tool("defang", "muzzle", "Defang and refang", "domain", "Make URLs, IPs and emails unclickable for reports, or restore them",
      text("data", "Text with URLs, IPs or emails"), choice("mode", "Mode", "defang", "refang"))
def defang(data, mode):
    s = required(data, "text")
    if mode == "refang":
        for a, b in ((r"h[xX]{2}p", "http"), (r"\[(://|:)\]", r"\1"), (r"\[\.\]|\(\.\)|\{\.\}|\[dot\]|\(dot\)", "."),
                     (r"\[@\]|\[at\]|\(at\)", "@")):
            s = re.sub(a, b, s, flags=re.IGNORECASE)
        return s

    def one(m):
        x = re.sub(r"^http", "hxxp", m.group(), flags=re.IGNORECASE).replace("://", "[://]", 1)
        return x.replace(".", "[.]").replace("@", "[@]")

    return FANG.sub(one, s)


REDIRECTS = {"google.": ("q", "url"), "l.facebook.com": ("u",), "lm.facebook.com": ("u",), "l.instagram.com": ("u",),
             "safelinks.protection.outlook.com": ("url",), "youtube.com": ("q",), "t.umblr.com": ("z",), "out.reddit.com": ("url",),
             "steamcommunity.com": ("url",), "slack-redir.net": ("url",)}
EXTRA_TRACKING = re.compile(r"^(_ga|_gl|_ke|oly_enc_id|oly_anon_id|vero_id|vero_conv|s_cid|rb_clickid|epik|pk_\w+|mtm_\w+|hsa_\w+|"
                            r"__s|wickedid|spm|scm|share_id|feature|xmt|trk|trkCampaign|sc_cid|cvid|ocid)$", re.IGNORECASE)


def _clean_url(u: str) -> tuple[str, list[str]]:
    removed = []
    for _ in range(3):
        r = urlsplit(u)
        host = (r.hostname or "").lower()
        keys = next((v for k, v in REDIRECTS.items() if k in host), ())
        target = next((v for k, v in parse_qsl(r.query) if k in keys and v.startswith("http")), None)
        if not target:
            break
        removed.append(f"redirect via {host}")
        u = target
    r = urlsplit(u)
    params = parse_qsl(r.query, keep_blank_values=True)
    keep = [(k, v) for k, v in params if not (TRACKING.match(k) or EXTRA_TRACKING.match(k))]
    removed += [k for k, _ in params if (k, _) not in keep]
    return urlunsplit((r.scheme, r.netloc, r.path, urlencode(keep), r.fragment)), removed


@tool("url-clean", "rinse", "Tracking URL cleaner", "domain", "Strips tracking parameters and unwraps Google, Facebook and Outlook redirects in a whole text",
      text("data", "Text or URLs"))
def url_clean(data):
    s = required(data, "text")
    report = []

    def one(m):
        clean, removed = _clean_url(m.group())
        if removed:
            report.append((clean[:90], ", ".join(removed)[:80]))
        return clean

    out = re.sub(r"https?://[^\s<>\"']+", one, s)
    if not report:
        return out + "\n\nNothing to remove"
    return out + f"\n\n{len(report)} URLs cleaned\n" + table(report, ("clean URL", "removed"))


def _auth(value: str) -> dict:
    return {k.lower(): v.lower() for k, v in re.findall(r"\b(spf|dkim|dmarc|arc)=(\w+)", value, re.IGNORECASE)}


def _dom(addr: str) -> str:
    from email.utils import parseaddr

    a = parseaddr(addr or "")[1]
    return a.rpartition("@")[2].lower().strip(">") if "@" in a else ""


@tool("mail-headers", "postmark", "Email header analyzer", "domain", "Route, delays, SPF/DKIM/DMARC results and spoofing signs from raw headers",
      text("data", "Raw email headers"))
def mail_headers(data):
    from email.parser import HeaderParser
    from email.utils import parsedate_to_datetime

    h = HeaderParser().parsestr(required(data, "headers").lstrip())
    if not h.keys():
        raise ToolError("No headers found (paste them starting with e.g. Received: or From:)")
    rows = [(k, re.sub(r"\s+", " ", h[k])[:110]) for k in ("From", "Reply-To", "Return-Path", "To", "Subject", "Date", "Message-ID",
                                                           "X-Mailer", "User-Agent", "X-Originating-IP") if h[k]]
    out = table(rows)
    hops = []
    for raw in reversed(h.get_all("Received") or []):
        raw = re.sub(r"\s+", " ", raw)
        src = re.search(r"from\s+([^\s;]+)(?:\s+\(([^)]*)\))?", raw)
        by = re.search(r"by\s+([^\s;]+)", raw)
        when = None
        if ";" in raw:
            try:
                when = parsedate_to_datetime(raw.rsplit(";", 1)[1].strip())
            except (TypeError, ValueError, IndexError):
                pass
        hops.append([src.group(1) if src else "?", by.group(1) if by else "?", when])
    if hops:
        rows, prev = [], None
        for i, (frm, by, when) in enumerate(hops, 1):
            delay = "–"
            if when and prev:
                try:
                    delay = f"{(when - prev).total_seconds():+.0f} s"
                except TypeError:
                    pass
            rows.append((i, frm[:40], by[:40], when.strftime("%Y-%m-%d %H:%M:%S %z") if when else "?", delay))
            prev = when or prev
        out += "\n\nRoute (first hop first)\n" + table(rows, ("#", "from", "by", "time", "delay"))
    auth = {}
    for v in (h.get_all("Authentication-Results") or []) + (h.get_all("ARC-Authentication-Results") or []):
        for k, r in _auth(v).items():
            auth.setdefault(k, r)
    if h["Received-SPF"]:
        auth.setdefault("spf", h["Received-SPF"].split()[0].lower())
    if auth:
        out += "\n\nAuthentication\n" + table([(k, v, "" if v == "pass" else "check") for k, v in auth.items()])
    warn = []
    f = _dom(h["From"])
    for name in ("Reply-To", "Return-Path"):
        d = _dom(h[name])
        if f and d and not (d == f or d.endswith("." + f) or f.endswith("." + d)):
            warn.append(f"{name} domain ({d}) differs from From ({f})")
    mid = re.search(r"@([\w.-]+)>?", h["Message-ID"] or "")
    if f and mid and f.split(".")[-2:] != mid.group(1).lower().split(".")[-2:]:
        warn.append(f"Message-ID domain ({mid.group(1)}) differs from From ({f}), common with mailing services")
    warn += [f"{k.upper()} result: {v}" for k, v in auth.items() if v in ("fail", "softfail", "none", "permerror", "temperror")]
    out += "\n\nSigns\n" + ("\n".join(f"! {w}" for w in warn) if warn else "nothing suspicious in the headers")
    return out


def _api(url: str, what: str):
    code, _, _, data = fetch(url, max_bytes=3_000_000, timeout=12)
    if code == 404:
        raise ToolError(f"{what} not found")
    if code == 429 or code == 403:
        raise ToolError(f"Rate limited by the service ({code}), try again later")
    if code != 200:
        raise ToolError(f"{what}: the service answered {code}")
    try:
        return json.loads(data)
    except json.JSONDecodeError:
        raise ToolError(f"{what}: unreadable answer") from None


def _iso(value) -> str:
    if not value:
        return "–"
    try:
        return datetime.fromisoformat(str(value).replace("Z", "+00:00")).strftime("%Y-%m-%d %H:%M")
    except ValueError:
        return str(value)[:19]


@tool("discord-invite", "summons", "Discord invite", "domain", "Public server info behind an invite: name, members online, channel, expiry",
      line("code", "Invite code or link"), network=True)
def discord_invite(code):
    c = re.sub(r"^(https?://)?(www\.)?(discord(app)?\.(gg|com|io|me)/(invite/)?)", "", required(code, "invite"), flags=re.IGNORECASE).strip("/ ")
    if not re.fullmatch(r"[\w-]{2,40}", c):
        raise ToolError("That does not look like an invite code")
    j = _api(f"https://discord.com/api/v10/invites/{c}?with_counts=true&with_expiration=true", "Invite")
    g, ch = j.get("guild") or {}, j.get("channel") or {}
    created = "–"
    if g.get("id", "").isdigit():
        created = datetime.fromtimestamp(((int(g["id"]) >> 22) + 1420070400000) / 1000, UTC).strftime("%Y-%m-%d")
    rows = [("server", g.get("name", "–")), ("server id", g.get("id", "–")), ("created", created),
            ("description", (g.get("description") or "–")[:100]), ("members", f"{j.get('approximate_member_count', 0):,}"),
            ("online", f"{j.get('approximate_presence_count', 0):,}"), ("channel", f"#{ch.get('name', '?')}"),
            ("verification level", g.get("verification_level", "–")), ("expires", _iso(j.get("expires_at")) if j.get("expires_at") else "never"),
            ("vanity URL", g.get("vanity_url_code") or "–"), ("features", ", ".join(sorted(g.get("features", [])))[:110] or "–")]
    return table(rows)


@tool("roblox-game", "arcade", "Roblox game", "domain", "A game's visits, players online, favorites and dates, from a place link or ID",
      line("id", "Place link, place ID or universe ID"), choice("kind", "The number is a", "place ID", "universe ID"), network=True)
def roblox_game(id, kind):
    s = required(id, "ID")
    m = re.search(r"/games/(\d+)", s)
    n = m.group(1) if m else s.strip()
    if not n.isdigit():
        raise ToolError("Expected a number or a roblox.com/games/… link")
    universe = n
    if m or kind == "place ID":
        universe = str(_api(f"https://apis.roblox.com/universes/v1/places/{n}/universe", "Place").get("universeId") or "")
        if not universe:
            raise ToolError("Place not found")
    data = _api(f"https://games.roblox.com/v1/games?universeIds={universe}", "Game").get("data") or []
    if not data:
        raise ToolError("Game not found")
    g = data[0]
    c = g.get("creator") or {}
    rows = [("name", g.get("name")), ("universe id", universe), ("root place id", g.get("rootPlaceId")),
            ("creator", f"{c.get('name', '?')} ({c.get('type', '?')})"), ("playing now", f"{g.get('playing', 0):,}"),
            ("visits", f"{g.get('visits', 0):,}"), ("favorites", f"{g.get('favoritedCount', 0):,}"), ("max players", g.get("maxPlayers")),
            ("genre", g.get("genre") or "–"), ("created", _iso(g.get("created"))), ("updated", _iso(g.get("updated"))),
            ("description", re.sub(r"\s+", " ", g.get("description") or "–")[:120])]
    return table(rows)


@tool("roblox-group", "guild", "Roblox group", "domain", "A community's members, owner, entry rules and shout",
      line("id", "Group link or ID"), network=True)
def roblox_group(id):
    s = required(id, "ID")
    m = re.search(r"/(?:groups|communities)/(\d+)", s)
    n = m.group(1) if m else s.strip()
    if not n.isdigit():
        raise ToolError("Expected a number or a roblox.com/groups/… link")
    g = _api(f"https://groups.roblox.com/v1/groups/{n}", "Group")
    shout = g.get("shout") or {}
    rows = [("name", g.get("name")), ("id", g.get("id")), ("members", f"{g.get('memberCount', 0):,}"),
            ("owner", (g.get("owner") or {}).get("username", "none")), ("public entry", "yes" if g.get("publicEntryAllowed") else "no"),
            ("locked", "yes" if g.get("isLocked") else "no"), ("verified", "yes" if g.get("hasVerifiedBadge") else "no"),
            ("shout", re.sub(r"\s+", " ", shout.get("body") or "–")[:100]),
            ("description", re.sub(r"\s+", " ", g.get("description") or "–")[:120])]
    return table(rows)


@tool("github-repo", "forge", "GitHub repository", "domain", "Stars, forks, language, license, last push and latest release",
      line("repo", "owner/repo or link"), network=True)
def github_repo(repo):
    s = re.sub(r"^(https?://)?(www\.)?github\.com/", "", required(repo, "repository"), flags=re.IGNORECASE).removesuffix(".git").strip("/")
    parts = s.split("/")
    if len(parts) < 2 or not all(re.fullmatch(r"[\w.-]+", p) for p in parts[:2]):
        raise ToolError("Expected owner/repo or a github.com link")
    o, r = parts[:2]
    j = _api(f"https://api.github.com/repos/{o}/{r}", "Repository")
    rows = [("name", j.get("full_name")), ("description", (j.get("description") or "–")[:110]),
            ("stars", f"{j.get('stargazers_count', 0):,}"), ("forks", f"{j.get('forks_count', 0):,}"),
            ("watchers", f"{j.get('subscribers_count', 0):,}"), ("open issues + PRs", j.get("open_issues_count")),
            ("language", j.get("language") or "–"), ("license", (j.get("license") or {}).get("spdx_id") or "none"),
            ("default branch", j.get("default_branch")), ("size", f"{j.get('size', 0) / 1024:.1f} MB"),
            ("created", _iso(j.get("created_at"))), ("last push", _iso(j.get("pushed_at"))),
            ("archived", "yes" if j.get("archived") else "no"), ("fork of", (j.get("parent") or {}).get("full_name") or "–"),
            ("topics", ", ".join(j.get("topics", []))[:110] or "–")]
    try:
        rel = _api(f"https://api.github.com/repos/{o}/{r}/releases/latest", "Release")
        rows.append(("latest release", f"{rel.get('tag_name')} · {_iso(rel.get('published_at'))}"))
    except ToolError:
        rows.append(("latest release", "–"))
    return table(rows)


DISPOSABLE = {"mailinator.com", "guerrillamail.com", "guerrillamail.info", "sharklasers.com", "10minutemail.com", "temp-mail.org",
              "tempmail.com", "yopmail.com", "yopmail.fr", "trashmail.com", "getnada.com", "dispostable.com", "maildrop.cc",
              "throwawaymail.com", "fakeinbox.com", "mintemail.com", "mohmal.com", "emailondeck.com", "tempr.email", "discard.email",
              "mailnesia.com", "spamgourmet.com", "burnermail.io", "tempmailo.com", "1secmail.com", "inboxkitten.com", "mail.tm",
              "moakt.com", "emailfake.com", "temp-mail.io", "minuteinbox.com", "mytemp.email"}
FREE_MAIL = {"gmail.com", "googlemail.com", "outlook.com", "hotmail.com", "live.com", "yahoo.com", "icloud.com", "me.com",
             "proton.me", "protonmail.com", "gmx.com", "gmx.net", "web.de", "aol.com", "zoho.com", "yandex.com", "mail.com",
             "freemail.hu", "citromail.hu", "tutanota.com", "tuta.io", "fastmail.com"}
ROLE = {"admin", "administrator", "info", "support", "help", "contact", "sales", "billing", "abuse", "postmaster", "hostmaster",
        "webmaster", "noreply", "no-reply", "security", "office", "hello", "team", "marketing", "jobs", "hr", "privacy"}


@tool("email-check", "mailbox", "Email address check", "domain", "Syntax, whether the domain takes mail, disposable or free provider, role address",
      line("email", "Email address"), network=True)
def email_check(email):
    a = required(email, "email").strip().strip("<>")
    m = re.fullmatch(r"([A-Za-z0-9!#$%&'*+/=?^_`{|}~.-]{1,64})@([A-Za-z0-9.-]{1,253}|xn--[A-Za-z0-9.-]+)", a)
    if not m or ".." in a or m.group(1).startswith(".") or m.group(1).endswith("."):
        raise ToolError(f"Not a valid email address: {a}")
    local, dom = m.group(1), _domain(m.group(2))
    base, _, tag = local.partition("+")
    mx = sorted(records(dom, "MX"), key=lambda x: int(x.split()[0]) if x.split()[0].isdigit() else 99)
    null_mx = any(x.split()[-1] == "." for x in mx)
    fallback = not mx and bool(records(dom, "A"))
    accepts = "no (null MX: the domain says it takes no mail)" if null_mx else "yes" if mx else \
        "probably (no MX, falls back to the A record)" if fallback else "no (no MX or A record)"
    rows = [("address", a), ("local part", local), ("domain", dom), ("takes mail", accepts),
            ("mail servers", ", ".join(x.split()[-1].rstrip(".") for x in mx[:4]) or "–"),
            ("disposable", "yes" if dom in DISPOSABLE else "no (not on the built-in list)"),
            ("provider", "free webmail" if dom in FREE_MAIL else "own or company domain"),
            ("role address", "yes (a shared inbox, not one person)" if base.lower() in ROLE else "no"),
            ("plus tag", tag or "–")]
    if dom in ("gmail.com", "googlemail.com"):
        rows.append(("gmail form", f"{base.replace('.', '').lower()}@gmail.com (dots and +tags do not matter)"))
    return table(rows) + "\n\nThis checks the domain only. Whether the mailbox exists is not probed"


DNSSEC_ALGOS = {5: "RSA/SHA-1 (weak)", 7: "RSA/SHA-1-NSEC3 (weak)", 8: "RSA/SHA-256", 10: "RSA/SHA-512", 13: "ECDSA P-256", 14: "ECDSA P-384",
                15: "Ed25519", 16: "Ed448"}


@tool("dnssec", "keystone", "DNSSEC check", "domain", "Whether a domain's DNS answers are signed and validate, with keys, algorithms and the parent's DS record",
      line("domain", "Domain"), network=True)
def dnssec(domain):
    import dns.exception
    import dns.flags
    import dns.message
    import dns.query
    import dns.rcode

    d = _domain(domain)
    results = {}
    for server in ("1.1.1.1", "9.9.9.9"):
        q = dns.message.make_query(d, "SOA", want_dnssec=True)
        q.flags |= dns.flags.AD
        try:
            r = dns.query.udp(q, server, timeout=5)
        except (dns.exception.Timeout, OSError):
            results[server] = "no answer"
            continue
        if r.rcode() == dns.rcode.SERVFAIL:
            results[server] = "SERVFAIL (signatures do not validate: broken DNSSEC)"
        else:
            results[server] = "validated" if r.flags & dns.flags.AD else "not validated (unsigned)"
    keys = records(d, "DNSKEY")
    ds = records(d, "DS")
    rows = [(f"resolver {s}", v) for s, v in results.items()]
    algos = sorted({int(k.split()[2]) for k in keys if len(k.split()) > 3})
    rows.append(("DNSKEY", f"{len(keys)} keys" + (f": {', '.join(DNSSEC_ALGOS.get(a, str(a)) for a in algos)}" if algos else "")))
    ksk = sum(1 for k in keys if k.split()[0] == "257")
    if keys:
        rows.append(("key roles", f"{ksk} key-signing, {len(keys) - ksk} zone-signing"))
    rows.append(("DS at parent", f"{len(ds)} record{'s' if len(ds) != 1 else ''}" if ds else "none"))
    verdict = ("signed and validating" if "validated" in results.values() else
               "BROKEN: signed but failing validation, resolvers that check DNSSEC cannot reach it" if any("SERVFAIL" in v for v in results.values())
               else "keys published but the parent has no DS record: not protected yet" if keys and not ds else "not signed")
    if any(a in (5, 7) for a in algos):
        verdict += " · weak SHA-1 algorithm, roll to 13 (ECDSA P-256)"
    return f"{d}: {verdict}\n\n" + table(rows)


KEYBOARD = {c: n for row in ("qwertyuiop", "asdfghjkl", "zxcvbnm") for i, c in enumerate(row) for n in [row[max(0, i - 1):i] + row[i + 1:i + 2]]}
HOMOGLYPH = {"o": "0", "0": "o", "l": "1", "1": "l", "i": "l", "m": "rn", "rn": "m", "w": "vv", "vv": "w", "e": "3", "a": "4", "s": "5", "g": "q", "cl": "d"}
TLDS = ("com", "net", "org", "co", "io", "info", "biz", "eu", "hu", "app", "online", "site", "shop", "xyz")


def _typos(name: str, tld: str) -> set[str]:
    out = set()
    for i in range(len(name)):
        out.add(name[:i] + name[i + 1:])
        out.add(name[:i] + name[i] + name[i:])
        if i < len(name) - 1:
            out.add(name[:i] + name[i + 1] + name[i] + name[i + 2:])
        for k in KEYBOARD.get(name[i], ""):
            out.add(name[:i] + k + name[i + 1:])
            out.add(name[:i] + k + name[i:])
        if i:
            out.add(name[:i] + "-" + name[i:])
    for a, b in HOMOGLYPH.items():
        if a in name:
            out.add(name.replace(a, b, 1))
    for c in "aeiou":
        out.add(name + c)
    out.add(name + "s")
    domains = {f"{n}.{tld}" for n in out if n and n != name and not n.startswith("-") and not n.endswith("-") and len(n) < 64}
    domains |= {f"{name}.{t}" for t in TLDS if t != tld}
    domains |= {f"{name}{w}.{tld}" for w in ("-login", "-secure", "-support", "-account", "online", "app")}
    return domains


@tool("typosquat", "doppelganger", "Look-alike domains", "domain",
      "Registered domains that differ from yours by a typo, a swapped letter, a look-alike character or another ending, with mail servers flagged",
      line("domain", "Your domain"), network=True)
def typosquat(domain):
    from concurrent.futures import ThreadPoolExecutor

    import dns.exception
    import dns.resolver

    d = _domain(domain)
    name, _, tld = d.partition(".")
    if not tld:
        raise ToolError("Give a full domain like example.com")
    cands = sorted(_typos(name, tld))[:600]
    r = dns.resolver.Resolver()
    r.lifetime = 4

    def probe(c):
        try:
            a = [x.to_text() for x in r.resolve(c, "A")]
        except dns.resolver.NXDOMAIN:
            return c, [], False
        except dns.exception.DNSException:
            a = []
        try:
            mx = bool(r.resolve(c, "MX"))
        except dns.exception.DNSException:
            mx = False
        return c, a, mx

    with ThreadPoolExecutor(32) as pool:
        hits = [(c, a, mx) for c, a, mx in pool.map(probe, cands) if a or mx]
    own = set(records(d, "A"))
    rows = []
    for c, a, mx in hits:
        note = "points to your servers" if own and set(a) & own else ""
        if mx and not note:
            note = "HAS MAIL SERVERS: can send phishing as you"
        rows.append((c, ", ".join(a[:2]) or "-", "yes" if mx else "", note))
    rows.sort(key=lambda r: (not r[3].startswith("HAS"), r[0]))
    head = f"{len(cands)} variations checked, {len(rows)} registered"
    return head + ("\n\n" + table(rows, ("domain", "address", "mail", "note")) if rows else "")


TAKEOVER = [
    ("github.io", "There isn't a GitHub Pages site here"), ("herokuapp.com", "No such app"), ("herokudns.com", "No such app"),
    ("s3.amazonaws.com", "NoSuchBucket"), ("amazonaws.com", "NoSuchBucket"), ("myshopify.com", "Sorry, this shop is currently unavailable"),
    ("surge.sh", "project not found"), ("bitbucket.io", "Repository not found"), ("ghost.io", "Domain error"),
    ("pantheonsite.io", "The gods are wise"), ("readthedocs.io", "unknown to Read the Docs"), ("wordpress.com", "Do you want to register"),
    ("zendesk.com", "Help Center Closed"), ("netlify.app", "Not Found - Request ID"), ("azurewebsites.net", "404 Web Site not found"),
    ("cloudapp.net", ""), ("trafficmanager.net", ""), ("blob.core.windows.net", "The specified resource does not exist"),
    ("helpscoutdocs.com", "No settings were found"), ("uservoice.com", "This UserVoice subdomain is currently available"),
    ("webflow.io", "The page you are looking for doesn't exist"), ("fly.dev", ""), ("cargocollective.com", "404 Not Found"),
    ("strikinglydns.com", "page not found"), ("tumblr.com", "There's nothing here"), ("smartjobboard.com", "This job board website is either expired"),
]


@tool("takeover", "squatter", "Subdomain takeover", "domain",
      "Subdomains whose CNAME points to a deleted cloud service (GitHub Pages, Heroku, S3, Azure...) that someone else could claim",
      line("domain", "Your domain"), text("extra", "More subdomains, one per line (optional)"), network=True)
def takeover(domain, extra):
    from concurrent.futures import ThreadPoolExecutor

    import dns.exception
    import dns.resolver

    d = _domain(domain)
    ct_error = ""
    try:
        names = set(_ct_names(d))
    except ToolError as e:
        names, ct_error = set(), str(e)
    names |= {x.strip().lower() for x in extra.splitlines() if x.strip().lower().endswith(d)}
    names.discard(d)
    if not names:
        raise ToolError(f"No subdomains to check ({ct_error or 'none in Certificate Transparency'}): add them by hand")
    names = sorted(names)[:300]
    r = dns.resolver.Resolver()
    r.lifetime = 4

    def check(n):
        try:
            target = r.resolve(n, "CNAME")[0].target.to_text().rstrip(".")
        except dns.exception.DNSException:
            return None
        try:
            r.resolve(target, "A")
            dangling = False
        except dns.resolver.NXDOMAIN:
            dangling = True
        except dns.exception.DNSException:
            dangling = False
        service = next(((svc, fp) for svc, fp in TAKEOVER if target.endswith(svc)), None)
        verdict = "DANGLING: the CNAME target does not exist" if dangling else ""
        if service and not dangling and service[1]:
            try:
                _, _, _, body = fetch(f"http://{n}/", max_bytes=200_000, timeout=6)
                if service[1].lower() in body.decode(errors="ignore").lower():
                    verdict = f"TAKEOVER LIKELY: {service[0]} says “{service[1]}”"
            except ToolError:
                pass
        return n, target, service[0] if service else "", verdict

    with ThreadPoolExecutor(16) as pool:
        rows = [x for x in pool.map(check, names) if x]
    risky = [x for x in rows if x[3]]
    out = f"{len(names)} subdomains, {len(rows)} with a CNAME, {len(risky)} at risk"
    if rows:
        rows.sort(key=lambda x: (not x[3], x[0]))
        out += "\n\n" + table(rows, ("subdomain", "points to", "service", "verdict"))
    if risky:
        out += "\n\nRemove the DNS record or claim the resource again before someone else does."
    return out


CSP_FETCH = ("script-src", "style-src", "img-src", "connect-src", "frame-src", "object-src", "base-uri", "form-action", "frame-ancestors")


def _csp_findings(policy: str) -> list[tuple[str, str, str]]:
    d = {}
    for part in policy.split(";"):
        bits = part.strip().split()
        if bits:
            d.setdefault(bits[0].lower(), [b.lower() for b in bits[1:]])
    out = []
    script = d.get("script-src", d.get("default-src"))
    if script is None:
        out.append(("HIGH", "script-src", "no script-src or default-src: any script may run"))
    else:
        nonce = any(s.startswith(("'nonce-", "'sha")) for s in script)
        if "'unsafe-inline'" in script and not nonce:
            out.append(("HIGH", "script-src", "'unsafe-inline' lets injected <script> run (XSS)"))
        if "'unsafe-eval'" in script:
            out.append(("medium", "script-src", "'unsafe-eval' allows eval()"))
        wild = [s for s in script if s in ("*", "http:", "https:", "data:") or s.startswith("*.")]
        if wild and "'strict-dynamic'" not in script:
            out.append(("HIGH", "script-src", "scripts allowed from anywhere: " + " ".join(wild)))
    if "object-src" not in d and "'none'" not in (d.get("default-src") or []):
        out.append(("medium", "object-src", "missing: set object-src 'none' to block plugins"))
    if "base-uri" not in d:
        out.append(("medium", "base-uri", "missing: an injected <base> can redirect relative scripts"))
    if "frame-ancestors" not in d:
        out.append(("low", "frame-ancestors", "missing: the page can be framed (clickjacking) unless X-Frame-Options is set"))
    if "form-action" not in d:
        out.append(("low", "form-action", "missing: forms may post anywhere"))
    for k in d:
        if k not in CSP_FETCH and k not in ("default-src", "font-src", "media-src", "manifest-src", "worker-src", "child-src",
                                            "upgrade-insecure-requests", "report-uri", "report-to", "require-trusted-types-for",
                                            "trusted-types", "block-all-mixed-content", "sandbox", "script-src-elem",
                                            "script-src-attr", "style-src-elem", "style-src-attr", "prefetch-src"):
            out.append(("info", k, "unknown directive (typo?)"))
    return out


def _cookie_findings(cookie: str, https: bool) -> tuple[str, str]:
    name = cookie.split("=", 1)[0].strip()
    attrs = {a.strip().split("=", 1)[0].lower(): (a.split("=", 1)[1].strip().lower() if "=" in a else "") for a in cookie.split(";")[1:]}
    miss = []
    if "secure" not in attrs and (https or name.startswith(("__Secure-", "__Host-"))):
        miss.append("no Secure")
    if "httponly" not in attrs:
        miss.append("no HttpOnly (JavaScript can read it)")
    same = attrs.get("samesite")
    if same is None:
        miss.append("no SameSite")
    elif same == "none" and "secure" not in attrs:
        miss.append("SameSite=None without Secure (browsers drop it)")
    return name[:30], ", ".join(miss) or "ok"


@tool("csp", "palisade", "CSP and cookie check", "domain",
      "A site's Content-Security-Policy and cookie flags: what would let injected scripts run or cookies leak",
      text("target", "URL, or pasted response headers"), network=True)
def csp(target):
    t = required(target, "URL or headers").strip()
    if "\n" in t or re.match(r"^[\w-]+:\s", t):
        lines = [ln.split(":", 1) for ln in t.splitlines() if ":" in ln]
        policy = " ".join(v.strip() for k, v in lines if k.strip().lower() == "content-security-policy")
        report_only = " ".join(v.strip() for k, v in lines if k.strip().lower() == "content-security-policy-report-only")
        cookies = [v.strip() for k, v in lines if k.strip().lower() == "set-cookie"]
        where, https = "pasted headers", True
    else:
        u = t if "://" in t else "https://" + t
        code, where, headers, _ = fetch(u, max_bytes=0)
        where = f"{code} {where}"
        policy = headers.get("content-security-policy", "")
        report_only = headers.get("content-security-policy-report-only", "")
        cookies = headers.get_all("set-cookie") or []
        https = where.split(" ", 1)[1].lower().startswith("https")
    out = [where]
    if policy:
        f = _csp_findings(policy)
        out.append(f"CSP: {len(f)} findings\n" + (table(f, ("risk", "directive", "why")) if f else "strict, nothing to add"))
    elif report_only:
        out.append("CSP only in report-only mode: it logs, but blocks nothing\n" + table(_csp_findings(report_only), ("risk", "directive", "why")))
    else:
        out.append("No Content-Security-Policy: injected scripts run freely. Start with: default-src 'self'; object-src 'none'; base-uri 'self'")
    if cookies:
        rows = [_cookie_findings(c, https) for c in cookies]
        out.append(f"Cookies: {sum(r[1] != 'ok' for r in rows)} of {len(rows)} missing flags\n" + table(rows, ("cookie", "issues")))
    return "\n\n".join(out)


def _cookie_life(attrs: dict, now: float) -> tuple[str, float | None]:
    from email.utils import parsedate_to_datetime

    if "max-age" in attrs:
        try:
            sec = int(attrs["max-age"])
        except ValueError:
            return "bad Max-Age", None
        return ("deleted" if sec <= 0 else f"{sec / 86400:.0f} days" if sec >= 86400 else f"{sec // 60} min"), sec
    if "expires" in attrs:
        try:
            sec = parsedate_to_datetime(attrs["expires"]).timestamp() - now
        except (TypeError, ValueError):
            return "bad Expires", None
        return ("expired" if sec <= 0 else f"{sec / 86400:.0f} days" if sec >= 86400 else f"{max(sec, 60) // 60:.0f} min"), sec
    return "session", None


@tool("set-cookie", "crumb", "Set-Cookie audit", "domain", "Check Set-Cookie headers offline: Secure, HttpOnly, SameSite, __Host-/__Secure- prefix rules, Domain scope and lifetime",
      text("data", "Set-Cookie headers, one per line (paste from DevTools or curl -I)"))
def set_cookie(data):
    rows, issues = [], []
    for ln in required(data, "Set-Cookie headers").splitlines():
        ln = re.sub(r"^\s*(?:<\s*)?set-cookie\s*:\s*", "", ln, flags=re.I).strip()
        if not ln or "=" not in ln.split(";", 1)[0]:
            continue
        parts = [p.strip() for p in ln.split(";")]
        name = parts[0].split("=", 1)[0].strip()
        attrs = {}
        for p in parts[1:]:
            k, _, v = p.partition("=")
            attrs[k.strip().lower()] = v.strip()
        life, sec = _cookie_life(attrs, time.time())
        secure, http_only = "secure" in attrs, "httponly" in attrs
        same = attrs.get("samesite", "").capitalize()
        bad = []
        if not secure:
            bad.append("no Secure: also sent over plain http")
        if not http_only and re.search(r"sess|sid|auth|token|login|jwt|remember", name, re.I):
            bad.append("looks like a session cookie but no HttpOnly: page scripts can read it")
        if same == "None" and not secure:
            bad.append("SameSite=None without Secure: browsers drop it")
        elif not same:
            bad.append("no SameSite: browsers treat it as Lax")
        elif same not in ("Lax", "Strict", "None"):
            bad.append(f"SameSite={attrs['samesite']} is not a valid value")
        if name.startswith("__Host-") and (not secure or attrs.get("path") != "/" or "domain" in attrs):
            bad.append("__Host- needs Secure, Path=/ and no Domain: browsers reject it")
        if name.startswith("__Secure-") and not secure:
            bad.append("__Secure- without Secure: browsers reject it")
        if attrs.get("domain"):
            bad.append(f"Domain={attrs['domain']}: every subdomain gets it too")
        if sec and sec > 400 * 86400:
            bad.append("lives longer than 400 days: browsers cut it to 400")
        flags = " ".join(f for f, on in (("Secure", secure), ("HttpOnly", http_only), (f"SameSite={same}" if same else "", bool(same))) if on)
        rows.append((name, life, flags or "-"))
        issues += [f"{name}: {b}" for b in bad]
    if not rows:
        raise ToolError("No name=value cookies found")
    out = f"{len(rows)} cookies, {len(issues)} findings\n\n" + table(rows, ("cookie", "lifetime", "flags"))
    return out + ("\n\n" + "\n".join(f"! {x}" for x in issues) if issues else "\n\nAll cookies are Secure, HttpOnly where it matters, with SameSite set")


@tool("mail-transport", "mailroom", "Mail transport security", "domain", "MTA-STS policy, TLS reporting and BIMI logo: does mail to this domain have to arrive encrypted",
      line("domain", "Domain"), network=True)
def mail_transport(domain):
    d = _domain(domain)

    slow = []

    def txt(name):
        try:
            return [r.strip('"').replace('" "', "") for r in records(name, "TXT")]
        except ToolError:
            slow.append(name)
            return []

    def found(items, name):
        return items[0][:100] if items else "lookup timed out" if name in slow else "missing"

    rows = []
    sts = [t for t in txt(f"_mta-sts.{d}") if t.lower().startswith("v=stsv1")]
    rows.append(("MTA-STS record", found(sts, f"_mta-sts.{d}")))
    policy = {}
    if sts:
        try:
            code, _, _, body = fetch(f"https://mta-sts.{d}/.well-known/mta-sts.txt", max_bytes=64_000)
        except ToolError as e:
            code, body = 0, b""
            rows.append(("MTA-STS policy", str(e)))
        if code == 200:
            for ln in body.decode(errors="replace").splitlines():
                k, _, v = ln.partition(":")
                if v:
                    policy.setdefault(k.strip().lower(), []).append(v.strip())
            rows += [("policy mode", ", ".join(policy.get("mode", ["?"]))), ("policy MX", ", ".join(policy.get("mx", ["?"]))),
                     ("policy max_age", f"{int(policy.get('max_age', ['0'])[0]) // 86400} days" if policy.get("max_age", [""])[0].isdigit() else "?")]
        elif code:
            rows.append(("MTA-STS policy", f"HTTP {code} (the policy file must be served over valid HTTPS)"))
    tls = [t for t in txt(f"_smtp._tls.{d}") if t.lower().startswith("v=tlsrptv1")]
    rows.append(("TLS-RPT (failure reports)", found(tls, f"_smtp._tls.{d}")))
    bimi = [t for t in txt(f"default._bimi.{d}") if t.lower().startswith("v=bimi1")]
    rows.append(("BIMI (logo in inboxes)", found(bimi, f"default._bimi.{d}")))
    mode = policy.get("mode", [""])[0]
    verdict = ("enforced: senders must use verified TLS" if mode == "enforce" else
               "testing only: failures are reported, mail is still delivered unencrypted" if mode == "testing" else
               "not enforced: mail to this domain can be downgraded to plain text by anyone on the path")
    rows.append(("verdict", verdict))
    return table(rows)
