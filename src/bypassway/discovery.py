from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
import ipaddress
import re
from typing import Callable, Iterable
import ipaddress
import socket
import urllib.error
import urllib.parse
import urllib.request

from bypassway.config import COMPANION_DOMAINS, normalize_domain
from bypassway.network import DnsQueryResult, query_dns_a

_MAX_HTML_BYTES = 262_144
_MAX_CANDIDATES = 24
_URL_HOST_RE = re.compile(r"""(?:https?://|["'(\s]//)([a-zA-Z0-9.-]{3,253})(?=["':/?#\s)]|$)""")

_NOISE_DOMAINS = frozenset(
    {
        "w3.org",
        "xmlns.com",
        "schema.org",
        "ogp.me",
        "purl.org",
        "rdfs.org",
        "google-analytics.com",
        "googletagmanager.com",
        "doubleclick.net",
        "googlesyndication.com",
        "googleadservices.com",
        "mc.yandex.ru",
        "metrika.yandex.ru",
        "connect.facebook.net",
        "scorecardresearch.com",
    }
)


@dataclass(frozen=True)
class HttpProbeResult:
    chain_urls: tuple[str, ...]
    csp: str
    html: str
    error: str | None = None


@dataclass(frozen=True)
class DiscoveryResult:
    domain: str
    candidates: tuple[dict[str, str], ...]
    errors: tuple[str, ...]


class _ResourceAttrParser(HTMLParser):
    """Collect host-bearing asset URLs without grabbing generic anchor links."""

    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.urls: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        tag_l = tag.lower()
        attr_map = {k.lower(): v for k, v in attrs if v}
        if "src" in attr_map and tag_l in {"script", "img", "iframe", "source", "video", "audio", "embed"}:
            self.urls.append(attr_map["src"])
        if tag_l == "link" and "href" in attr_map:
            self.urls.append(attr_map["href"])
        if tag_l == "form" and "action" in attr_map:
            self.urls.append(attr_map["action"])
        if "srcset" in attr_map and tag_l in {"img", "source"}:
            for item in attr_map["srcset"].split(","):
                part = item.strip().split(" ", 1)[0]
                if part:
                    self.urls.append(part)


def _normalize_candidate_host(raw: str) -> str | None:
    text = raw.strip().lower().rstrip(".")
    if not text or "*" in text or " " in text:
        return None
    if ":" in text and not text.startswith("["):
        text = text.split(":", 1)[0]
    try:
        ipaddress.ip_address(text)
        return None
    except ValueError:
        pass
    try:
        return normalize_domain(text)
    except ValueError:
        return None


def _is_noise_host(host: str) -> bool:
    for noise in _NOISE_DOMAINS:
        if host == noise or host.endswith("." + noise):
            return True
    return False


def extract_hosts_from_urls(urls: Iterable[str]) -> list[str]:
    hosts: list[str] = []
    seen: set[str] = set()
    for raw in urls:
        parsed = urllib.parse.urlsplit(raw.strip())
        if not parsed.netloc and raw.strip().startswith("//"):
            parsed = urllib.parse.urlsplit("https:" + raw.strip())
        host = _normalize_candidate_host(parsed.hostname or "")
        if host and host not in seen:
            seen.add(host)
            hosts.append(host)
    return hosts


def extract_hosts_from_html(html: str) -> list[str]:
    if not html:
        return []
    parser = _ResourceAttrParser()
    try:
        parser.feed(html)
        parser.close()
    except Exception:
        pass
    hosts = extract_hosts_from_urls(parser.urls)
    seen = set(hosts)
    for match in _URL_HOST_RE.finditer(html):
        host = _normalize_candidate_host(match.group(1))
        if host and host not in seen:
            seen.add(host)
            hosts.append(host)
    return hosts


def extract_hosts_from_csp(csp: str) -> list[str]:
    if not csp:
        return []
    hosts: list[str] = []
    seen: set[str] = set()
    for token in re.split(r"[\s,;]+", csp):
        cleaned = token.strip().strip("'\"")
        if not cleaned or cleaned.startswith("data:") or cleaned.startswith("blob:"):
            continue
        if "://" in cleaned:
            host = _normalize_candidate_host(urllib.parse.urlsplit(cleaned).hostname or "")
        elif "." in cleaned and not cleaned.startswith("*."):
            host = _normalize_candidate_host(cleaned.split("/", 1)[0])
        elif cleaned.startswith("*."):
            host = _normalize_candidate_host(cleaned[2:].split("/", 1)[0])
        else:
            host = None
        if host and host not in seen:
            seen.add(host)
            hosts.append(host)
    return hosts


_MAX_HTTP_REDIRECTS = 5


def _validate_public_http_url(url: str) -> None:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.hostname:
        raise urllib.error.URLError("Недопустимая схема или хост URL")
    host = parsed.hostname.strip().rstrip(".")
    try:
        ip = ipaddress.ip_address(host)
        if not ip.is_global:
            raise urllib.error.URLError(f"Непубличный адрес: {host}")
        return
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(host, None, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise urllib.error.URLError(f"Не удалось разрешить хост {host}: {exc}") from exc
    if not infos:
        raise urllib.error.URLError(f"Не найдены адреса для {host}")
    for info in infos:
        addr_str = info[4][0].split("%", 1)[0]
        try:
            if not ipaddress.ip_address(addr_str).is_global:
                raise urllib.error.URLError(f"Непубличный адрес для {host}: {addr_str}")
        except ValueError as exc:
            raise urllib.error.URLError(f"Некорректный адрес для {host}") from exc


class _RecordingRedirectHandler(urllib.request.HTTPRedirectHandler):
    def __init__(self, chain: list[str]) -> None:
        super().__init__()
        self._chain = chain

    def redirect_request(self, req, fp, code, msg, headers, newurl):  # noqa: D401
        if len(self._chain) > _MAX_HTTP_REDIRECTS:
            raise urllib.error.URLError("Превышен лимит переадресаций")
        _validate_public_http_url(newurl)
        self._chain.append(newurl)
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def default_http_probe(domain: str, *, timeout: float = 3.0) -> HttpProbeResult:
    try:
        _validate_public_http_url(f"https://{domain}/")
    except urllib.error.URLError as exc:
        return HttpProbeResult((), "", "", error=str(exc.reason or exc))

    last_error: str | None = None
    for scheme in ("https", "http"):
        start_url = f"{scheme}://{domain}/"
        chain = [start_url]
        opener = urllib.request.build_opener(_RecordingRedirectHandler(chain))
        req = urllib.request.Request(
            start_url,
            headers={
                "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) BypassWay/0.1",
                "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
            },
        )
        try:
            with opener.open(req, timeout=timeout) as resp:
                chain.append(resp.geturl())
                csp = str(resp.headers.get("Content-Security-Policy") or "")
                body = resp.read(_MAX_HTML_BYTES).decode("utf-8", errors="ignore")
                return HttpProbeResult(tuple(chain), csp, body)
        except urllib.error.HTTPError as exc:
            csp = str(exc.headers.get("Content-Security-Policy") or "") if exc.headers else ""
            loc = str(exc.headers.get("Location") or "") if exc.headers else ""
            if loc:
                chain.append(urllib.parse.urljoin(start_url, loc))
            try:
                body = exc.read(_MAX_HTML_BYTES).decode("utf-8", errors="ignore")
            except OSError:
                body = ""
            return HttpProbeResult(tuple(chain), csp, body)
        except (urllib.error.URLError, OSError, ValueError) as exc:
            last_error = str(exc)

    return HttpProbeResult((), "", "", error=last_error)


def discover_related_domains(
    domain: str,
    *,
    gateway: str | None = None,
    include_subdomains: bool = True,
    already_linked: Iterable[str] = (),
    gateway_dns_lookup: Callable[[str, str], DnsQueryResult] = query_dns_a,
    http_probe: Callable[[str], HttpProbeResult] = default_http_probe,
) -> DiscoveryResult:
    """Find CNAME, HTTP redirect, CSP, and embedded page resource hosts for a domain."""
    normalized = normalize_domain(domain)
    ignored = {normalized}
    if include_subdomains and not normalized.startswith("www."):
        ignored.add(f"www.{normalized}")
    for item in already_linked:
        link_norm = _normalize_candidate_host(str(item))
        if link_norm:
            ignored.add(link_norm)

    discovered: dict[str, str] = {}
    errors: list[str] = []

    def add_candidate(raw_host: str, source: str) -> None:
        host = _normalize_candidate_host(raw_host)
        if not host or host in ignored or _is_noise_host(host):
            return
        if host not in discovered:
            discovered[host] = source

    if gateway:
        query_hosts = [normalized]
        if include_subdomains and not normalized.startswith("www."):
            query_hosts.append(f"www.{normalized}")
        for qhost in query_hosts:
            res = gateway_dns_lookup(qhost, gateway)
            for cname in res.cnames:
                add_candidate(cname, "CNAME")

    probe = http_probe(normalized)
    if probe.error:
        errors.append(probe.error)
    for url in probe.chain_urls:
        for host in extract_hosts_from_urls((url,)):
            add_candidate(host, "переадресация")
    for host in extract_hosts_from_csp(probe.csp):
        add_candidate(host, "CSP")
    for host in extract_hosts_from_html(probe.html):
        add_candidate(host, "ресурс страницы")

    for companion in COMPANION_DOMAINS.get(normalized, ()):
        add_candidate(companion, "известный сервис")

    priority = {"известный сервис": 0, "переадресация": 1, "CNAME": 2, "ресурс страницы": 3, "CSP": 4}
    ordered = sorted(discovered.items(), key=lambda item: (priority.get(item[1], 9), item[0]))[:_MAX_CANDIDATES]
    return DiscoveryResult(
        domain=normalized,
        candidates=tuple({"domain": host, "source": source} for host, source in ordered),
        errors=tuple(errors),
    )
