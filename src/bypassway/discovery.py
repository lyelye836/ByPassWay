from __future__ import annotations

from dataclasses import dataclass
from html.parser import HTMLParser
import http.client
import ipaddress
import re
import ssl
from typing import Callable, Iterable
import socket
import urllib.error
import urllib.parse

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


def _resolve_public_addresses(host: str) -> list[str]:
    """Resolve a host once and return only globally routable addresses."""
    text = host.strip().rstrip(".")
    if not text:
        raise urllib.error.URLError("Пустой хост URL")
    try:
        ip = ipaddress.ip_address(text)
    except ValueError:
        pass
    else:
        if not ip.is_global:
            raise urllib.error.URLError(f"Непубличный адрес: {text}")
        return [str(ip)]

    try:
        ascii_host = text.encode("idna").decode("ascii")
    except UnicodeError as exc:
        raise urllib.error.URLError(f"Некорректное имя хоста: {text}") from exc
    try:
        infos = socket.getaddrinfo(ascii_host, None, proto=socket.IPPROTO_TCP)
    except OSError as exc:
        raise urllib.error.URLError(f"Не удалось разрешить хост {text}: {exc}") from exc
    if not infos:
        raise urllib.error.URLError(f"Не найдены адреса для {text}")

    result: list[str] = []
    for info in infos:
        addr_str = info[4][0].split("%", 1)[0]
        try:
            ip = ipaddress.ip_address(addr_str)
        except ValueError as exc:
            raise urllib.error.URLError(f"Некорректный адрес для {text}") from exc
        if not ip.is_global:
            raise urllib.error.URLError(f"Непубличный адрес для {text}: {addr_str}")
        result.append(str(ip))
    return result


class _PinnedHTTPConnection(http.client.HTTPConnection):
    """HTTP connection that dials a pre-validated IP but keeps the original Host header."""

    def __init__(self, host: str, port: int | None = None, *, pinned_ip: str, **kwargs) -> None:
        super().__init__(host, port, **kwargs)
        self._pinned_ip = pinned_ip

    def connect(self) -> None:
        self.sock = self._create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)


class _PinnedHTTPSConnection(http.client.HTTPSConnection):
    """HTTPS connection to a pinned IP with SNI/certificate checks for the original host."""

    def __init__(
        self,
        host: str,
        port: int | None = None,
        *,
        pinned_ip: str,
        server_hostname: str,
        **kwargs,
    ) -> None:
        super().__init__(host, port, **kwargs)
        self._pinned_ip = pinned_ip
        self._server_hostname = server_hostname

    def connect(self) -> None:
        self.sock = self._create_connection((self._pinned_ip, self.port), self.timeout, self.source_address)
        self.sock = self._context.wrap_socket(self.sock, server_hostname=self._server_hostname)


def _fetch_once(url: str, *, timeout: float) -> tuple[int, dict[str, str], str]:
    parsed = urllib.parse.urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in {"http", "https"} or not parsed.hostname:
        raise urllib.error.URLError("Недопустимая схема или хост URL")

    try:
        ascii_host = parsed.hostname.encode("idna").decode("ascii").rstrip(".")
    except UnicodeError as exc:
        raise urllib.error.URLError("Некорректное имя хоста URL") from exc
    addresses = _resolve_public_addresses(ascii_host)
    port = parsed.port or (443 if scheme == "https" else 80)
    path = parsed.path or "/"
    if parsed.query:
        path += "?" + parsed.query
    default_port = 443 if scheme == "https" else 80
    host_header = ascii_host if port == default_port else f"{ascii_host}:{port}"
    headers = {
        "Host": host_header,
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) BypassWay/0.1",
        "Accept": "text/html,application/xhtml+xml;q=0.9,*/*;q=0.8",
        "Connection": "close",
    }

    last_error: BaseException | None = None
    for ip in addresses:
        conn: http.client.HTTPConnection | None = None
        try:
            if scheme == "https":
                conn = _PinnedHTTPSConnection(
                    ascii_host,
                    port,
                    pinned_ip=ip,
                    server_hostname=ascii_host,
                    timeout=timeout,
                    context=ssl.create_default_context(),
                )
            else:
                conn = _PinnedHTTPConnection(ascii_host, port, pinned_ip=ip, timeout=timeout)
            conn.request("GET", path, headers=headers)
            resp = conn.getresponse()
            body = resp.read(_MAX_HTML_BYTES).decode("utf-8", errors="ignore")
            result_headers = {key.lower(): value for key, value in resp.getheaders()}
            return resp.status, result_headers, body
        except (OSError, http.client.HTTPException) as exc:
            last_error = exc
        finally:
            if conn is not None:
                conn.close()

    raise urllib.error.URLError(str(last_error) if last_error is not None else "Не удалось подключиться")


def default_http_probe(domain: str, *, timeout: float = 3.0) -> HttpProbeResult:
    last_error: str | None = None
    for scheme in ("https", "http"):
        url = f"{scheme}://{domain}/"
        chain = [url]
        try:
            for _ in range(_MAX_HTTP_REDIRECTS + 1):
                status, headers, body = _fetch_once(url, timeout=timeout)
                csp = str(headers.get("content-security-policy") or "")
                location = headers.get("location")
                if status in {301, 302, 303, 307, 308} and location:
                    url = urllib.parse.urljoin(url, location)
                    chain.append(url)
                    continue
                if location:
                    # Preserve the old behaviour: an error page's Location is a candidate hint.
                    chain.append(urllib.parse.urljoin(url, location))
                return HttpProbeResult(tuple(chain), csp, body)
            return HttpProbeResult(tuple(chain), "", "", error="Превышен лимит переадресаций")
        except (urllib.error.URLError, OSError, ValueError, http.client.HTTPException) as exc:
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
