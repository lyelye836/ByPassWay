from __future__ import annotations

from bypassway.discovery import (
    HttpProbeResult,
    discover_related_domains,
    extract_hosts_from_csp,
    extract_hosts_from_html,
)
from bypassway.network import DnsQueryResult


def test_extract_hosts_from_html_and_csp() -> None:
    html = """
    <html><head>
    <script src="https://a.lmcdn.ru/app.js"></script>
    <link rel="stylesheet" href="//static.example.org/styles.css">
    <script>/* // ignored.comment */ const api = "https://api.example.com/v1";</script>
    <img src="http://127.0.0.1/pixel.png">
    </head></html>
    """
    hosts = extract_hosts_from_html(html)
    assert hosts == ["a.lmcdn.ru", "static.example.org", "api.example.com"]

    csp = "default-src 'self'; connect-src https://api.2ip.io wss://ws.2ip.io *.cdn.2ip.io"
    assert extract_hosts_from_csp(csp) == ["api.2ip.io", "ws.2ip.io", "cdn.2ip.io"]


def test_discover_related_domains_merges_and_filters_noise() -> None:
    def fake_gw_dns(host: str, server: str) -> DnsQueryResult:
        if host == "www.2ip.ru":
            return DnsQueryResult(("188.40.167.81",), ("edge.2ip.io",), 120)
        return DnsQueryResult(("188.40.167.82",), (), 120)

    def fake_http(domain: str) -> HttpProbeResult:
        return HttpProbeResult(
            chain_urls=("https://2ip.ru/", "https://2ip.io/"),
            csp="script-src 'self' https://www.googletagmanager.com https://cdn.2ip.io;",
            html='<script src="https://www.2ip.ru/a.js"></script>'
            '<script src="https://mc.yandex.ru/watch.js"></script>'
            '<img src="https://assets.2ip.io/logo.png">',
        )

    res = discover_related_domains(
        "2ip.ru",
        gateway="192.168.1.1",
        include_subdomains=True,
        already_linked=("cdn.2ip.io",),
        gateway_dns_lookup=fake_gw_dns,
        http_probe=fake_http,
    )
    by_dom = {item["domain"]: item["source"] for item in res.candidates}
    assert by_dom == {
        "2ip.io": "переадресация",
        "edge.2ip.io": "CNAME",
        "assets.2ip.io": "ресурс страницы",
    }
    assert "www.2ip.ru" not in by_dom
    assert "cdn.2ip.io" not in by_dom
    assert "mc.yandex.ru" not in by_dom


def test_default_http_probe_blocks_ssrf_redirects_and_private_targets() -> None:
    import urllib.error
    import pytest
    from bypassway.discovery import _fetch_once, _resolve_public_addresses, default_http_probe

    # Direct probe to loopback/private host must fail before making any HTTP request.
    res = default_http_probe("127.0.0.1")
    assert res.error is not None
    assert res.chain_urls == ()

    with pytest.raises(urllib.error.URLError):
        _fetch_once("http://127.0.0.1/", timeout=1.0)

    # Private, link-local and metadata addresses must be rejected before connecting.
    for bad_host in ("127.0.0.1", "169.254.169.254", "192.168.1.1"):
        with pytest.raises(urllib.error.URLError):
            _resolve_public_addresses(bad_host)


def test_fetch_once_connects_to_validated_ip_with_original_host(monkeypatch) -> None:
    import http.server
    import threading

    import bypassway.discovery as discovery

    seen: dict[str, str] = {}

    class Handler(http.server.BaseHTTPRequestHandler):
        def do_GET(self) -> None:
            seen["host"] = str(self.headers.get("Host") or "")
            body = b"<html>ok</html>"
            self.send_response(200)
            self.send_header("Content-Type", "text/html")
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def log_message(self, *args) -> None:
            return

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        monkeypatch.setattr(discovery, "_resolve_public_addresses", lambda host: ["127.0.0.1"])
        status, _headers, body = discovery._fetch_once(
            f"http://example.test:{server.server_port}/", timeout=2.0
        )
        assert status == 200
        assert "ok" in body
        assert seen["host"].startswith("example.test")
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=2.0)


def test_default_http_probe_follows_redirects_and_keeps_csp(monkeypatch) -> None:
    import bypassway.discovery as discovery

    calls: list[str] = []

    def fake_fetch(url: str, *, timeout: float):
        calls.append(url)
        if len(calls) == 1:
            return 302, {"location": "/next"}, ""
        return 200, {"content-security-policy": "default-src 'self'"}, "<html>ok</html>"

    monkeypatch.setattr(discovery, "_fetch_once", fake_fetch)
    result = discovery.default_http_probe("example.test")

    assert result.error is None
    assert result.chain_urls == ("https://example.test/", "https://example.test/next")
    assert result.csp == "default-src 'self'"
