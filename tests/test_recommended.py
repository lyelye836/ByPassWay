from __future__ import annotations

import os
from pathlib import Path
import sys

import pytest

from bypassway.bridge import _drop_covered_subdomains
from bypassway.config import RECOMMENDED_SITES, normalize_domain
from bypassway.icons import icon_data_url


def test_recommended_sites_schema() -> None:
    domains: list[str] = []
    for group in RECOMMENDED_SITES:
        assert group["group"]
        sites = group["sites"]
        assert isinstance(sites, list) and sites
        for site in sites:
            assert site["name"]
            domain = site["domain"]
            assert normalize_domain(domain) == domain
            domains.append(domain)
    assert len(domains) == len(set(domains))


def test_recommended_batch_drops_covered_subdomains() -> None:
    assert _drop_covered_subdomains(
        ["yandex.ru", "market.yandex.ru", "lavka.yandex.ru", "ozon.ru", "yandex.ru"]
    ) == ["yandex.ru", "ozon.ru"]
    assert _drop_covered_subdomains(["vk.com", "vkvideo.ru"]) == ["vk.com"]


def test_icon_data_url_missing_file(tmp_path: Path) -> None:
    assert icon_data_url(str(tmp_path / "missing.exe")) is None


@pytest.mark.skipif(sys.platform != "win32", reason="Windows icon extraction")
def test_icon_data_url_extracts_png() -> None:
    root = Path(os.environ.get("SystemRoot", r"C:\Windows")) / "explorer.exe"
    if not root.is_file():
        pytest.skip("explorer.exe is not available")
    url = icon_data_url(str(root))
    assert url is not None
    assert url.startswith("data:image/png;base64,")
