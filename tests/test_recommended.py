from __future__ import annotations

import json
import os
from pathlib import Path
import re
import sys

import pytest

from bypassway.bridge import _drop_covered_subdomains
from bypassway.config import (
    RECOMMENDED_CATALOG_VERSION,
    RECOMMENDED_SITES,
    _recommended_catalog_path,
    load_recommended_sites,
    normalize_domain,
    parse_recommended_catalog,
)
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


def test_recommended_catalog_is_versioned_and_matches_legacy_count() -> None:
    path = _recommended_catalog_path()
    assert path.is_file()
    raw = json.loads(path.read_text(encoding="utf-8"))
    assert raw["schema_version"] == 1
    assert re.fullmatch(r"\d{4}-\d{2}-\d{2}", raw["catalog_version"])
    assert raw["catalog_version"] == RECOMMENDED_CATALOG_VERSION
    assert raw["groups"] == RECOMMENDED_SITES
    groups, version = load_recommended_sites(path)
    assert groups == RECOMMENDED_SITES
    assert version == RECOMMENDED_CATALOG_VERSION
    # Migration guard: the packaged catalog must keep all groups/sites.
    assert len(RECOMMENDED_SITES) == 11
    assert sum(len(group["sites"]) for group in RECOMMENDED_SITES) == 72


def test_recommended_catalog_frozen_path_uses_meipass(monkeypatch, tmp_path: Path) -> None:
    data_dir = tmp_path / "bypassway" / "data"
    data_dir.mkdir(parents=True)
    payload = {
        "schema_version": 1,
        "catalog_version": "2026-12-21",
        "groups": [{"group": "Тест", "sites": [{"name": "Пример", "domain": "example.ru"}]}],
    }
    (data_dir / "recommended_sites.json").write_text(json.dumps(payload), encoding="utf-8")
    monkeypatch.setattr(sys, "frozen", True, raising=False)
    monkeypatch.setattr(sys, "_MEIPASS", str(tmp_path), raising=False)
    assert _recommended_catalog_path() == data_dir / "recommended_sites.json"
    groups, version = load_recommended_sites()
    assert groups == payload["groups"]
    assert version == "2026-12-21"


def _sample_catalog() -> dict:
    return {
        "schema_version": 1,
        "catalog_version": "2026-12-21",
        "groups": [
            {"group": "Группа", "sites": [{"name": "Сайт", "domain": "example.ru"}]},
        ],
    }


@pytest.mark.parametrize(
    "mutate",
    [
        lambda p: p.update(schema_version=2),
        lambda p: p.update(schema_version=True),
        lambda p: p.update(catalog_version="2026/12/21"),
        lambda p: p.update(catalog_version="2026-13-40"),
        lambda p: p.update(catalog_version="2026-02-30"),
        lambda p: p.update(catalog_version=20261221),
        lambda p: p.update(groups=[]),
        lambda p: p.update(groups="nope"),
        lambda p: p["groups"].append({"group": "Группа", "sites": []}),
        lambda p: p["groups"].append({"group": "Группа 2", "sites": [{"name": "Дубль", "domain": "example.ru"}]}),
        lambda p: p["groups"].__setitem__(0, {"group": " ", "sites": [{"name": "Сайт", "domain": "example.ru"}]}),
        lambda p: p["groups"].__setitem__(0, {"group": "Группа", "sites": []}),
        lambda p: p["groups"].__setitem__(0, {"group": "Группа", "sites": "nope"}),
        lambda p: p["groups"].__setitem__(0, {"group": "Группа", "sites": ["nope"]}),
        lambda p: p["groups"][0]["sites"].__setitem__(0, {"name": "Сайт"}),
        lambda p: p["groups"][0]["sites"].__setitem__(0, {"name": "Сайт", "domain": "example.ru", "extra": 1}),
        lambda p: p["groups"][0]["sites"].__setitem__(0, {"name": "", "domain": "example.ru"}),
        lambda p: p["groups"][0]["sites"].__setitem__(0, {"name": "Сайт", "domain": "www.example.ru"}),
        lambda p: p["groups"][0]["sites"].__setitem__(0, {"name": "Сайт", "domain": "https://example.ru/path"}),
        lambda p: p["groups"][0]["sites"].__setitem__(0, {"name": "Сайт", "domain": "localhost"}),
    ],
)
def test_recommended_catalog_validation_rejects_malformed(mutate) -> None:
    payload = _sample_catalog()
    mutate(payload)
    with pytest.raises(ValueError):
        parse_recommended_catalog(payload)


def test_recommended_catalog_accepts_sample_and_rejects_non_object() -> None:
    groups, version = parse_recommended_catalog(_sample_catalog())
    assert groups == _sample_catalog()["groups"]
    assert version == "2026-12-21"
    with pytest.raises(ValueError):
        parse_recommended_catalog(["not", "an", "object"])


def test_recommended_catalog_missing_file_fails_closed(tmp_path: Path) -> None:
    with pytest.raises(ValueError):
        load_recommended_sites(tmp_path / "missing.json")


def test_recommended_catalog_import_fallback_warns_instead_of_crashing(monkeypatch) -> None:
    from bypassway import config as config_mod

    def broken_loader(_path=None):
        raise ValueError("catalog missing")

    monkeypatch.setattr(config_mod, "load_recommended_sites", broken_loader)
    with pytest.warns(RuntimeWarning, match="Каталог рекомендуемых сайтов недоступен"):
        groups, version = config_mod._load_recommended_sites_or_warn()
    assert groups == []
    assert version == ""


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
