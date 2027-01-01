"""Arayüzün filtre durum mantığı (URL <-> durum, preset tanıma) ve service worker testleri; Node gerekir."""
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from api import filters

WEB = Path(__file__).resolve().parent.parent / "web"


@pytest.mark.skipif(shutil.which("node") is None, reason="node yüklü değil")
@pytest.mark.parametrize("name", ["ui_state.test.js", "ui_async.test.js", "ui_render.test.js", "detail_nav.test.js", "sw.test.js", "push.test.js",
                                  "istatistik.test.js", "nasil.test.js"])
def test_ui_logic(name):
    script = Path(__file__).parent / "js" / name
    r = subprocess.run(["node", str(script)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr


def test_src_covers_all_sources():
    """Kanıtın ve seviye olayının yazabileceği her kaynağın arayüzde adı vardır; adı olup kanıtı olmayan süzgece girmez."""
    js = (WEB / "index.js").read_text()
    labels = set(re.findall(r"(\w+):\s*\"", re.search(r"const SRC = \{(.*?)\};", js, re.S).group(1)))
    names = set(re.findall(r"(\w+):\s*\"", re.search(r"const SRC_NAME = \{(.*?)\};", js, re.S).group(1)))
    assert labels >= filters.KNOWN_SOURCES | {"cvelist", "vulnrichment", "poc_trust", "onarım"}
    assert names == labels
    label_only = set(re.findall(r'"([^"]+)"', re.search(r"const LABEL_ONLY = new Set\(\[(.*?)\]\)", js, re.S).group(1)))
    assert label_only <= labels and labels - label_only <= filters.KNOWN_SOURCES


def test_trend_wording_covers_both_reasons():
    """🔥 Gündemde iki nedenle konur (core/trend.py, cvemon): yalnızca "ani artış" demek listedeki CVE'ler için yanlıştır."""
    for name in ("index.js", "istatistik.js", "istatistik.html", "index.html"):
        for line in (WEB / name).read_text().splitlines():
            if "ani artış" in line:
                assert "📣" in line or "en çok konuşulan 10" in line, f"{name}: {line.strip()[:120]}"
