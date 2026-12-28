"""Arayüzün filtre durum mantığı (URL <-> durum, preset tanıma) ve service worker testleri; Node gerekir."""
import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.skipif(shutil.which("node") is None, reason="node yüklü değil")
@pytest.mark.parametrize("name", ["ui_state.test.js", "ui_async.test.js", "sw.test.js", "push.test.js",
                                  "istatistik.test.js"])
def test_ui_logic(name):
    script = Path(__file__).parent / "js" / name
    r = subprocess.run(["node", str(script)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
