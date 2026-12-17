"""Tarayıcı tarafı mantığın Node ile testleri: filtre durumu (index.html) ve veri katmanı filtreleri (data.js)."""
import shutil
import subprocess
from pathlib import Path

import pytest

JS = Path(__file__).parent / "js"


@pytest.mark.skipif(shutil.which("node") is None, reason="node yüklü değil")
@pytest.mark.parametrize("script", ["ui_state.test.js", "filters.test.js"])
def test_js(script):
    r = subprocess.run(["node", str(JS / script)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
