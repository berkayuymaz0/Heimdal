"""web/index.html içindeki filtre durum mantığının (URL <-> durum, preset tanıma) testleri; Node gerekir."""
import shutil
import subprocess
from pathlib import Path

import pytest


@pytest.mark.skipif(shutil.which("node") is None, reason="node yüklü değil")
def test_ui_state_logic():
    script = Path(__file__).parent / "js" / "ui_state.test.js"
    r = subprocess.run(["node", str(script)], capture_output=True, text=True, timeout=30)
    assert r.returncode == 0, r.stderr
