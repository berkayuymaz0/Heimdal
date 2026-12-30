"""Sunucu (VDS) dosyaları, .gitignore ve CI.

Betikler gerçek sistemde çalıştırılmaz: metinlerindeki mutlak yollar geçici bir klasöre çevrilir; PATH'te yalnızca zararsız temel
komutlar ve sahte sistem komutları (sshd, ufw, systemctl, apt-get, caddy …) bulunur. Sahteler çağrıları sırasıyla günlüğe yazar.
"""
import fcntl
import os
import pty
import re
import select
import shutil
import signal
import stat
import subprocess
import termios
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
VDS = ROOT / "deploy/vds"
TOOLS = ("awk", "basename", "bash", "cat", "chmod", "cmp", "cp", "cut", "date", "dirname", "env", "git", "grep", "head", "ln", "ls", "mkdir", "mktemp",
         "mv", "readlink", "rm", "sed", "test", "seq", "sort", "ssh-keygen", "stty", "tail", "touch", "tr")
SERVER_PATH = re.compile(r"(?<![\w./}])/(etc|opt|root|var|run|swapfile)\b")

COMMON_FAKE = '''#!/bin/bash
name="$(basename "$0")"
echo "$name $*" >> "$LOG"
fails() { case " ${FAIL:-} " in *" $1 "*) return 0;; esac; return 1; }
fails "$name" && exit 1
fails "$name:${1:-}" && exit 1
:
'''
FAKES = {
    "apt-get": 'case "$*" in *install*) fails apt-install && exit 1;; *) fails apt-update && exit 1;; esac; :',
    "id": '[ "${1:-}" = -u ] && echo "${FAKE_UID:-0}"; exit 0',
    "useradd": "", "sleep": "", "swapon": "", "mkswap": "", "logname": 'echo "${FAKE_LOGIN:-root}"',
    "fallocate": 'touch "${@: -1}"',
    "install": '''args=(); while [ $# -gt 0 ]; do case "$1" in -o|-g) shift 2;; *) args+=("$1"); shift;; esac; done
exec /usr/bin/install "${args[@]}"''',
    "getent": '''case "$1" in
  passwd) echo "$2:x:0:0::$FAKE_HOME:/bin/bash";;
  ahostsv4) case "$2" in www.*) [ -z "${WWW_IP:-}" ] || echo "$WWW_IP STREAM $2";; *) [ -z "${APEX_IP:-}" ] || echo "$APEX_IP STREAM $2";; esac;;
esac''',
    "python3": '''mkdir -p "$3/bin"
ln -sf "$(dirname "$0")/.venv-python" "$3/bin/python"''',
    ".venv-python": '[ "${3:-}" = install ] && fails pip && exit 1; exit 0',
    "caddy": 'cat "$3" >> "$LOG.caddy"',
    # UNHEALTHY: bu anlarda başlamış süreç yanıt vermez
    "curl": '[ -f "$FAKE_ROOT/state/heimdal" ] || exit 7; case " ${UNHEALTHY:-} " in *" $(cat "$FAKE_ROOT/state/heimdal") "*) exit 7;; esac; case "$*" in *api/config*) echo "{\\"public\\":${FAKE_PUBLIC:-true}}";; esac',
    "ss": '[ -z "${LISTEN:-}" ] || printf "%s\\n" "$LISTEN"',
    "ufw": "",
    # Dosyaların sahibi testlerde her zaman giriş yapan kullanıcıdır; $FOREIGN yolunun sahibi başkası
    "find": """owners=""; args=(); prev=""
for a in "$@"; do [ "$prev" != -user ] || { a="$(/usr/bin/id -un)"; owners=1; }; args+=("$a"); prev="$a"; done
[ -z "$owners" ] || [ -z "${FOREIGN:-}" ] || for a in "$@"; do [ ! "$a" -ef "$FOREIGN" ] || echo "$a"; done
exec /usr/bin/find "${args[@]}\"""",
    "runuser": '[ "$1 $3" = "-u --" ] || exit 2; shift 3; exec "$@"',
    # Etkin yapılandırma: önce 00-heimdal.conf, sonra SSHD_T (sshd gibi ilk değer geçerli)
    "sshd": '''conf="$FAKE_ROOT/etc/ssh/sshd_config.d/00-heimdal.conf"
if [ "${1:-}" = -t ]; then ! { [ -f "$conf" ] && fails new-config; }; exit; fi
{ [ ! -f "$conf" ] || [ -n "${NO_INCLUDE:-}" ] || tr A-Z a-z < "$conf" | grep -v "^${LOST:-yok} "; printf "%s\\n" "$SSHD_T"; } |
  awk '$1 == "port" || $1 == "listenaddress" || !seen[$1]++' ''',
    "systemctl": '''state="$FAKE_ROOT/state"; mkdir -p "$state"; unit="${@: -1}"
case "$1" in
  is-active) case "$unit" in ssh.socket) [ -n "${SOCKET:-}" ];; *) [ -f "$state/$unit" ];; esac;;
  show) case "$unit" in ssh.socket) echo "${SOCKET:-}";; heimdal) echo "@$(cat "$state/heimdal")";; esac;;
  start|reload-or-restart) echo "${NOW:-$(date +%s)}" > "$state/$unit";;
  restart) rm -f "$state/$unit"; [ "$unit" = heimdal ] && fails restart-heimdal && exit 1; echo "${NOW:-$(date +%s)}" > "$state/$unit";;
esac''',
}
SSHD_T = """port 22
listenaddress 0.0.0.0:22
listenaddress [::]:22
permitrootlogin yes
pubkeyauthentication yes
passwordauthentication yes
kbdinteractiveauthentication yes
authorizedkeysfile .ssh/authorized_keys .ssh/authorized_keys2
authenticationmethods any"""


def read(p):
    return (ROOT / p).read_text()


class Server:
    """Geçici klasörde sahte bir sunucu."""

    def __init__(self, tmp: Path, commands: Path):
        self.root, self.bin, self.log = tmp / "kok", commands, tmp / "log"
        self.app = self.root / "opt/heimdal"
        self.home = self.root / "root"
        for d in ("etc/ssh/sshd_config.d", "etc/apt/apt.conf.d", "etc/caddy", "etc/systemd/system", "var/lib", "run", "opt/heimdal/api"):
            (self.root / d).mkdir(parents=True)
        (self.app / "api/app.py").write_text("")
        (self.app / "requirements.txt").write_text("")
        (self.root / "etc/fstab").write_text("")
        self.repo = self.app / "deploy/vds"
        self.repo.mkdir(parents=True)
        for f in VDS.iterdir():
            text = f.read_text()
            (self.repo / f.name).write_text(SERVER_PATH.sub(lambda m: f"{self.root}/{m[1]}", text) if f.suffix == ".sh" else text)
        self.env = {"PATH": str(self.bin), "LOG": str(self.log), "FAKE_ROOT": str(self.root), "FAKE_HOME": str(self.home),
                    "HOME": str(tmp), "SSHD_T": SSHD_T, "TMPDIR": str(tmp)}

    def run(self, script, *args, **env):
        self.log.write_text("")
        r = subprocess.run([str(self.bin / "bash"), str(self.repo / script), *args], capture_output=True, text=True, timeout=30,
                           env=self.env | env, stdin=subprocess.DEVNULL)
        self.calls = self.log.read_text().splitlines()
        return r

    def path(self, p) -> Path:
        return self.root / p

    def called(self, prefix) -> list[int]:
        return [i for i, c in enumerate(self.calls) if c.startswith(prefix)]

    def add_key(self, prefix="", home=None):
        ssh = (home or self.home) / ".ssh"
        ssh.mkdir(parents=True, mode=0o700)
        ssh.parent.chmod(0o755)
        subprocess.run(["ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", str(ssh / "k")], check=True)
        keys = ssh / "authorized_keys"
        keys.write_text("# yorum\n\n" + prefix + (ssh / "k.pub").read_text())
        keys.chmod(0o600)
        return keys


@pytest.fixture(scope="module")
def commands(tmp_path_factory):
    """PATH'in tamamı. Durum tutmaz; testler paylaşır (macOS yeni betiğin ilk çalıştırılışını yavaşlatır)."""
    folder = tmp_path_factory.mktemp("bin")
    for tool in TOOLS:
        (folder / tool).symlink_to(shutil.which(tool))
    for name, body in FAKES.items():
        (folder / name).write_text(COMMON_FAKE + body + "\n")
        (folder / name).chmod(0o755)
    return folder


@pytest.fixture
def server(tmp_path, commands):
    return Server(tmp_path, commands)


def test_no_server_path_is_left_in_the_sandbox(server):
    """Güvence: çevrilmemiş bir yol gerçek sisteme dokunurdu."""
    for f in server.repo.glob("*.sh"):
        left = re.findall(r"(?<![\w.}])/(?:etc|opt|root|var|run|usr|home|boot|swapfile)[/\w.-]*", f.read_text().replace(str(server.root), "KOK"))
        assert set(left) <= {"/usr/bin/env", "/usr/sbin/nologin"}, (f.name, left)


# ---------------- Rehber ve betik metinleri ----------------

def test_update_uses_repo_setup():
    t = read("deploy/vds/README.md")
    assert "/opt/heimdal/deploy/vds/setup.sh" in t and "/root/heimdal-deploy/setup.sh" not in t


def test_readme_documents_restore_and_keys():
    t = read("deploy/vds/README.md")
    assert all(s in t for s in ("systemctl stop heimdal", "sudo -u heimdal", "--restore", "set-keys.sh"))
    assert all(s in t for s in ("~/heimdal-yedek", ".vapid.pem", "PasswordAuthentication=no", "HEIMDAL_PUBLIC=1", "/api/health"))


def test_readme_key_login_is_tried_before_harden():
    t = read("deploy/vds/README.md")
    assert t.index("-o PasswordAuthentication=no") < t.index("bash /opt/heimdal/deploy/vds/harden.sh")


def test_readme_backup_comes_before_the_update():
    t = read("deploy/vds/README.md")
    assert t.index("--backup-now") < t.index("pull --ff-only && bash /opt/heimdal/deploy/vds/setup.sh")


def test_harden_detects_ssh_port():
    t = read("deploy/vds/harden.sh")
    assert "sshd -T" in t and "SSH_CONNECTION" in t


def test_set_keys_asks_all():
    t = read("deploy/vds/set-keys.sh")
    assert "TELEGRAM_CHAT_ID" in t and "NVD_API_KEY" in t


def test_scripts_parse():
    files = list(VDS.glob("*.sh"))
    assert len(files) >= 3
    for f in files:
        subprocess.run(["bash", "-n", str(f)], check=True)


def test_service_runs_in_public_mode_on_loopback():
    t = read("deploy/vds/heimdal.service")
    assert "Environment=HEIMDAL_PUBLIC=1\n" in t and "--host 127.0.0.1" in t


def test_service_is_confined():
    lines = read("deploy/vds/heimdal.service").splitlines()
    for rule in ("NoNewPrivileges=true", "ProtectSystem=strict", "CapabilityBoundingSet=", "MemoryDenyWriteExecute=true",
                 "SystemCallFilter=@system-service", "SystemCallErrorNumber=EPERM"):
        assert rule in lines


def test_caddy_key_is_the_documented_one():
    """Parmak izi (v4): 0x99, uzunluk ve ilk anahtar paketinin SHA-1'i."""
    import base64
    import hashlib
    body = read("deploy/vds/caddy-stable.asc").split("\n\n", 1)[1].split("\n=", 1)[0]
    raw = base64.b64decode("".join(body.split()))
    assert raw[0] == 0x99                           # eski biçim, iki baytlık uzunluk, açık anahtar
    size = int.from_bytes(raw[1:3], "big")
    fingerprint = hashlib.sha1(raw[:3 + size]).hexdigest().upper()
    assert fingerprint in read("deploy/vds/README.md")


# ---------------- .gitignore ve CI ----------------

def _git(*args):
    return subprocess.run(["git", *args], cwd=ROOT, capture_output=True, text=True)


needs_git = pytest.mark.skipif(not (ROOT / ".git").exists() or shutil.which("git") is None, reason="git deposu değil")


@needs_git
@pytest.mark.parametrize("name", [
    "heimdal-son.db.gz", "heimdal.db.before-restore-1", "heimdal.db.before-restore-1-wal", "heimdal.env", "heimdal.db.restore-tmp",
    "heimdal-20261228.db.gz", "heimdal-20261228.vapid.pem", "heimdal-yedek/x", ".env", "deploy/vds/heimdal.env"])
def test_gitignore_covers_backups(name):
    assert _git("check-ignore", "-q", "--no-index", name).returncode == 0


@needs_git
def test_no_tracked_file_is_ignored_or_secret():
    tracked = _git("ls-files").stdout.split("\n")
    assert "deploy/vds/heimdal.env.example" in tracked
    assert _git("ls-files", "-ci", "--exclude-standard").stdout == ""
    assert not [f for f in tracked if re.search(r"\.(db|gz|pem|key|env)$|\.db[.-]|^data/", f)]


def test_ci_runs_every_js_check():
    """`node --check a.js b.js` yalnızca ilk dosyaya bakar: dosyalar tek tek verilmeli. JS testlerini pytest koşar."""
    t = read(".github/workflows/tests.yml")
    assert re.search(r"for f in web/\*\.js; do node --check \"\$f\"", t)
    assert "python -m pytest" in t and "setup-node" in t
    listed = read("tests/test_ui_state.py")
    assert all(f'"{f.name}"' in listed for f in (ROOT / "tests/js").glob("*.test.js"))


# ---------------- setup.sh ----------------

def _install(server, domain="heimdal.example.com", **env):
    r = server.run("setup.sh", domain, **env)
    assert r.returncode == 0, r.stderr
    return r


def test_first_install(server):
    _install(server)
    assert server.path("etc/heimdal/domain").read_text() == "heimdal.example.com\n"
    env = server.path("etc/heimdal/heimdal.env")
    assert stat.S_IMODE(env.stat().st_mode) == 0o600
    assert "HEIMDAL_PUBLIC_URL=https://heimdal.example.com\n" in env.read_text()
    caddy = server.path("etc/caddy/Caddyfile")
    assert "\nheimdal.example.com {" in caddy.read_text() and "header_up X-Real-IP {remote_host}" in caddy.read_text()
    assert stat.S_IMODE(caddy.stat().st_mode) == 0o644
    assert "HEIMDAL_PUBLIC=1" in server.path("etc/systemd/system/heimdal.service").read_text()
    assert server.path("state/heimdal").exists() and server.path("state/caddy").exists()
    assert 'Strict-Transport-Security "max-age=31536000"' in caddy.read_text()


def test_caddy_comes_from_its_own_signed_repo(server):
    _install(server)
    source = server.path("etc/apt/sources.list.d/caddy-stable.list").read_text()
    key = re.search(r"signed-by=(\S+)]", source)[1]
    assert Path(key).read_text() == read("deploy/vds/caddy-stable.asc") and stat.S_IMODE(Path(key).stat().st_mode) == 0o644
    assert "origin=cloudsmith/caddy/stable" in server.path("etc/apt/apt.conf.d/52heimdal-caddy").read_text()
    assert server.called("apt-get")[0] < server.called("caddy validate")[0]


def test_first_install_needs_a_domain(server):
    r = server.run("setup.sh")
    assert r.returncode != 0 and "alan adi" in r.stderr and not server.called("apt-get")


def test_update_keeps_domain_env_and_data(server):
    _install(server)
    env, data = server.path("etc/heimdal/heimdal.env"), server.path("var/lib/heimdal/heimdal.db")
    env.write_text("HEIMDAL_PUBLIC_URL=https://elle.example.com\nGITHUB_TOKEN=gizli\n")
    data.write_text("db")
    server.path("etc/caddy/Caddyfile").write_text("eski")
    r = server.run("setup.sh")
    assert r.returncode == 0, r.stderr
    assert env.read_text() == "HEIMDAL_PUBLIC_URL=https://elle.example.com\nGITHUB_TOKEN=gizli\n" and data.read_text() == "db"
    assert server.path("etc/heimdal/domain").read_text() == "heimdal.example.com\n"
    assert "\nheimdal.example.com {" in server.path("etc/caddy/Caddyfile").read_text()
    assert server.path("etc/caddy/Caddyfile.onceki").read_text() == "eski"
    assert "gizli" not in r.stdout + r.stderr


def test_domain_change_updates_url_and_keeps_keys(server):
    _install(server)
    env = server.path("etc/heimdal/heimdal.env")
    env.write_text("GITHUB_TOKEN=gizli\nHEIMDAL_PUBLIC_URL=https://heimdal.example.com\n#not\n")
    _install(server, "Yeni.Example.com")
    assert env.read_text() == "GITHUB_TOKEN=gizli\nHEIMDAL_PUBLIC_URL=https://yeni.example.com\n#not\n"
    assert stat.S_IMODE(env.stat().st_mode) == 0o600


def test_url_line_is_added_if_missing(server):
    _install(server)
    env = server.path("etc/heimdal/heimdal.env")
    env.write_text("GITHUB_TOKEN=gizli")
    _install(server)
    assert env.read_text() == "GITHUB_TOKEN=gizli\nHEIMDAL_PUBLIC_URL=https://heimdal.example.com\n"


@pytest.mark.parametrize("domain", [
    "https://a.example.com", "a.example.com/x", "a b.com", "a.com {", "a.com\nb.com", "a.com;reboot", "$(id).com", "-a.com", "a..com", ".com",
    "localhost", "1.2.3.4", "a.com:8080", "*.example.com", "a|b.com", "a&b.com", "x" * 64 + ".com", "a." * 130 + "com"])
def test_invalid_domain_changes_nothing(server, domain):
    r = server.run("setup.sh", domain)
    assert r.returncode != 0 and "Gecersiz alan adi" in r.stderr
    assert not server.called("apt-get") and not server.path("etc/heimdal").exists() and not server.path("etc/caddy/Caddyfile").exists()


def test_damaged_domain_file_is_not_used(server):
    _install(server)
    server.path("etc/heimdal/domain").write_text("a.com {\n")
    before = server.path("etc/caddy/Caddyfile").read_text()
    assert server.run("setup.sh").returncode != 0
    assert server.path("etc/caddy/Caddyfile").read_text() == before and not server.called("systemctl restart")


@pytest.mark.parametrize("fail", ["apt-update", "apt-install", "pip", "caddy:validate", "systemctl:daemon-reload", "restart-heimdal",
                                  "systemctl:reload-or-restart"])
def test_failed_step_leaves_the_previous_install_running(server, fail):
    _install(server)
    server.path("etc/systemd/system/heimdal.service").write_text("eski birim")
    server.path("etc/caddy/Caddyfile").write_text("eski caddy")
    r = server.run("setup.sh", "yeni.example.com", FAIL=fail)
    assert r.returncode != 0 and "Heimdal calisiyor" not in r.stdout
    assert server.path("state/heimdal").exists()                        # sürüyor ya da yeniden başlatıldı
    assert server.path("etc/systemd/system/heimdal.service").read_text() == "eski birim"
    if fail not in ("systemctl:daemon-reload", "restart-heimdal"):      # Caddy adımından sonrakiler
        assert server.path("etc/caddy/Caddyfile").read_text() == "eski caddy"
        assert server.path("etc/heimdal/domain").read_text() == "heimdal.example.com\n"
    assert not [f for f in server.path("etc").rglob("*") if f.name.endswith((".yeni", ".tmp"))]     # geçici dosya kalmaz


def test_unhealthy_start_is_reported(server):
    r = server.run("setup.sh", "a.example.com", FAIL="curl")
    assert r.returncode != 0 and "journalctl -u heimdal" in r.stderr


def test_setup_refuses_local_mode(server):
    """EnvironmentFile birimdeki HEIMDAL_PUBLIC=1'i ezer: vekil arkasında yerel mod yönetim uçlarını dünyaya açardı."""
    _install(server)
    env = server.path("etc/heimdal/heimdal.env")
    good = env.read_text()
    for local in ("HEIMDAL_PUBLIC=0\n", "HEIMDAL_PUBLIC=\n"):       # boş değer de birimdekini ezer, Railway dışında kapalı demektir
        env.write_text(good + local)
        r = server.run("setup.sh")
        assert r.returncode != 0 and "HEIMDAL_PUBLIC" in r.stderr and not server.called("apt-get")
    env.write_text(good + "HEIMDAL_PUBLIC=1\n")
    assert server.run("setup.sh").returncode == 0
    r = server.run("setup.sh", FAKE_PUBLIC="false")
    assert r.returncode != 0 and "herkese acik mod" in r.stderr


def test_public_mode_answer_is_what_setup_looks_for(monkeypatch):
    pytest.importorskip("httpx2")
    from fastapi.testclient import TestClient
    import api.app as appmod
    monkeypatch.setitem(appmod.app.state._state, "public", True)     # setattr geri alınırken değeri siler, sonraki testler düşerdi
    assert '"public":true' in TestClient(appmod.app).get("/api/config").text
    assert "'\"public\":true'" in read("deploy/vds/setup.sh")


def test_www_redirect_survives_a_dns_failure(server):
    www = "www.heimdal.example.com {"
    caddy = server.path("etc/caddy/Caddyfile")
    _install(server, APEX_IP="5.5.5.5", WWW_IP="5.5.5.5")
    assert www in caddy.read_text()
    assert server.run("setup.sh").returncode == 0                       # DNS yanıt vermedi
    assert www in caddy.read_text()
    assert server.run("setup.sh", APEX_IP="5.5.5.5", WWW_IP="6.6.6.6").returncode == 0
    assert www not in caddy.read_text()


def test_half_made_venv_is_completed(server):
    _install(server)
    (server.app / ".venv/bin/python").unlink()
    (server.app / ".venv/bin/python").write_text("yarım")
    assert server.run("setup.sh").returncode == 0 and server.called("python3 -m venv")
    assert server.run("setup.sh").returncode == 0 and not server.called("python3")


def _commit(server, name, when):
    """Depoda yeni sürüm: `git pull` gibi HEAD'i ilerletir."""
    env = {"PATH": os.environ["PATH"], "HOME": str(server.root), "GIT_CONFIG_NOSYSTEM": "1", "GIT_COMMITTER_DATE": f"@{when} +0000"}
    def git(*a):
        return subprocess.run(["git", "-c", "user.name=t", "-c", "user.email=t@example.com", *a], cwd=server.app, env=env, check=True,
                              capture_output=True, text=True).stdout.strip()
    if not (server.app / ".git").exists():
        git("init", "-q")
    git("commit", "-q", "--allow-empty", "-m", name)
    return git("rev-parse", "HEAD")


def _old_server(server):
    """Eski setup.sh ile kurulmuş sunucu: sürüm kaydı yok."""
    old = _commit(server, "eski", 1000)
    _install(server, NOW="1100")
    for f in ("calisan-surum", "geri-donus"):
        server.path(f"etc/heimdal/{f}").unlink(missing_ok=True)
    return old


def _return_version(server):
    f = server.path("etc/heimdal/geri-donus")
    return f.read_text().strip() if f.exists() else None


def test_first_update_records_the_version_that_ran(server):
    old = _old_server(server)
    _commit(server, "yeni", 2000)
    assert server.run("setup.sh", NOW="2100").returncode == 0
    assert _return_version(server) == old
    assert server.run("setup.sh", NOW="2200").returncode == 0           # aynı sürüm ikinci kez
    assert _return_version(server) == old


@pytest.mark.parametrize("fail", ["apt-update", "pip", "caddy:validate", "restart-heimdal", "curl"])
def test_failed_and_repeated_update_keeps_the_way_back(server, fail):
    old = _old_server(server)
    broken = _commit(server, "bozuk", 2000)
    # "curl": yeni sürüm başladı ama sağlıklı değil; kayıt eski süreç yanıt verirken alınmış olmalı
    env = {"FAIL": fail} if fail != "curl" else {"UNHEALTHY": "2100 2200"}
    for now in ("2100", "2200"):
        assert server.run("setup.sh", NOW=now, **env).returncode != 0
        assert _return_version(server) == old
    _commit(server, "duzeltme", 3000)
    assert server.run("setup.sh", NOW="3100", UNHEALTHY="2100 2200").returncode == 0
    # Servis durduktan sonra yeniden başlatılamadıysa geri başlatılan süreç yeni kodu açmış ve sağlıklı çalışmıştır
    assert _return_version(server) == (broken if fail == "restart-heimdal" else old)


def test_next_update_returns_to_the_last_running_version(server):
    _old_server(server)
    second = _commit(server, "ikinci", 2000)
    assert server.run("setup.sh", NOW="2100").returncode == 0
    _commit(server, "ucuncu", 3000)
    assert server.run("setup.sh", NOW="3100").returncode == 0
    assert _return_version(server) == second


def test_code_pulled_but_never_started_is_not_a_way_back(server):
    old = _old_server(server)
    _commit(server, "cekildi ama baslamadi", 2000)
    _commit(server, "yeni", 3000)
    assert server.run("setup.sh", NOW="3100").returncode == 0
    assert _return_version(server) == old


def test_readme_returns_to_the_recorded_version():
    t = read("deploy/vds/README.md")
    assert 'reset --hard "$(cat /etc/heimdal/geri-donus)"' in t and "ORIG_HEAD" not in t
    assert "git -C /opt/heimdal reflog" in t and "reset --hard SURUM_KODU" in t         # kayıt yoksa


def test_missing_return_version_changes_nothing(tmp_path):
    """README'deki geri dönüş komutu, kayıt dosyası yokken kodu olduğu yerde bırakır."""
    repo = tmp_path / "depo"
    git = ["git", "-c", "user.name=t", "-c", "user.email=t@t", "-C", str(repo)]
    subprocess.run(["git", "init", "-q", str(repo)], check=True)
    for n in "12":
        (repo / "f").write_text(n)
        subprocess.run([*git, "add", "f"], check=True)
        subprocess.run([*git, "commit", "-qm", n], check=True)
    r = subprocess.run(["bash", "-c", f'git -C "{repo}" reset --hard "$(cat {tmp_path}/yok)"'], capture_output=True, text=True)
    assert r.returncode != 0 and (repo / "f").read_text() == "2"


@pytest.mark.parametrize("value", ["1", "true", "yes", "on"])
def test_docs_name_every_value_that_opens_public_mode(value):
    table = next(ln for ln in read("README.md").splitlines() if ln.startswith("| `HEIMDAL_PUBLIC` |"))
    assert f"`{value}`" in table and value in read("deploy/vds/heimdal.env.example")


def test_readme_download_stops_without_a_backup(tmp_path):
    """Boş ad `.*` olurdu: tar bütün veri klasörünü (üst klasörle) indirirdi."""
    line = next(x for x in read("deploy/vds/README.md").splitlines() if "tar -cf" in x)
    remote = re.search(r"root@SUNUCU_IP '(.*?)' \|", line)[1].replace("/var/lib/heimdal/backups", str(tmp_path))
    r = subprocess.run(["bash", "-c", remote], capture_output=True)
    assert r.returncode != 0 and r.stdout == b""
    (tmp_path / "heimdal-20261228.db.gz").write_text("x")
    assert subprocess.run(["bash", "-c", remote], capture_output=True).returncode == 0


def test_moved_caddyfile_is_announced(server):
    assert "Caddyfile.onceki" not in _install(server).stdout
    server.path("etc/caddy/Caddyfile").write_text("elle")
    assert "Caddyfile.onceki" in server.run("setup.sh").stdout
    assert "Caddyfile.onceki" not in server.run("setup.sh").stdout


@pytest.mark.parametrize("before", ["", "https://heimdal.example.com"])
def test_url_is_repaired_after_a_kill_during_a_domain_change(server, before):
    """Ad yazıldı, HEIMDAL_PUBLIC_URL yazılamadan süreç öldü; sonraki çalıştırma alan adı almıyor."""
    _install(server)
    env = server.path("etc/heimdal/heimdal.env")
    env.write_text(f"HEIMDAL_PUBLIC_URL={before}\n")
    awk = server.bin.parent / "awk-oldurur"
    awk.mkdir(exist_ok=True)
    (awk / "awk").write_text('#!/bin/bash\ncase "$*" in *HEIMDAL_PUBLIC_URL=*) kill -9 $PPID; exit 1;; esac\nexec /usr/bin/awk "$@"\n')
    (awk / "awk").chmod(0o755)
    assert server.run("setup.sh", "yeni.example.com", PATH=f"{awk}:{server.bin}").returncode != 0
    assert server.path("etc/heimdal/domain").read_text() == "yeni.example.com\n"
    assert server.run("setup.sh").returncode == 0
    assert env.read_text() == "HEIMDAL_PUBLIC_URL=https://yeni.example.com\n"
    env.write_text("HEIMDAL_PUBLIC_URL=https://elle.example.com\n")          # onarım bitti: elle yazılan değer korunur
    assert server.run("setup.sh").returncode == 0 and "elle" in env.read_text()


def test_health_wait_is_bounded(server):
    r = server.run("setup.sh", "a.example.com")
    calls = [c for c in server.calls if c.startswith("curl")]
    assert r.returncode == 0 and calls and all("--max-time" in c for c in calls)


def test_idn_domain_message(server):
    r = server.run("setup.sh", "güvenlik.example.com")
    assert r.returncode != 0 and "xn--" in r.stderr


# ---------------- harden.sh ----------------

def test_harden_opens_ports_before_firewall_and_sshd(server):
    server.add_key()
    r = server.run("harden.sh", SSH_CONNECTION="9.9.9.9 50000 5.5.5.5 2222", SSHD_T=SSHD_T.replace("port 22", "port 2200\nport 22", 1)
                   + "\nlistenaddress [::]:2201", LISTEN='LISTEN 0 128 0.0.0.0:2202 0.0.0.0:* users:(("sshd",pid=1,fd=3))\n'
                   'LISTEN 0 128 127.0.0.1:9000 0.0.0.0:* users:(("sshd",pid=2,fd=3))\nLISTEN 0 128 *:8443 *:* users:(("caddy",pid=3,fd=3))')
    assert r.returncode == 0, r.stderr
    allowed = [server.calls[i].split()[-1] for i in server.called("ufw allow")]
    assert allowed == ["22/tcp", "2200/tcp", "2201/tcp", "2202/tcp", "2222/tcp", "80/tcp", "443/tcp"]
    enable = server.called("ufw --force enable")[0]
    assert max(server.called("ufw allow")) < enable < server.called("sshd -t")[0] < server.called("systemctl try-reload-or-restart ssh")[0]
    conf = server.path("etc/ssh/sshd_config.d/00-heimdal.conf")
    assert "PasswordAuthentication no" in conf.read_text() and "PermitRootLogin prohibit-password" in conf.read_text()
    assert server.path("etc/fstab").read_text().count("/swapfile none swap") == 1
    reboot = server.path("etc/apt/apt.conf.d/52heimdal-yeniden-baslat").read_text()
    assert 'Automatic-Reboot "true"' in reboot and re.search(r'Automatic-Reboot-Time "\d\d:00"', reboot)


def test_harden_twice(server):
    server.add_key()
    assert server.run("harden.sh").returncode == 0
    conf = server.path("etc/ssh/sshd_config.d/00-heimdal.conf")
    first = conf.read_text()
    r = server.run("harden.sh")
    assert r.returncode == 0, r.stderr
    assert conf.read_text() == first and server.path("etc/fstab").read_text().count("swap") == 2     # tek satırda iki kez geçer


@pytest.mark.parametrize("env", [
    {"FAIL": "sshd"},
    {"SSHD_T": SSHD_T.replace("port 22\n", "").replace(":22", "")},                # port yok
    {"SSHD_T": SSHD_T.replace("pubkeyauthentication yes", "pubkeyauthentication no")},
    {"SSHD_T": SSHD_T.replace("methods any", "methods publickey,keyboard-interactive")},
    {"SSHD_T": SSHD_T.replace(".ssh/authorized_keys .ssh/authorized_keys2", "none")},
    {"FAKE_UID": "1000"},
])
def test_harden_stops_before_any_change(server, env):
    server.add_key()
    r = server.run("harden.sh", **env)
    assert r.returncode != 0 and r.stderr
    _nothing_changed(server)


def _nothing_changed(server):
    assert not server.called("ufw") and not server.called("apt-get") and not server.called("systemctl try-reload")
    assert not list(server.path("etc/ssh/sshd_config.d").iterdir()) and not server.path("etc/apt/apt.conf.d/20auto-upgrades").exists()


@pytest.mark.parametrize("content", [None, "", "# yalnız yorum\n", "ssh-ed25519 bozuk\n"])
def test_harden_needs_a_usable_key(server, content):
    if content is not None:
        server.add_key().write_text(content)
    r = server.run("harden.sh")
    assert r.returncode != 0 and "anahtar" in r.stderr
    _nothing_changed(server)


def test_harden_ignores_forced_command_keys(server):
    """Bulut görüntülerinde root'un anahtarı yalnızca 'ubuntu ile gir' yazıp kapanır."""
    server.add_key('no-pty,command="echo Please login as ubuntu" ')
    assert server.run("harden.sh").returncode != 0
    _nothing_changed(server)


def test_harden_rejects_keys_sshd_would_ignore(server):
    server.add_key().chmod(0o666)
    r = server.run("harden.sh")
    assert r.returncode != 0 and "chmod" in r.stderr
    _nothing_changed(server)


def test_harden_checks_the_user_who_logged_in(server, tmp_path):
    server.add_key()            # root'un anahtarı var, giriş yapan ubuntu'nun yok
    home = tmp_path / "ubuntu"
    home.mkdir()
    assert server.run("harden.sh", SUDO_USER="ubuntu", FAKE_HOME=str(home)).returncode != 0
    assert server.run("harden.sh", FAKE_LOGIN="ubuntu", FAKE_HOME=str(home)).returncode != 0
    _nothing_changed(server)
    server.add_key(home=home)
    assert server.run("harden.sh", SUDO_USER="ubuntu", FAKE_HOME=str(home)).returncode == 0


@pytest.mark.parametrize("rule", ["no", "forced-commands-only"])
def test_harden_refuses_if_root_cannot_log_in_by_ssh(server, rule):
    """Konsoldan root: anahtarı SSH'de işe yaramaz, SSH'ye şifreyle giren başka kullanıcı dışarıda kalırdı."""
    server.add_key()
    assert server.run("harden.sh", SSHD_T=SSHD_T.replace("permitrootlogin yes", f"permitrootlogin {rule}")).returncode != 0
    _nothing_changed(server)


def test_harden_keeps_a_stricter_root_rule(server):
    server.add_key()
    assert server.run("harden.sh", SUDO_USER="ubuntu", SSHD_T=SSHD_T.replace("permitrootlogin yes", "permitrootlogin no")).returncode == 0
    assert "PermitRootLogin no\n" in server.path("etc/ssh/sshd_config.d/00-heimdal.conf").read_text()


# Soketle başlatılan SSH: dinleyen süreç systemd'dir, sshd -T portu bilmez
SYSTEMD_LISTENER = 'LISTEN 0 4096 *:2222 *:* users:(("systemd",pid=1,fd=80))'


def test_harden_reads_the_ssh_socket_port(server):
    server.add_key()
    r = server.run("harden.sh", LISTEN=SYSTEMD_LISTENER, SOCKET="Listen=0.0.0.0:2222 (Stream)\nListen=[::]:2223 (Stream)")
    assert r.returncode == 0, r.stderr
    allowed = [server.calls[i].split()[-1] for i in server.called("ufw allow")]
    assert allowed == ["22/tcp", "2222/tcp", "2223/tcp", "80/tcp", "443/tcp"]


def test_harden_stops_if_the_ssh_socket_port_is_unknown(server):
    server.add_key()
    r = server.run("harden.sh", LISTEN=SYSTEMD_LISTENER, SOCKET="Listen=bilinmeyen")
    assert r.returncode != 0 and "ssh.socket" in r.stderr
    _nothing_changed(server)


@pytest.mark.parametrize("options,ok", [
    ('expiry-time="20200101" ', False), ('expiry-time="202001011200Z" ', False), ('no-pty,expiry-time="20200101120000" ', False),
    ('expiry-time="20990101" ', True), ('expiry-time="209901011200Z" ', True), ('expiry-time="yarin" ', False), ('EXPIRY-TIME="20200101" ', False),
    ('expiry-time="20990101",expiry-time="20200101" ', False), ('from="10.0.0.0/8" ', False), ("cert-authority ", False), ("no-pty ", True)])
def test_harden_accepts_only_keys_that_surely_work(server, options, ok):
    server.add_key(options)
    r = server.run("harden.sh")
    assert (r.returncode == 0) is ok
    if not ok:
        assert all(w in r.stderr for w in ("from=", "command=", "suresi gecmis", "cert-authority"))     # neden sayılmadığı yazar
        _nothing_changed(server)


def test_harden_finds_a_good_key_after_an_expired_one(server):
    keys = server.add_key('expiry-time="20200101" ')
    keys.write_text(keys.read_text() + (keys.parent / "k.pub").read_text())
    assert server.run("harden.sh").returncode == 0


@pytest.mark.parametrize("path", ["root/.ssh/authorized_keys", "root/.ssh", "root"])
def test_harden_rejects_keys_owned_by_someone_else(server, path):
    server.add_key()
    r = server.run("harden.sh", FOREIGN=str(server.path(path)))
    assert r.returncode != 0 and "chown" in r.stderr
    _nothing_changed(server)


def test_harden_rejects_keys_the_user_cannot_read(server):
    server.add_key()
    r = server.run("harden.sh", FAIL="runuser")
    assert r.returncode != 0 and "okuyamiyor" in r.stderr
    _nothing_changed(server)


def test_harden_checks_keyboard_interactive_too(server):
    server.add_key()
    r = server.run("harden.sh", LOST="kbdinteractiveauthentication")
    assert r.returncode != 0 and not server.path("etc/ssh/sshd_config.d/00-heimdal.conf").exists()


@pytest.mark.parametrize("text,warned", [
    ("PasswordAuthentication yes\n", False), ("Match User ali\n  X11Forwarding no\n", False), ("#Match User ali\n#PasswordAuthentication yes\n", False),
    ("Match User ali\n  PasswordAuthentication yes\n", True), ("match all\nkbdinteractiveauthentication=yes\n", True)])
def test_harden_warns_about_match_blocks(server, text, warned):
    server.add_key()
    server.path("etc/ssh/sshd_config").write_text(text)
    r = server.run("harden.sh")
    assert r.returncode == 0 and ("Match" in r.stderr) is warned


@pytest.mark.parametrize("env", [{"FAIL": "new-config"}, {"FAIL": "systemctl"}, {"NO_INCLUDE": "1"}])
@pytest.mark.parametrize("previous", [None, "# onceki\n"])
def test_harden_undoes_a_rejected_ssh_config(server, env, previous):
    server.add_key()
    conf = server.path("etc/ssh/sshd_config.d/00-heimdal.conf")
    if previous:
        conf.write_text(previous)
    r = server.run("harden.sh", **env)
    assert r.returncode != 0 and "Tamam" not in r.stdout
    assert (conf.read_text() if conf.exists() else None) == previous
    if "FAIL" not in env or env["FAIL"] == "new-config":
        assert not server.called("systemctl try-reload")


def test_harden_stops_if_a_port_cannot_be_allowed(server):
    server.add_key()
    assert server.run("harden.sh", FAIL="ufw:allow").returncode != 0
    assert not server.called("ufw --force enable") and not server.called("systemctl try-reload")
    assert not list(server.path("etc/ssh/sshd_config.d").iterdir())


def test_harden_swap_failure_is_only_a_warning(server):
    server.add_key()
    r = server.run("harden.sh", FAIL="fallocate")
    assert r.returncode == 0 and "swap" in r.stderr and server.path("etc/fstab").read_text() == ""


# ---------------- set-keys.sh ----------------

def _own_terminal():
    """Ctrl-C bu uçbirimden gelsin ve işlensin (arka planda koşan pytest'te SIGINT yok sayılmış olabilir)."""
    fcntl.ioctl(0, termios.TIOCSCTTY, 0)
    signal.signal(signal.SIGINT, signal.SIG_DFL)


def _set_keys(server, env_file, answers, **env):
    """Betiği sahte bir uçbirimde çalıştırır; (çıkış kodu, ekranda görünen her şey)."""
    master, slave = pty.openpty()
    server.log.write_text("")
    p = subprocess.Popen([str(server.bin / "bash"), str(server.repo / "set-keys.sh")], stdin=slave, stdout=slave, stderr=slave,
                         env=server.env | {"ENV_FILE": str(env_file)} | env, start_new_session=True,
                         preexec_fn=_own_terminal)
    os.close(slave)
    screen, prompts, deadline = b"", 0, time.time() + 20
    try:
        while time.time() < deadline:
            if not select.select([master], [], [], 0.2)[0]:
                if p.poll() is not None:
                    break
                continue
            try:
                chunk = os.read(master, 4096)
            except OSError:         # uçbirim kapandı
                break
            if not chunk:
                break
            screen += chunk
            while prompts < len(answers) and len(re.findall(rb"^[A-Z_]+: ", screen, re.M)) > prompts:
                if answers[prompts] == "\x03":
                    time.sleep(0.3)     # bash, read'e girerken tam o anda gelen sinyali bir sonraki tuşa kadar bekletebilir
                os.write(master, answers[prompts].encode() + b"\n")
                prompts += 1
        code = p.wait(timeout=5)
    finally:
        p.kill()
        os.close(master)
    server.calls = server.log.read_text().splitlines()
    return code, screen.decode()


@pytest.fixture
def env_file(tmp_path):
    f = tmp_path / "ayar" / "heimdal.env"
    f.parent.mkdir()
    f.write_text("# not\nGITHUB_TOKEN=eski\nVULNCHECK_API_TOKEN=kalir\nTELEGRAM_BOT_TOKEN=\nTELEGRAM_CHAT_ID=\nHEIMDAL_SCANNER=1")
    f.chmod(0o644)
    return f


def test_set_keys_hides_input_and_keeps_empty_answers(server, env_file):
    code, screen = _set_keys(server, env_file, ["ghp_GIZLI1", "", "nvd-GIZLI2", " 123:GIZLI3 ", "-1009876543210"])
    assert code == 0, screen
    assert "GIZLI" not in screen and "-1009876543210" not in screen
    lines = env_file.read_text().splitlines()
    assert sorted(lines) == sorted(["# not", "GITHUB_TOKEN=ghp_GIZLI1", "VULNCHECK_API_TOKEN=kalir", "NVD_API_KEY=nvd-GIZLI2",
                                    "TELEGRAM_BOT_TOKEN=123:GIZLI3", "TELEGRAM_CHAT_ID=-1009876543210", "HEIMDAL_SCANNER=1"])
    assert stat.S_IMODE(env_file.stat().st_mode) == 0o600
    assert server.called("systemctl restart heimdal") and [f.name for f in env_file.parent.iterdir()] == ["heimdal.env"]
    assert "GIZLI" not in server.log.read_text()


def test_set_keys_without_answers_changes_nothing(server, env_file):
    before = env_file.read_text()
    code, screen = _set_keys(server, env_file, [""] * 5)
    assert code == 0 and env_file.read_text() == before and not server.called("systemctl")


def test_set_keys_warns_when_chat_id_is_missing(server, env_file):
    code, screen = _set_keys(server, env_file, ["", "", "", "123:abc", ""])
    assert code == 0 and "TELEGRAM_CHAT_ID" in screen.split("kaydedildi")[-1] and "UYARI" in screen
    code, screen = _set_keys(server, env_file, ["", "", "", "", "@kanaladi"])
    assert code == 0 and "UYARI" not in screen and "TELEGRAM_CHAT_ID=@kanaladi" in env_file.read_text()


def test_set_keys_rejects_bad_values(server, env_file):
    before = env_file.read_text()
    code, screen = _set_keys(server, env_file, ["ghp_$(id)", 'a"b', "", "", "grubum"])
    assert code == 0 and screen.count("gecersiz") == 3 and env_file.read_text() == before
    assert "$(id)" not in screen and "grubum" not in screen


def test_set_keys_interrupted_changes_nothing(server, env_file):
    before = env_file.read_text()
    code, screen = _set_keys(server, env_file, ["ghp_GIZLI", "\x03"])       # Ctrl-C
    assert code != 0 and env_file.read_text() == before and "GIZLI" not in screen
    assert [f.name for f in env_file.parent.iterdir()] == ["heimdal.env"]


def test_set_keys_needs_a_terminal(server, env_file):
    """`ssh` -t olmadan çağrılırsa yazılanı kullanıcının kendi uçbirimi gösterirdi."""
    r = server.run("set-keys.sh", ENV_FILE=str(env_file))
    assert r.returncode != 0 and "ssh -t" in r.stderr
