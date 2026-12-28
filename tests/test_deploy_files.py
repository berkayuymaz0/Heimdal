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
TOOLS = ("awk", "basename", "bash", "cat", "chmod", "cmp", "cp", "cut", "dirname", "env", "find", "grep", "head", "ln", "ls", "mkdir", "mktemp",
         "mv", "rm", "sed", "seq", "sort", "ssh-keygen", "stty", "tail", "touch", "tr")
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
    "curl": 'case "$*" in *api/config*) echo "{\\"public\\":${FAKE_PUBLIC:-true}}";; esac',
    "ss": '[ -z "${LISTEN:-}" ] || printf "%s\\n" "$LISTEN"',
    "ufw": "",
    # Etkin yapılandırma: önce 00-heimdal.conf, sonra SSHD_T (sshd gibi ilk değer geçerli)
    "sshd": '''conf="$FAKE_ROOT/etc/ssh/sshd_config.d/00-heimdal.conf"
if [ "${1:-}" = -t ]; then ! { [ -f "$conf" ] && fails new-config; }; exit; fi
{ [ ! -f "$conf" ] || [ -n "${NO_INCLUDE:-}" ] || tr A-Z a-z < "$conf"; printf "%s\\n" "$SSHD_T"; } |
  awk '$1 == "port" || $1 == "listenaddress" || !seen[$1]++' ''',
    "systemctl": '''state="$FAKE_ROOT/state"; mkdir -p "$state"; unit="${@: -1}"
case "$1" in
  is-active) [ -f "$state/$unit" ];;
  start|reload-or-restart) touch "$state/$unit";;
  restart) rm -f "$state/$unit"; [ "$unit" = heimdal ] && fails restart-heimdal && exit 1; touch "$state/$unit";;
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
    env.write_text(good + "HEIMDAL_PUBLIC=0\n")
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
    monkeypatch.setattr(appmod.app.state, "public", True)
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
    assert not server.called("ufw") and not server.called("apt-get") and not server.called("systemctl")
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


def test_harden_keeps_a_stricter_root_rule(server):
    server.add_key()
    assert server.run("harden.sh", SSHD_T=SSHD_T.replace("permitrootlogin yes", "permitrootlogin no")).returncode == 0
    assert "PermitRootLogin no\n" in server.path("etc/ssh/sshd_config.d/00-heimdal.conf").read_text()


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
        assert not server.called("systemctl")


def test_harden_stops_if_a_port_cannot_be_allowed(server):
    server.add_key()
    assert server.run("harden.sh", FAIL="ufw:allow").returncode != 0
    assert not server.called("ufw --force enable") and not server.called("systemctl")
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
