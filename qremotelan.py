#!/usr/bin/env python3
"""qremotelan.py — Guided, cross-platform LAN DWC orchestrator (PS Portal <-> PS5).

Automates the entire end-to-end flow in a single terminal (macOS, Linux, Windows)
without manual IP entry, manual `xz -d`, or juggling multiple terminals:

  - Downloads and SHA-256 verifies official `frida-server-17.32.3-android-arm64.xz`
    into `.cache/` using Python's built-in `lzma`.
  - Auto-discovers the PS5 (`ps5/dist/qremotelan.elf` on :19100) and verifies
    that `SceRemotePlay` is patched (`"patched": true`).
  - Auto-discovers the rooted PS Portal (:5555 via ADB), auto-elevates root
    (`uid=0` / `adb root` / `su`), applies RAM-only firewall rules
    (`--block-updater`, `--lan-only`), starts `frida-server` bound to
    `127.0.0.1:27045`, and sets up `adb forward`.
  - Chains `portal/portal_inject.py`, automatic Qmaster restart, and
    `portal/portal_hook.py --eternalize` so hooks remain resident in Qmaster RAM
    and the PC is no longer needed while playing or reconnecting.

Subcommands:
  python3 qremotelan.py                 # interactive guided wizard (default)
  python3 qremotelan.py connect         # home LAN flow (auto-discover & connect)
  python3 qremotelan.py prepare-portal  # Option A: prep Portal on isolated ESP32 AP
  python3 qremotelan.py download-frida  # pre-download & verify frida-server in .cache/
  python3 qremotelan.py status          # scan LAN and show PS5 / Portal / Frida state
  python3 qremotelan.py clean           # clear injected DWC state + RAM firewall rules
  python3 qremotelan.py unblock-net     # remove RAM iptables rules live (no reboot)
"""
import argparse
import hashlib
import ipaddress
import json
import lzma
import os
import platform
import re
import shutil
import socket
import subprocess
import sys
import time
import urllib.request
from concurrent.futures import ThreadPoolExecutor

ROOT_DIR = os.path.dirname(os.path.abspath(__file__))
PORTAL_DIR = os.path.join(ROOT_DIR, "portal")
CACHE_DIR = os.path.join(ROOT_DIR, ".cache")

FRIDA_VERSION = "17.32.3"
FRIDA_FILENAME = "frida-server-%s-android-arm64" % FRIDA_VERSION
FRIDA_XZ_URL = (
    "https://github.com/frida/frida/releases/download/%s/%s.xz"
    % (FRIDA_VERSION, FRIDA_FILENAME)
)
FRIDA_XZ_SHA256 = "fb362c48723f378352b6610b0f3df7ba8ae8350a162535b5941fe23e6bc1c8f5"
FRIDA_BIN_SHA256 = "9cc616a2683b051b59974f387046b0610d912d8ae6b0dd96a86fdc6b36d21255"
FRIDA_CACHE_PATH = os.path.join(CACHE_DIR, FRIDA_FILENAME)

PS5_PORT_DEFAULT = 19100
ADB_PORT_DEFAULT = 5555
FRIDA_PORT_DEFAULT = 27045

IS_WINDOWS = platform.system() == "Windows"
USE_COLOR = sys.stdout.isatty() and (not IS_WINDOWS or os.environ.get("WT_SESSION") or os.environ.get("TERM"))
C_BOLD = "\033[1m" if USE_COLOR else ""
C_CYAN = "\033[1;36m" if USE_COLOR else ""
C_GREEN = "\033[1;32m" if USE_COLOR else ""
C_YELLOW = "\033[1;33m" if USE_COLOR else ""
C_RED = "\033[1;31m" if USE_COLOR else ""
C_MAG = "\033[1;35m" if USE_COLOR else ""
C_END = "\033[0m" if USE_COLOR else ""


# ------------------------------------------------------------------ UI helpers
def log(msg):
    print("[%s] %s" % (time.strftime("%H:%M:%S"), msg), flush=True)


def ok(msg):
    print("%s[OK]%s %s" % (C_GREEN, C_END, msg), flush=True)


def warn(msg):
    print("%s[!]%s %s" % (C_YELLOW, C_END, msg), flush=True)


def err(msg):
    print("%s[ERROR]%s %s" % (C_RED, C_END, msg), file=sys.stderr, flush=True)


def action(msg):
    print("\n%s>>> ACTION: %s%s\n" % (C_MAG, msg, C_END), flush=True)


def banner(step, total, title):
    print("\n" + C_CYAN + "=" * 72 + C_END, flush=True)
    print("%s  STEP %d/%d — %s%s" % (C_CYAN, step, total, title, C_END), flush=True)
    print(C_CYAN + "=" * 72 + C_END, flush=True)


def pause(prompt_text):
    try:
        input("\n%s>>> %s  [Press ENTER] %s" % (C_BOLD, prompt_text, C_END))
    except EOFError:
        pass


# ------------------------------------------------------------------ env / tools
def venv_python():
    candidates = [
        os.path.join(ROOT_DIR, ".venv", "Scripts", "python.exe"),
        os.path.join(ROOT_DIR, ".venv", "bin", "python"),
        os.path.join(ROOT_DIR, ".venv", "bin", "python3"),
    ]
    for p in candidates:
        if os.path.isfile(p):
            return p
    return sys.executable


def find_adb():
    p = shutil.which("adb")
    if p:
        return p
    home = os.path.expanduser("~")
    extras = [
        os.path.join(home, "Library", "Android", "sdk", "platform-tools", "adb"),
        os.path.join(home, "Android", "Sdk", "platform-tools", "adb"),
        os.path.join(os.environ.get("LOCALAPPDATA", ""), "Android", "Sdk", "platform-tools", "adb.exe"),
        "/opt/homebrew/bin/adb",
        "/usr/local/bin/adb",
    ]
    for c in extras:
        if c and os.path.isfile(c):
            return c
    return None


def require_adb():
    adb = find_adb()
    if not adb:
        raise RuntimeError(
            "adb (Android Platform Tools) not found in PATH.\n"
            "Install it first (macOS: `brew install android-platform-tools`, "
            "Debian/Ubuntu: `sudo apt install adb`, Windows: Android Platform Tools)."
        )
    return adb


def ensure_python_env():
    """Return a Python executable with `frida` and `cryptography` installed.

    Automatically creates `.venv` and installs `requirements.txt` on first run
    (works natively on macOS, Linux, and Windows without running setup_env.sh).
    """
    py = venv_python()
    r = subprocess.run(
        [py, "-c", "import frida, cryptography"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if r.returncode == 0:
        return py

    venv_dir = os.path.join(ROOT_DIR, ".venv")
    req_file = os.path.join(ROOT_DIR, "requirements.txt")
    if not os.path.isfile(req_file):
        raise RuntimeError("Missing requirements.txt at %s" % req_file)

    vpy = (
        os.path.join(venv_dir, "Scripts", "python.exe")
        if IS_WINDOWS
        else os.path.join(venv_dir, "bin", "python")
    )
    if not os.path.isfile(vpy):
        log("Creating local Python virtual environment in .venv ...")
        cr = subprocess.run([sys.executable, "-m", "venv", venv_dir])
        if cr.returncode != 0 or not os.path.isfile(vpy):
            raise RuntimeError(
                "Failed to create virtual environment in %s.\n"
                "On Debian/Ubuntu, install `python3-venv` or create `.venv` manually." % venv_dir
            )

    log("Installing Python dependencies from requirements.txt into .venv ...")
    ir = subprocess.run([vpy, "-m", "pip", "install", "-r", req_file])
    if ir.returncode != 0:
        raise RuntimeError(
            "Failed to install dependencies from requirements.txt.\n"
            "Make sure this PC is connected to the Internet on first run (or run `./setup_env.sh` beforehand)."
        )

    chk = subprocess.run(
        [vpy, "-c", "import frida, cryptography"],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        text=True,
    )
    if chk.returncode != 0:
        raise RuntimeError(
            "Dependencies installed, but importing frida/cryptography failed: %s"
            % (chk.stderr or chk.stdout).strip()
        )
    ok("Local Python environment (.venv) ready.")
    return vpy


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            chunk = f.read(1 << 20)
            if not chunk:
                break
            h.update(chunk)
    return h.hexdigest()


def ensure_frida_binary(custom_path=None):
    if custom_path:
        if not os.path.isfile(custom_path):
            raise RuntimeError("frida-server binary not found at: %s" % custom_path)
        return custom_path

    os.makedirs(CACHE_DIR, exist_ok=True)
    if os.path.isfile(FRIDA_CACHE_PATH):
        got = sha256_file(FRIDA_CACHE_PATH)
        if got == FRIDA_BIN_SHA256:
            ok("Using verified cached %s" % os.path.relpath(FRIDA_CACHE_PATH, ROOT_DIR))
            return FRIDA_CACHE_PATH
        warn("Cached frida-server checksum mismatch; re-downloading...")

    xz_path = FRIDA_CACHE_PATH + ".xz"
    log("Downloading %s.xz from official Frida releases..." % FRIDA_FILENAME)
    req = urllib.request.Request(FRIDA_XZ_URL, headers={"User-Agent": "qRemoteLan/1.0"})
    try:
        with urllib.request.urlopen(req, timeout=60) as resp, open(xz_path, "wb") as out:
            total = int(resp.headers.get("Content-Length") or 0)
            done = 0
            while True:
                chunk = resp.read(1 << 18)
                if not chunk:
                    break
                out.write(chunk)
                done += len(chunk)
                if total and sys.stdout.isatty():
                    pct = int(done * 100 / total)
                    print("\r    downloaded %d%% (%.1f / %.1f MB)" % (pct, done / 1e6, total / 1e6), end="", flush=True)
            if total and sys.stdout.isatty():
                print("", flush=True)
    except Exception as e:
        if os.path.exists(xz_path):
            try:
                os.remove(xz_path)
            except OSError:
                pass
        raise RuntimeError(
            "Failed to download %s (%s).\n"
            "If this PC is currently on an offline ESP32 AP, run `python3 qremotelan.py download-frida` "
            "first while connected to the Internet, or pass `--frida-bin <path>`." % (FRIDA_XZ_URL, e)
        )

    xz_hash = sha256_file(xz_path)
    if xz_hash != FRIDA_XZ_SHA256:
        os.remove(xz_path)
        raise RuntimeError("SHA-256 mismatch on downloaded .xz archive (got %s)" % xz_hash)

    log("Decompressing %s.xz ..." % FRIDA_FILENAME)
    tmp_out = FRIDA_CACHE_PATH + ".tmp"
    with lzma.open(xz_path, "rb") as src, open(tmp_out, "wb") as dst:
        shutil.copyfileobj(src, dst, length=1 << 20)
    os.remove(xz_path)

    bin_hash = sha256_file(tmp_out)
    if bin_hash != FRIDA_BIN_SHA256:
        os.remove(tmp_out)
        raise RuntimeError("SHA-256 mismatch on decompressed frida-server (got %s)" % bin_hash)

    os.replace(tmp_out, FRIDA_CACHE_PATH)
    try:
        os.chmod(FRIDA_CACHE_PATH, 0o755)
    except OSError:
        pass
    ok("Downloaded and SHA-256 verified %s" % os.path.relpath(FRIDA_CACHE_PATH, ROOT_DIR))
    return FRIDA_CACHE_PATH


# ------------------------------------------------------------------ networking / discovery
def tcp_open(host, port, timeout=0.35):
    try:
        with socket.create_connection((host, port), timeout=timeout):
            return True
    except OSError:
        return False


def local_ipv4_addrs():
    """Return active non-loopback private IPv4 addresses on this host (cross-platform)."""
    found = []

    def add_ip(ip_s):
        try:
            ip = ipaddress.IPv4Address(ip_s)
        except ValueError:
            return
        if ip.is_loopback or ip.is_link_local or ip.is_multicast or ip.is_unspecified:
            return
        if not ip.is_private:
            return
        # Skip common macOS/container virtual bridge ranges unless nothing else exists
        if ip_s not in found:
            found.append(ip_s)

    # 1. Socket routing probes (do not transmit packets)
    for target in ("8.8.8.8", "192.168.1.1", "192.168.0.1", "192.168.4.1", "10.0.0.1"):
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect((target, 80))
            add_ip(s.getsockname()[0])
            s.close()
        except OSError:
            pass

    # 2. OS interface inspection (catches isolated APs with no default route)
    cmds = []
    sysname = platform.system()
    if sysname == "Windows":
        cmds.append(["ipconfig"])
    elif sysname == "Linux":
        cmds.append(["ip", "-o", "-4", "addr", "show"])
        cmds.append(["ifconfig"])
    else:
        cmds.append(["ifconfig"])

    for cmd in cmds:
        if not shutil.which(cmd[0]):
            continue
        try:
            out = subprocess.check_output(cmd, text=True, errors="replace", stderr=subprocess.DEVNULL, timeout=4)
        except Exception:
            continue
        if sysname == "Windows":
            for m in re.findall(r"(?:IPv4|IP Address)[^:]*:\s*([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out, re.IGNORECASE):
                add_ip(m)
        else:
            for m in re.findall(r"\binet\s+(?:addr:)?([0-9]+\.[0-9]+\.[0-9]+\.[0-9]+)", out):
                add_ip(m)
        if found:
            break

    return found


def local_scan_hosts():
    """Build deduplicated list of /24 peer hosts on the active private subnet(s)."""
    ips = local_ipv4_addrs()
    # Prefer typical home/ESP32 LAN ranges first (192.168.x, 10.x, 172.16-31.x)
    preferred = [i for i in ips if not i.startswith(("198.19.", "192.168.64.", "172.17."))]
    if preferred:
        ips = preferred

    hosts = []
    seen_nets = []
    my_ips = set(ips)
    for ip_s in ips[:4]:
        net = ipaddress.IPv4Network("%s/24" % ip_s, strict=False)
        net_s = str(net)
        if net_s in seen_nets:
            continue
        seen_nets.append(net_s)
        for h in net.hosts():
            hs = str(h)
            if hs not in my_ips:
                hosts.append(hs)
    return hosts, seen_nets


def scan_tcp_port(port, hosts=None):
    if hosts is None:
        hosts, _ = local_scan_hosts()
    if not hosts:
        return []

    def probe(ip):
        return ip if tcp_open(ip, port, timeout=0.35) else None

    found = []
    with ThreadPoolExecutor(max_workers=64) as ex:
        for res in ex.map(probe, hosts):
            if res:
                found.append(res)
    return found


# ------------------------------------------------------------------ PS5 helpers
def ps5_get_json(ip, path, port=PS5_PORT_DEFAULT, timeout=3.0):
    url = "http://%s:%d%s" % (ip, port, path)
    with urllib.request.urlopen(url, timeout=timeout) as r:
        return json.loads(r.read().decode("utf-8", "replace"))


def probe_ps5(ip, port=PS5_PORT_DEFAULT):
    try:
        url = "http://%s:%d/ping" % (ip, port)
        with urllib.request.urlopen(url, timeout=0.4) as r:
            if b"pong" in r.read(64).lower():
                return ip
    except Exception:
        pass
    return None


def find_ps5(explicit_ip=None, port=PS5_PORT_DEFAULT):
    if explicit_ip:
        return probe_ps5(explicit_ip, port)
    hosts, _ = local_scan_hosts()
    with ThreadPoolExecutor(max_workers=64) as ex:
        for res in ex.map(lambda h: probe_ps5(h, port), hosts):
            if res:
                return res
    return None


def wait_for_ps5(explicit_ip=None, port=PS5_PORT_DEFAULT):
    ip = find_ps5(explicit_ip, port)
    if not ip:
        action(
            "Turn on your PS5 on this same home LAN and load `ps5/dist/qremotelan.elf` "
            "using your payload loader.\n"
            "            Waiting automatically for port %d (Ctrl-C to cancel)..." % port
        )
        last = 0.0
        while not ip:
            ip = find_ps5(explicit_ip, port)
            if ip:
                break
            if time.time() - last > 15:
                _, nets = local_scan_hosts()
                log("Still waiting for PS5 payload on :%d (scanning %s)..." % (port, ", ".join(nets) or "LAN"))
                last = time.time()
            time.sleep(1.5)

    st = ps5_get_json(ip, "/status", port=port)
    if not st.get("patched"):
        log("PS5 found at %s, attempting /patch..." % ip)
        ps5_get_json(ip, "/patch", port=port)
        st = ps5_get_json(ip, "/status", port=port)

    if not st.get("found"):
        pid = st.get("pid", -1)
        if isinstance(pid, int) and pid > 0:
            raise RuntimeError(
                "PS5 payload at %s:%d found SceRemotePlay (pid=%d), but could not locate its executable segment "
                "(base=%s, text_size=%s, exec_segs=%s). Make sure you loaded the latest ps5/dist/qremotelan.elf."
                % (ip, port, pid, st.get("base"), st.get("text_size"), st.get("exec_segs"))
            )
        raise RuntimeError(
            "PS5 payload at %s:%d is running, but SceRemotePlay process was not found "
            "(make sure Remote Play is enabled in PS5 Settings -> System -> Remote Play)." % (ip, port)
        )
    if not st.get("patched"):
        raise RuntimeError(
            "PS5 payload at %s:%d could not patch SceRemotePlay "
            "(gate_scan=%s, gate_off=%s, gate bytes=%r, base=%s, text_size=%s). "
            "Make sure your PS5 firmware supports PS Portal (DWC) Remote Play."
            % (
                ip,
                port,
                st.get("gate_scan"),
                st.get("gate_off"),
                st.get("gate"),
                st.get("base"),
                st.get("text_size"),
            )
        )

    gate_info = ""
    if st.get("gate_scan") and st.get("gate_off"):
        gate_info = "%s +%s, " % (st.get("gate_scan"), st.get("gate_off"))
    ok(
        "PS5 ready at %s:%d — console=%s, SceRemotePlay patched (%sslot=%s%s)"
        % (
            ip,
            port,
            st.get("name") or "PS5",
            gate_info,
            st.get("slot") or "auto",
            " DWC" if st.get("slot_dwc") else " pending",
        )
    )
    return ip, st


# ------------------------------------------------------------------ Portal / ADB helpers
class PortalADB:
    def __init__(self, adb_bin, ip, port=ADB_PORT_DEFAULT):
        self.adb = adb_bin
        self.ip = ip
        self.port = port
        self.target = "%s:%d" % (ip, port)
        self.root_mode = None  # "adbd" or "su"

    def _run(self, args, input_text=None, timeout=15):
        return subprocess.run(
            [self.adb] + args,
            input=input_text,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            timeout=timeout,
        )

    def connect(self):
        self._run(["connect", self.target], timeout=6)

    def shell(self, cmd, timeout=15):
        return self._run(["-s", self.target, "shell", cmd], timeout=timeout)

    def is_portal(self):
        self.connect()
        r = self.shell(
            "pidof com.playstation.qlite.qmaster 2>/dev/null || "
            "(echo -n u:r:shell:s0 > /proc/self/attr/current 2>/dev/null || true; "
            "pm path com.playstation.qlite.qmaster 2>/dev/null)",
            timeout=5,
        )
        out = (r.stdout or "").strip()
        return ("com.playstation.qlite.qmaster" in out) or bool(re.search(r"\b\d+\b", out))

    def ensure_root(self):
        self.connect()
        uid = (self.shell("id -u", timeout=5).stdout or "").strip()
        if uid == "0":
            self.root_mode = "adbd"
            return "adbd"

        log("ADB shell on %s is uid=%s; attempting `adb root`..." % (self.target, uid or "?"))
        self._run(["-s", self.target, "root"], timeout=8)
        time.sleep(1.0)
        self.connect()
        uid = (self.shell("id -u", timeout=5).stdout or "").strip()
        if uid == "0":
            self.root_mode = "adbd"
            ok("adbd elevated to uid=0 via `adb root`.")
            return "adbd"

        r = self._run(["-s", self.target, "shell", "su"], input_text="id -u\n", timeout=6)
        if (r.stdout or "").strip().splitlines()[-1:] == ["0"]:
            self.root_mode = "su"
            ok("Using `su` root shell on %s." % self.target)
            return "su"

        raise RuntimeError(
            "ADB on %s connected as non-root (uid=%s) and neither `adb root` nor `su` succeeded.\n"
            "On Portal 6.0.0-7.3.0 temporary roots without a `su` binary (e.g. 7_3_0_WIP),\n"
            "ensure `ro.debuggable=1` is patched in RAM during rc.sh so `adb root` works (see README.md)."
            % (self.target, uid or "unknown")
        )

    def run_root(self, script, timeout=25):
        if not self.root_mode:
            self.ensure_root()
        shell_bin = "sh" if self.root_mode == "adbd" else "su"
        return self._run(["-s", self.target, "shell", shell_bin], input_text=script.rstrip("\n") + "\n", timeout=timeout)

    def push(self, local_path, remote_path, timeout=180):
        r = self._run(["-s", self.target, "push", local_path, remote_path], timeout=timeout)
        if r.returncode != 0:
            raise RuntimeError("adb push failed: %s" % ((r.stderr or r.stdout).strip()))

    def forward(self, local_port, remote_port):
        self._run(["forward", "--remove", "tcp:%d" % local_port], timeout=5)
        r = self._run(["-s", self.target, "forward", "tcp:%d" % local_port, "tcp:%d" % remote_port], timeout=6)
        if r.returncode != 0:
            raise RuntimeError("adb forward tcp:%d failed: %s" % (local_port, (r.stderr or r.stdout).strip()))

    def resolve_uid(self, pkg, default=None):
        cmd = (
            "stat -c %%u /data/data/%s 2>/dev/null || "
            "(echo -n u:r:shell:s0 > /proc/self/attr/current 2>/dev/null || true; "
            "dumpsys package %s 2>/dev/null | grep -m1 'userId=' | sed 's/.*userId=\\([0-9]*\\).*/\\1/')"
            % (pkg, pkg)
        )
        raw = (self.run_root(cmd, timeout=10).stdout or "").strip()
        m = re.search(r"\b(\d+)\b", raw)
        if m:
            return m.group(1)
        return default

    def block_updater(self):
        upd_uid = self.resolve_uid("com.playstation.qlite.updater", default="10053")
        log("Blocking OTA updater (uid %s) in RAM and clearing /data/ota_package..." % upd_uid)
        cmd = (
            "rm -f /data/ota_package/info.json /data/ota_package/betainfo.json "
            "/data/ota_package/ota_update.zip /data/ota_package/ota_update.zip.enc "
            "/data/ota_package/ota_update.zip.enc.*; "
            "iptables -C OUTPUT -m owner --uid-owner {u} -j REJECT 2>/dev/null || "
            "iptables -I OUTPUT -m owner --uid-owner {u} -j REJECT 2>/dev/null || true; "
            "ip6tables -C OUTPUT -m owner --uid-owner {u} -j REJECT 2>/dev/null || "
            "ip6tables -I OUTPUT -m owner --uid-owner {u} -j REJECT 2>/dev/null || true; "
            "(echo -n u:r:shell:s0 > /proc/self/attr/current 2>/dev/null || true; "
            "am force-stop com.playstation.qlite.updater 2>/dev/null || true)"
        ).format(u=upd_uid)
        self.run_root(cmd)
        ok("OTA updater blocked in RAM (uid %s)." % upd_uid)

    def enable_lan_only(self):
        qm_uid = self.resolve_uid("com.playstation.qlite.qmaster")
        if not qm_uid:
            raise RuntimeError("Could not resolve numeric UID for com.playstation.qlite.qmaster")
        log("Isolating Qmaster (uid %s) to LAN/private subnets only in RAM..." % qm_uid)
        cmd = (
            "iptables -N PORTAL_DWC_LAN 2>/dev/null || iptables -F PORTAL_DWC_LAN; "
            "for net in 127.0.0.0/8 10.0.0.0/8 172.16.0.0/12 192.168.0.0/16 169.254.0.0/16 "
            "100.64.0.0/10 224.0.0.0/4 255.255.255.255/32; do "
            "  iptables -A PORTAL_DWC_LAN -d \"$net\" -j RETURN; "
            "done; "
            "iptables -A PORTAL_DWC_LAN -j REJECT; "
            "iptables -C OUTPUT -m owner --uid-owner {u} -j PORTAL_DWC_LAN 2>/dev/null || "
            "iptables -I OUTPUT -m owner --uid-owner {u} -j PORTAL_DWC_LAN; "
            "ip6tables -N PORTAL_DWC_LAN 2>/dev/null || ip6tables -F PORTAL_DWC_LAN; "
            "for net6 in ::1/128 fe80::/10 fc00::/7 ff00::/8; do "
            "  ip6tables -A PORTAL_DWC_LAN -d \"$net6\" -j RETURN; "
            "done; "
            "ip6tables -A PORTAL_DWC_LAN -j REJECT; "
            "ip6tables -C OUTPUT -m owner --uid-owner {u} -j PORTAL_DWC_LAN 2>/dev/null || "
            "ip6tables -I OUTPUT -m owner --uid-owner {u} -j PORTAL_DWC_LAN"
        ).format(u=qm_uid)
        self.run_root(cmd)
        ok("Qmaster (uid %s) isolated to LAN subnets (no WAN packets can leave)." % qm_uid)

    def unblock_net(self):
        qm_uid = self.resolve_uid("com.playstation.qlite.qmaster", default="")
        upd_uid = self.resolve_uid("com.playstation.qlite.updater", default="10053")
        cmd = (
            "for bin in iptables ip6tables; do "
            "  if [ -n \"{q}\" ]; then "
            "    while $bin -D OUTPUT -m owner --uid-owner \"{q}\" -j PORTAL_DWC_LAN 2>/dev/null; do :; done; "
            "  fi; "
            "  $bin -S OUTPUT 2>/dev/null | grep ' -j PORTAL_DWC_LAN' | while read -r rule; do "
            "    del=$(printf '%s' \"$rule\" | sed 's/^-A /-D /'); "
            "    $bin $del 2>/dev/null || true; "
            "  done; "
            "  $bin -F PORTAL_DWC_LAN 2>/dev/null || true; "
            "  $bin -X PORTAL_DWC_LAN 2>/dev/null || true; "
            "  for u in \"{u}\" 10053; do "
            "    while $bin -D OUTPUT -m owner --uid-owner \"$u\" -j REJECT 2>/dev/null; do :; done; "
            "  done; "
            "done; "
            "if iptables -L PORTAL_DWC_LAN >/dev/null 2>&1 || ip6tables -L PORTAL_DWC_LAN >/dev/null 2>&1; then "
            "  echo STILL_PRESENT; "
            "else "
            "  echo CLEAN_OK; "
            "fi"
        ).format(q=qm_uid, u=upd_uid)
        out = (self.run_root(cmd).stdout or "").replace("\r", "")
        if "CLEAN_OK" not in out.splitlines():
            raise RuntimeError("Failed to remove PORTAL_DWC_LAN iptables chain cleanly.")
        ok("RAM network filter rules removed.")

    def ensure_frida(self, frida_port=FRIDA_PORT_DEFAULT, frida_bin=None, listen_lan=False):
        bind_host = "0.0.0.0" if listen_lan else "127.0.0.1"
        client_addr = "%s:%d" % (self.ip if listen_lan else "127.0.0.1", frida_port)

        existing = (self.run_root("pidof frida-server 2>/dev/null | tr ' ' '\\n' | head -1 || true").stdout or "").strip()
        if existing and existing.isdigit():
            ctx = (self.run_root("cat /proc/%s/attr/current 2>/dev/null || true" % existing).stdout or "").strip()
            if "u:r:su:" in ctx:
                log("Restarting existing frida-server (pid %s, context %s) in u:r:shell:s0 for PackageManager access..." % (existing, ctx))
                self.run_root("kill -9 %s 2>/dev/null || true" % existing)
                time.sleep(0.5)
                existing = ""
        if existing:
            if not listen_lan:
                self.forward(frida_port, frida_port)
            ok("frida-server already running (pid %s); reachable at %s" % (existing, client_addr))
            return client_addr

        has_bin = "YES" in (self.run_root("test -x /data/local/tmp/frida-server && echo YES").stdout or "")
        if not has_bin:
            local_bin = ensure_frida_binary(frida_bin)
            log("Pushing %s to Portal (/data/local/tmp/frida-server)..." % os.path.basename(local_bin))
            self.push(local_bin, "/data/local/tmp/frida-server")
            self.run_root("chmod 755 /data/local/tmp/frida-server")

        qm_pid = (self.run_root("pidof com.playstation.qlite.qmaster 2>/dev/null | tr ' ' '\\n' | head -1").stdout or "").strip()
        if not qm_pid or not qm_pid.isdigit():
            log("Qmaster is not running yet; starting com.playstation.qlite.qmaster...")
            self.run_root(
                "(echo -n u:r:shell:s0 > /proc/self/attr/current 2>/dev/null || true; "
                "am start -n com.playstation.qlite.qmaster/.MainActivity >/dev/null 2>&1 || true)"
            )
            time.sleep(3.0)
            qm_pid = (self.run_root("pidof com.playstation.qlite.qmaster 2>/dev/null | tr ' ' '\\n' | head -1").stdout or "").strip()
        if not qm_pid or not qm_pid.isdigit():
            raise RuntimeError("com.playstation.qlite.qmaster is not running on the Portal; wake/open Qmaster first.")

        log("Launching frida-server on %s:%d (Qmaster pid %s)..." % (bind_host, frida_port, qm_pid))
        launch = (
            "BP=$(tr '\\0' '\\n' < /proc/%s/environ 2>/dev/null | grep '^BOOTCLASSPATH=' | cut -d= -f2-); "
            "unset CLASSPATH LD_PRELOAD LD_LIBRARY_PATH; "
            "export BOOTCLASSPATH=$BP; "
            "export ANDROID_ROOT=/system ANDROID_DATA=/data ANDROID_ART_ROOT=/apex/com.android.art "
            "ANDROID_I18N_ROOT=/apex/com.android.i18n ANDROID_TZDATA_ROOT=/apex/com.android.tzdata "
            "ANDROID_ASSETS=/system/app; "
            "echo -n u:r:shell:s0 > /proc/self/attr/current 2>/dev/null || true; "
            "nohup /data/local/tmp/frida-server -l %s:%d </dev/null >/data/local/tmp/frida_server.log 2>&1 &"
            % (qm_pid, bind_host, frida_port)
        )
        self.run_root(launch)

        if not listen_lan:
            self.forward(frida_port, frida_port)

        check_host = self.ip if listen_lan else "127.0.0.1"
        t0 = time.time()
        while time.time() - t0 < 20:
            pid = (self.run_root("pidof frida-server 2>/dev/null || true").stdout or "").strip()
            if pid and tcp_open(check_host, frida_port, timeout=0.5):
                ok("frida-server active (pid %s) at %s" % (pid, client_addr))
                return client_addr
            time.sleep(0.5)
        raise RuntimeError("frida-server did not open port %d; check /data/local/tmp/frida_server.log on Portal" % frida_port)

    def qmaster_pid(self):
        raw = (self.run_root("pidof com.playstation.qlite.qmaster 2>/dev/null | tr ' ' '\\n' | head -1 || true").stdout or "").strip()
        return int(raw) if raw.isdigit() else None

    def restart_qmaster(self):
        self.run_root(
            "echo -n u:r:shell:s0 > /proc/self/attr/current 2>/dev/null || true; "
            "am force-stop com.playstation.qlite.qmaster; "
            "am start -n com.playstation.qlite.qmaster/.MainActivity"
        )


def find_portal(adb_bin, explicit_ip=None, adb_port=ADB_PORT_DEFAULT):
    candidates = [explicit_ip] if explicit_ip else scan_tcp_port(adb_port)
    for ip in candidates:
        p = PortalADB(adb_bin, ip, adb_port)
        try:
            if p.is_portal():
                return p
        except Exception:
            continue
    return None


def wait_for_portal(adb_bin, explicit_ip=None, adb_port=ADB_PORT_DEFAULT, context_msg=None):
    portal = find_portal(adb_bin, explicit_ip, adb_port)
    if portal:
        ok("PS Portal detected at %s:%d" % (portal.ip, adb_port))
        return portal

    action(
        context_msg
        or (
            "Connect your rooted PS Portal (ADB :%d active) to this same Wi-Fi network.\n"
            "            Waiting automatically (Ctrl-C to cancel)..." % adb_port
        )
    )
    last = 0.0
    while True:
        portal = find_portal(adb_bin, explicit_ip, adb_port)
        if portal:
            ok("PS Portal detected at %s:%d" % (portal.ip, adb_port))
            return portal
        if time.time() - last > 15:
            _, nets = local_scan_hosts()
            log("Still waiting for PS Portal ADB :%d (scanning %s)..." % (adb_port, ", ".join(nets) or "LAN"))
            last = time.time()
        time.sleep(1.5)


# ------------------------------------------------------------------ Hook log watcher
def parse_attached_pids(log_path):
    if not os.path.isfile(log_path):
        return set()
    try:
        txt = open(log_path, "r", encoding="utf-8", errors="replace").read()
    except OSError:
        return set()
    return set(int(x) for x in re.findall(r"attached to Qmaster pid=(\d+)", txt))


def log_has_connect(log_path):
    if not os.path.isfile(log_path):
        return False
    try:
        txt = open(log_path, "r", encoding="utf-8", errors="replace").read()
    except OSError:
        return False
    return '"t": "HOOK_CONNECT"' in txt


def log_has_already_active(log_path):
    if not os.path.isfile(log_path):
        return False
    try:
        txt = open(log_path, "r", encoding="utf-8", errors="replace").read()
    except OSError:
        return False
    return '"t": "HOOK_ALREADY_ACTIVE"' in txt


# ------------------------------------------------------------------ Commands
def cmd_download_frida(args):
    ensure_frida_binary(getattr(args, "frida_bin", None))
    return 0


def cmd_prepare_portal(args):
    adb = require_adb()
    frida_path = ensure_frida_binary(args.frida_bin)

    banner(1, 2, "DETECT ROOTED PS PORTAL ON ISOLATED AP")
    portal = wait_for_portal(
        adb,
        args.portal_ip,
        args.adb_port,
        context_msg=(
            "Connect this Host PC to the same isolated AP (e.g. ESP32 Wi-Fi) as your rooted Portal.\n"
            "            Waiting automatically for Portal ADB :%d..." % args.adb_port
        ),
    )

    banner(2, 2, "APPLY RAM FIREWALL & LAUNCH FRIDA-SERVER")
    portal.ensure_root()
    if not args.no_block_updater:
        portal.block_updater()
    if not args.no_lan_only:
        portal.enable_lan_only()
    portal.ensure_frida(frida_port=args.frida_port, frida_bin=frida_path, listen_lan=args.listen_lan)

    print("\n" + C_GREEN + "=" * 72 + C_END)
    print("%s  PORTAL PREPARED IN RAM — SAFE TO SWITCH TO HOME WI-FI%s" % (C_GREEN, C_END))
    print(C_GREEN + "=" * 72 + C_END)
    print("Next:")
    print("  1. On the Portal: Settings -> Network -> connect to your HOME Wi-Fi (DO NOT reboot).")
    print("  2. Switch this PC back to your HOME Wi-Fi (same router as your PS5).")
    print("  3. Run: python3 qremotelan.py connect")
    print("")
    warn(
        "REBOOT / OTA REMINDER: Root and the RAM OTA block vanish if the Portal powers off or reboots,\n"
        "      while your home Wi-Fi remains saved. Block `dwc.dl.playstation.net` on your router/DNS for\n"
        "      permanent safety; otherwise use Sleep Mode, and before rebooting or powering on after a dead\n"
        "      battery, switch back to your isolated AP (or temporarily turn off home Wi-Fi) before booting."
    )
    return 0


def run_home_connect(args, py, adb, frida_path=None):
    keep_hooks = getattr(args, "keep_hooks", False)
    total_steps = 5 if keep_hooks else 4

    banner(1, total_steps, "LOCATE PS5 WITH qremotelan.elf")
    ps5_ip, _ = wait_for_ps5(args.ps5_ip, args.ps5_port)
    ps5_url = "http://%s:%d" % (ps5_ip, args.ps5_port)

    banner(2, total_steps, "LOCATE ROOTED PS PORTAL & START FRIDA")
    portal = wait_for_portal(adb, args.portal_ip, args.adb_port)
    portal.ensure_root()
    if not args.no_block_updater:
        portal.block_updater()
    if not args.no_lan_only:
        portal.enable_lan_only()
    frida_dev = portal.ensure_frida(
        frida_port=args.frida_port,
        frida_bin=frida_path or args.frida_bin,
        listen_lan=args.listen_lan,
    )

    banner(3, total_steps, "INJECT PS5 DWC PROFILE INTO QMASTER")
    if args.skip_inject:
        log("Skipping injection (--skip-inject); reusing persisted DWC profile on Portal.")
    else:
        inj_cmd = [
            py,
            os.path.join(PORTAL_DIR, "portal_inject.py"),
            "--ps5",
            ps5_url,
            "--device",
            frida_dev,
            "--key-class",
            args.key_class,
        ]
        if args.key_offset is not None:
            inj_cmd += ["--key-offset", hex(args.key_offset)]
        log("Running portal_inject.py ...")
        r = subprocess.run(inj_cmd)
        if r.returncode != 0:
            raise RuntimeError("portal_inject.py exited with code %d" % r.returncode)
        ok("DWC profile injected into Qmaster.")

    os.makedirs(CACHE_DIR, exist_ok=True)
    hook_log = os.path.join(CACHE_DIR, "portal_hook.log")
    if os.path.exists(hook_log):
        try:
            os.remove(hook_log)
        except OSError:
            pass

    need_restart = (not args.skip_inject) or args.restart_qmaster

    if not keep_hooks:
        banner(4, total_steps, "INSTALL RESIDENT OFFLINE LAN HOOKS IN PORTAL RAM")
        exclude_pid = None
        if need_restart:
            exclude_pid = portal.qmaster_pid()
            warn("Restarting Qmaster on the Portal (screen will briefly go black, then show the PlayStation logo).")
            portal.restart_qmaster()
            log("Waiting for Qmaster to reload and installing resident hooks in Portal RAM...")
        else:
            log("Installing resident offline LAN hooks in Qmaster RAM...")

        hook_cmd = [
            py,
            os.path.join(PORTAL_DIR, "portal_hook.py"),
            "--device",
            frida_dev,
            "--log",
            hook_log,
            "--key-class",
            args.key_class,
            "--sysver",
            args.sysver,
            "--eternalize",
        ]
        if exclude_pid is not None:
            hook_cmd += ["--exclude-pid", str(exclude_pid)]

        r = subprocess.run(hook_cmd)
        if r.returncode != 0:
            raise RuntimeError(
                "Failed to install resident hooks (rc=%d; see %s). "
                "You can also try foreground mode with --keep-hooks." % (r.returncode, hook_log)
            )

        print("\n" + C_GREEN + "=" * 72 + C_END)
        print("%s  PORTAL READY — YOU CAN CLOSE THIS TERMINAL OR TURN OFF YOUR PC%s" % (C_GREEN, C_END))
        print(C_GREEN + "=" * 72 + C_END)
        print("Offline LAN hooks are now resident in Qmaster RAM on your PS Portal.")
        print("Next:")
        print("  1. On your PS Portal, press the PS button and tap CONNECT to your PS5.")
        print("  2. You do NOT need this PC open while playing, reconnecting, or after sleep/wake.")
        print("")
        warn(
            "IF YOU POWER OFF OR REBOOT THE PORTAL:\n"
            "      - Root, hooks, and the RAM OTA block are NOT persistent: you must always re-root the\n"
            "        Portal first (e.g. on your ESP32 / isolated AP), then re-run:\n"
            "          python3 qremotelan.py --skip-inject\n"
            "        (reuses your saved pairing profile and supports both Home Wi-Fi and isolated AP).\n"
            "      - OTA SAFETY: Because your home Wi-Fi is now saved on the Portal, booting back up near\n"
            "        an unblocked router will trigger an update check. Strongly recommended: block\n"
            "        `dwc.dl.playstation.net` on your router/Pi-hole/AdGuard. If you did not, use Sleep Mode,\n"
            "        and before powering back on after a reboot/dead battery, temporarily turn off home Wi-Fi\n"
            "        (or switch back to your isolated AP before shutting down) so you can re-root safely."
        )
        return 0

    banner(4, total_steps, "START FOREGROUND OFFLINE LAN HOOKS & RESTART QMASTER")
    hook_cmd = [
        py,
        os.path.join(PORTAL_DIR, "portal_hook.py"),
        "--device",
        frida_dev,
        "--log",
        hook_log,
        "--key-class",
        args.key_class,
        "--sysver",
        args.sysver,
    ]
    hook_out = open(os.path.join(CACHE_DIR, "portal_hook_stdout.log"), "wb")
    hook_proc = subprocess.Popen(
        hook_cmd,
        stdout=hook_out,
        stderr=subprocess.STDOUT,
        stdin=subprocess.DEVNULL,
    )
    try:
        log("Waiting for portal_hook.py to attach to Qmaster...")
        t0 = time.time()
        old_pids = set()
        while time.time() - t0 < 15:
            if hook_proc.poll() is not None:
                raise RuntimeError("portal_hook.py exited early (rc=%d); see %s" % (hook_proc.returncode, hook_log))
            old_pids = parse_attached_pids(hook_log)
            if old_pids:
                break
            time.sleep(0.3)
        if not old_pids:
            warn("Hook attach not logged yet; continuing...")
        else:
            ok("Hooks attached to Qmaster (pid %s)." % ", ".join(str(x) for x in sorted(old_pids)))

        if not need_restart and log_has_already_active(hook_log):
            log("Resident hooks already active in current Qmaster PID; forcing Qmaster restart to capture live foreground logs...")
            need_restart = True

        if need_restart:
            warn("Restarting Qmaster on the Portal (screen will briefly go black, then show the PlayStation logo).")
            portal.restart_qmaster()
            log("Waiting for Qmaster to reload and hooks to re-attach...")
            t0 = time.time()
            reattached = False
            while time.time() - t0 < 35:
                if hook_proc.poll() is not None:
                    raise RuntimeError("portal_hook.py exited during restart; see %s" % hook_log)
                if parse_attached_pids(hook_log) - old_pids:
                    reattached = True
                    break
                time.sleep(0.4)
            if reattached:
                ok("Qmaster restarted and hooks re-attached automatically.")
            else:
                warn("Qmaster restart took longer than expected; hooks remain active and will attach as soon as it starts.")

        banner(5, total_steps, "CONNECT ON YOUR PLAYSTATION PORTAL")
        action("On your PS Portal, press the PS button and tap CONNECT to your PS5!")
        log("Waiting for native LAN DWC handshake (HOOK_CONNECT)...")
        announced = False
        while True:
            if hook_proc.poll() is not None:
                raise RuntimeError("portal_hook.py stopped unexpectedly (rc=%d); see %s" % (hook_proc.returncode, hook_log))
            if not announced and log_has_connect(hook_log):
                announced = True
                print("\n" + C_GREEN + "=" * 72 + C_END)
                print("%s  NATIVE LAN DWC CONNECTION INITIATED%s" % (C_GREEN, C_END))
                print(C_GREEN + "=" * 72 + C_END)
                print("Streaming runs directly between Portal and PS5.")
                print("Foreground hooks remain attached (--keep-hooks). Press Ctrl-C to stop.")
            time.sleep(0.8)
    except KeyboardInterrupt:
        print("\n[*] Stopping hooks...")
        return 0
    finally:
        if hook_proc.poll() is None:
            hook_proc.terminate()
            try:
                hook_proc.wait(timeout=4)
            except subprocess.TimeoutExpired:
                hook_proc.kill()
        hook_out.close()


def cmd_connect(args):
    py = ensure_python_env()
    adb = require_adb()
    return run_home_connect(args, py, adb)


def cmd_wizard(args):
    py = ensure_python_env()
    adb = require_adb()

    print(C_CYAN + "\n=== qRemoteLan Guided Wizard ===" + C_END)
    print("Where is your rooted PlayStation Portal right now?")
    print("  [1] Already on my home Wi-Fi (or my router blocks dwc.dl.playstation.net)")
    print("  [2] Still on an isolated ESP32 / root AP (no router changes needed)")
    try:
        choice = input("\nSelect [1/2] (default 1): ").strip() or "1"
    except EOFError:
        choice = "1"

    frida_path = None
    if choice == "2":
        log("Ensuring frida-server is downloaded while this PC still has Internet...")
        frida_path = ensure_frida_binary(args.frida_bin)
        action(
            "Make sure this Host PC can reach your rooted Portal on the isolated ESP32 / root AP "
            "(either connect this PC to the ESP32 AP, or keep your PC hosting the isolated AP)."
        )
        pause("Press ENTER once your rooted Portal is reachable on the isolated AP")
        portal = wait_for_portal(adb, args.portal_ip, args.adb_port)
        portal.ensure_root()
        if not args.no_block_updater:
            portal.block_updater()
        if not args.no_lan_only:
            portal.enable_lan_only()
        portal.ensure_frida(frida_port=args.frida_port, frida_bin=frida_path, listen_lan=args.listen_lan)
        ok("Portal protected in RAM (OTA + WAN blocked) and frida-server running.")
        warn(
            "OTA / REBOOT WARNING (no router DNS block): The RAM OTA block only lasts until the Portal\n"
            "      reboots or loses power, while your home Wi-Fi will stay saved. Prefer Sleep Mode over full\n"
            "      shutdown, and for permanent safety block `dwc.dl.playstation.net` on your router/Pi-hole.\n"
            "      If the Portal ever reboots without a router block, turn off home Wi-Fi before powering it\n"
            "      back on so it cannot fetch an update before you switch back to your isolated AP and re-root."
        )
        action(
            "Now switch BOTH devices to your HOME Wi-Fi (where your PS5 is):\n"
            "            1. On the Portal: Settings -> Network -> Home Wi-Fi (DO NOT reboot!)\n"
            "            2. On this PC: reconnect to your Home Wi-Fi."
        )
        pause("Press ENTER once both Portal and PC are back on your home Wi-Fi")
        # Clear any ESP32 explicit IP before discovering home IP
        args.portal_ip = None

    return run_home_connect(args, py, adb, frida_path=frida_path)


def cmd_status(args):
    adb = find_adb()
    _, nets = local_scan_hosts()
    print("Host LAN subnets : %s" % (", ".join(nets) or "none detected"))
    print("Python runtime   : %s" % venv_python())
    print("adb              : %s" % (adb or "NOT FOUND"))
    print(
        "Cached frida-srv : %s"
        % (FRIDA_CACHE_PATH if os.path.isfile(FRIDA_CACHE_PATH) else "not downloaded (run `download-frida`)")
    )

    ps5_ip = find_ps5(args.ps5_ip, args.ps5_port)
    if ps5_ip:
        st = ps5_get_json(ps5_ip, "/status", port=args.ps5_port)
        print(
            "PS5 payload      : %s:%d (name=%s, pid=%s, base=%s, patched=%s, gate=%s/%s, slot_dwc=%s)"
            % (
                ps5_ip,
                args.ps5_port,
                st.get("name"),
                st.get("pid"),
                st.get("base") or "?",
                st.get("patched"),
                st.get("gate_scan") or "?",
                st.get("gate_off") or "?",
                st.get("slot_dwc"),
            )
        )
    else:
        print("PS5 payload      : not found on :%d" % args.ps5_port)

    if adb:
        portal = find_portal(adb, args.portal_ip, args.adb_port)
        if portal:
            uid = (portal.shell("id -u", timeout=5).stdout or "").strip()
            frida_pid = ""
            lan_rule = "unknown"
            try:
                portal.ensure_root()
                frida_pid = (portal.run_root("pidof frida-server 2>/dev/null || true").stdout or "").strip()
                has_chain = "YES" in (
                    portal.run_root("iptables -L PORTAL_DWC_LAN >/dev/null 2>&1 && echo YES || echo NO").stdout or ""
                )
                lan_rule = "active" if has_chain else "inactive"
            except Exception as e:
                uid = "%s (%s)" % (uid or "?", e)
            print(
                "PS Portal ADB    : %s:%d (uid=%s, frida_pid=%s, lan_only=%s)"
                % (portal.ip, args.adb_port, uid, frida_pid or "stopped", lan_rule)
            )
        else:
            print("PS Portal ADB    : not found on :%d" % args.adb_port)
    return 0


def cmd_unblock_net(args):
    adb = require_adb()
    portal = wait_for_portal(adb, args.portal_ip, args.adb_port)
    portal.ensure_root()
    portal.unblock_net()
    return 0


def cmd_clean(args):
    py = ensure_python_env()
    adb = require_adb()
    portal = wait_for_portal(adb, args.portal_ip, args.adb_port)
    portal.ensure_root()
    frida_dev = portal.ensure_frida(
        frida_port=args.frida_port,
        frida_bin=args.frida_bin,
        listen_lan=args.listen_lan,
    )
    r = subprocess.run(
        [
            py,
            os.path.join(PORTAL_DIR, "portal_clear_state.py"),
            "--device",
            frida_dev,
            "--key-class",
            args.key_class,
        ]
    )
    if r.returncode != 0:
        raise RuntimeError("portal_clear_state.py failed (rc=%d)" % r.returncode)
    portal.unblock_net()
    log("Restarting Qmaster so cleared state takes effect immediately...")
    portal.restart_qmaster()
    ok("Portal DWC state and RAM firewall rules cleaned; onboarding preserved.")
    return 0


def parse_key_offset(val):
    if val is None or str(val).strip().lower() == "auto":
        return None
    return int(str(val), 0)


# ------------------------------------------------------------------ CLI
def add_common_flags(p):
    p.add_argument("--portal-ip", default=None, help="explicit PS Portal IP (auto-discovered if omitted)")
    p.add_argument("--ps5-ip", default=None, help="explicit PS5 IP (auto-discovered if omitted)")
    p.add_argument("--ps5-port", type=int, default=PS5_PORT_DEFAULT, help="PS5 HTTP port (default: 19100)")
    p.add_argument("--adb-port", type=int, default=ADB_PORT_DEFAULT, help="Portal ADB TCP port (default: 5555)")
    p.add_argument("--frida-port", type=int, default=FRIDA_PORT_DEFAULT, help="Frida TCP port (default: 27045)")
    p.add_argument("--frida-bin", default=None, help="path to local decompressed frida-server-17.32.3-android-arm64")
    p.add_argument("--listen-lan", action="store_true", help="bind frida-server to 0.0.0.0 instead of 127.0.0.1 + adb forward")
    p.add_argument("--no-block-updater", action="store_true", help="skip RAM iptables block for updater uid")
    p.add_argument("--no-lan-only", action="store_true", help="skip RAM iptables LAN-only isolation for Qmaster")
    p.add_argument("--key-offset", type=parse_key_offset, default=None, help="libremoteplay.so key offset or 'auto' (default: auto-detected at runtime)")
    p.add_argument("--key-class", default="auto", help="Qmaster SQLCipher passphrase class or 'auto' (default: auto)")
    p.add_argument("--sysver", default="auto", help="DWC init version string or 'auto' (default: auto-detected from Qmaster)")


def main():
    ap = argparse.ArgumentParser(
        description="qRemoteLan — Guided native LAN DWC Remote Play bridge (PS Portal <-> PS5)"
    )
    sub = ap.add_subparsers(dest="cmd")

    p_wiz = sub.add_parser("wizard", help="interactive guided setup (Home LAN or ESP32 AP -> Home LAN)")
    add_common_flags(p_wiz)
    p_wiz.add_argument("--skip-inject", action="store_true", help="skip profile injection (reuse persisted data.bin)")
    p_wiz.add_argument("--restart-qmaster", action="store_true", help="force Qmaster restart even with --skip-inject")
    p_wiz.add_argument("--keep-hooks", action="store_true", help="keep foreground hook process attached instead of eternalizing in Portal RAM")

    p_conn = sub.add_parser("connect", help="auto-discover PS5 & Portal on home LAN, inject, hook, and connect")
    add_common_flags(p_conn)
    p_conn.add_argument("--skip-inject", action="store_true", help="skip profile injection (reuse persisted data.bin)")
    p_conn.add_argument("--restart-qmaster", action="store_true", help="force Qmaster restart even with --skip-inject")
    p_conn.add_argument("--keep-hooks", action="store_true", help="keep foreground hook process attached instead of eternalizing in Portal RAM")

    p_prep = sub.add_parser("prepare-portal", help="Option A: prep Portal on isolated ESP32 AP before moving to home Wi-Fi")
    add_common_flags(p_prep)

    p_dl = sub.add_parser("download-frida", help="download and SHA-256 verify frida-server-17.32.3-android-arm64 into .cache/")
    p_dl.add_argument("--frida-bin", default=None, help=argparse.SUPPRESS)

    p_st = sub.add_parser("status", help="scan LAN and display PS5 / Portal / Frida status")
    add_common_flags(p_st)

    p_cl = sub.add_parser("clean", help="clear injected DWC state on Portal and remove RAM firewall rules")
    add_common_flags(p_cl)

    p_ub = sub.add_parser("unblock-net", help="remove RAM iptables rules on Portal without rebooting")
    add_common_flags(p_ub)

    # Default to `wizard` if invoked with no subcommand
    argv = sys.argv[1:]
    if not argv or argv[0].startswith("-"):
        if "-h" not in argv and "--help" not in argv:
            argv = ["wizard"] + argv
    args = ap.parse_args(argv)

    dispatch = {
        "wizard": cmd_wizard,
        "connect": cmd_connect,
        "prepare-portal": cmd_prepare_portal,
        "download-frida": cmd_download_frida,
        "status": cmd_status,
        "clean": cmd_clean,
        "unblock-net": cmd_unblock_net,
    }
    try:
        return dispatch[args.cmd](args)
    except KeyboardInterrupt:
        print("\n[*] Interrupted by user.")
        return 130
    except Exception as e:
        err(str(e))
        return 1


if __name__ == "__main__":
    sys.exit(main())
