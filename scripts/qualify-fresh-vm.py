#!/usr/bin/env python3
"""Qualify a release bundle on a freshly created, disposable Linux VM.

Run as root on a new Debian 11/12 or Ubuntu 22.04/24.04 VM that has never had
PosternProxy or Caddy installed. The default phase downloads (or takes) the
bundle, verifies it, installs with OS packages, then checks fresh install,
reinstall and service restart with real proxied traffic. Reboot the VM and run
again with --after-reboot to check that everything comes back on boot.

The script refuses hosts with existing PosternProxy, Caddy or web listeners. It
keeps the generated administrator password and the install output in a root-only
state directory so the after-reboot phase can log in; destroy the VM when finished.
"""

import argparse
import hashlib
import http.cookiejar
import json
import os
import re
import shutil
import socket
import subprocess
import sys
import tarfile
import tempfile
import time
import urllib.error
import urllib.request
from pathlib import Path

RELEASES = "https://github.com/PosternProxy/PosternProxy/releases/download"
STATE = Path("/root/posternproxy-fresh-vm")
API = "http://127.0.0.1:81/api"
DOMAIN = "fresh-vm.qualification.test"
SUPPORTED = {("debian", "11"), ("debian", "12"), ("ubuntu", "22.04"), ("ubuntu", "24.04")}
ARCHES = {"x86_64": "amd64", "aarch64": "arm64"}


def passed(message):
    print("PASS " + message, flush=True)


def run(*arguments, timeout=60):
    return subprocess.run(arguments, capture_output=True, text=True, timeout=timeout)


def os_release():
    values = {}
    for line in Path("/etc/os-release").read_text().splitlines():
        key, _, value = line.partition("=")
        values[key] = value.strip('"')
    return values.get("ID", ""), values.get("VERSION_ID", "")


def port_in_use(port):
    with socket.socket() as probe:
        probe.settimeout(0.5)
        return probe.connect_ex(("127.0.0.1", port)) == 0


def require_fresh_host():
    if os.geteuid() != 0:
        raise RuntimeError("run as root on the disposable VM")
    if run("systemctl", "is-system-running").stdout.strip() not in {"running", "degraded"}:
        raise RuntimeError("systemd is not running")
    if os_release() not in SUPPORTED:
        raise RuntimeError(f"unsupported OS {os_release()}; use Debian 11/12 or Ubuntu 22.04/24.04")
    leftovers = [path for path in ("/etc/posternproxy", "/var/lib/posternproxy", "/usr/local/bin/posternproxy",
                                   "/usr/bin/caddy", "/etc/caddy", str(STATE)) if Path(path).exists()]
    if leftovers:
        raise RuntimeError("host is not fresh, found: " + ", ".join(leftovers))
    busy = [port for port in (80, 81, 443, 2019) if port_in_use(port)]
    if busy:
        raise RuntimeError(f"ports already in use: {busy}")
    passed(f"fresh {'/'.join(os_release())} host with no PosternProxy, Caddy or web listeners")


def download(url, destination):
    with urllib.request.urlopen(url, timeout=120) as response, open(destination, "wb") as output:
        shutil.copyfileobj(response, output)


def sha256(path):
    digest = hashlib.sha256()
    with open(path, "rb") as source:
        for block in iter(lambda: source.read(1 << 20), b""):
            digest.update(block)
    return digest.hexdigest()


def fetch_bundle(args, work, arch):
    name = f"posternproxy-linux-{arch}.tar.gz"
    if args.bundle:
        bundle = Path(args.bundle).resolve()
        manifest = Path(args.checksums).read_text() if args.checksums else None
    else:
        bundle = work / name
        download(f"{RELEASES}/{args.release}/{name}", bundle)
        download(f"{RELEASES}/{args.release}/checksums.txt", work / "checksums.txt")
        manifest = (work / "checksums.txt").read_text()
    if manifest is not None:
        expected = re.search(r"^([0-9a-f]{64}) [ *]" + re.escape(bundle.name) + r"$", manifest, re.MULTILINE)
        if not expected or expected[1] != sha256(bundle):
            raise RuntimeError(f"{bundle.name} does not match the release checksums")
        passed(f"{bundle.name} matches the release checksums")
    extracted = work / "bundle"
    extracted.mkdir()
    with tarfile.open(bundle) as archive:
        members = archive.getmembers()
        names = sorted(member.name for member in members)
        if names != ["caddy", "checksums.txt", "posternproxy", "posternproxy-agent"] or not all(
                member.isfile() for member in members):
            raise RuntimeError("bundle does not contain exactly posternproxy, posternproxy-agent, caddy and checksums.txt")
        for member in members:
            with archive.extractfile(member) as source, open(extracted / member.name, "wb") as output:
                shutil.copyfileobj(source, output)
    listed = dict((name, digest) for digest, name in
                  re.findall(r"^([0-9a-f]{64}) [ *](\S+)$", (extracted / "checksums.txt").read_text(), re.MULTILINE))
    if sorted(listed) != ["caddy", "posternproxy", "posternproxy-agent"]:
        raise RuntimeError("the bundle's checksums.txt does not list exactly its three binaries")
    for name, digest in listed.items():
        if sha256(extracted / name) != digest:
            raise RuntimeError(f"bundled {name} does not match the bundle's checksums.txt")
    passed("bundle contents match their checksums")
    return extracted


def install(assets):
    os.chmod(assets / "posternproxy", 0o755)
    old_umask = os.umask(0o077)
    try:
        result = run(str(assets / "posternproxy"), "install", "--assets-dir", str(assets), timeout=900)
    finally:
        os.umask(old_umask)
    log = STATE / f"install-{int(time.time())}.log"
    log.write_text(result.stdout + result.stderr)
    log.chmod(0o600)
    if result.returncode:
        raise RuntimeError(f"installer exited {result.returncode}; output kept in {log}")
    return result.stdout


class Client:
    def __init__(self):
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(urllib.request.HTTPCookieProcessor(self.cookies))
        self.token = None

    def request(self, method, path, body=None):
        headers = {"Accept": "application/json"}
        if body is not None:
            headers["Content-Type"] = "application/json"
        if self.token:
            headers["Authorization"] = "Bearer " + self.token
        csrf = next((cookie.value for cookie in self.cookies if cookie.name == "csrf_token"), None)
        if csrf and method != "GET":
            headers["X-CSRF-Token"] = csrf
        data = json.dumps(body).encode() if body is not None else None
        request = urllib.request.Request(API + path, data=data, headers=headers, method=method)
        with self.opener.open(request, timeout=15) as response:
            payload = response.read()
            return response.status, json.loads(payload) if payload else None

    def wait_ready(self, seconds=120):
        deadline = time.monotonic() + seconds
        while True:
            try:
                return self.request("GET", "/version")[1]["version"]
            except (urllib.error.URLError, ConnectionError, OSError):
                if time.monotonic() > deadline:
                    raise RuntimeError("controller API did not become ready") from None
                time.sleep(1)

    def login(self, email, password):
        self.wait_ready()
        status, body = self.request("POST", "/auth/login", {"email": email, "password": password})
        if status != 201 or not body.get("access_token"):
            raise RuntimeError("administrator login failed")
        self.token = body["access_token"]


def start_upstream(port):
    root = STATE / "upstream"
    root.mkdir(exist_ok=True)
    marker = hashlib.sha256(os.urandom(16)).hexdigest()
    (root / "index.html").write_text(marker)
    process = subprocess.Popen([sys.executable, "-m", "http.server", str(port), "--bind", "127.0.0.1",
                                "--directory", str(root)], stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    deadline = time.monotonic() + 10
    while not port_in_use(port):
        if time.monotonic() > deadline:
            raise RuntimeError("test upstream did not start")
        time.sleep(0.2)
    return process, marker


def free_port():
    with socket.socket() as probe:
        probe.bind(("127.0.0.1", 0))
        return probe.getsockname()[1]


def expect_traffic(marker, what, seconds=30):
    deadline = time.monotonic() + seconds
    last = None
    while time.monotonic() < deadline:
        try:
            request = urllib.request.Request("http://127.0.0.1/", headers={"Host": DOMAIN})
            with urllib.request.urlopen(request, timeout=5) as response:
                if response.read().decode() == marker:
                    passed(what)
                    return
                last = "unexpected response body"
        except (urllib.error.URLError, ConnectionError, OSError) as error:
            last = str(error)
        time.sleep(1)
    raise RuntimeError(f"proxied traffic failed ({what}): {last}")


def expect_services(*units):
    for unit in units:
        if run("systemctl", "is-active", unit).stdout.strip() != "active":
            raise RuntimeError(f"{unit} is not active")


def expect_host(client, host_id):
    hosts = client.request("GET", "/proxy-hosts")[1]
    if not any(host["id"] == host_id and DOMAIN in host["domain_names"] for host in hosts):
        raise RuntimeError("the qualification proxy host is missing")


def expected_version(args):
    return args.expect_version or args.release


def first_install(args):
    require_fresh_host()
    arch = ARCHES.get(os.uname().machine)
    if not arch:
        raise RuntimeError(f"unsupported architecture {os.uname().machine}")
    STATE.mkdir(mode=0o700)
    work = Path(tempfile.mkdtemp(prefix="bundle-", dir=STATE))
    assets = fetch_bundle(args, work, arch)

    output = install(assets)
    email = re.search(r"^Email: (.+)$", output, re.MULTILINE)
    password = re.search(r"^Password: (.+)$", output, re.MULTILINE)
    if not email or not password:
        raise RuntimeError("fresh install did not print the initial administrator login")
    expect_services("posternproxy", "caddy", "fail2ban")
    if Path("/run/posternproxy-install/admin.env").exists():
        raise RuntimeError("initial password file survived installation")
    if password[1].encode() in Path("/var/log/posternproxy/posternproxy.log").read_bytes():
        raise RuntimeError("initial password was written to the service log")
    for path in ("/etc/posternproxy/config.env", "/var/lib/posternproxy/posternproxy.db"):
        if Path(path).stat().st_mode & 0o777 != 0o600:
            raise RuntimeError(f"{path} is not private")
    if run("dpkg", "-s", "unattended-upgrades").returncode:
        raise RuntimeError("unattended-upgrades was not installed")
    client = Client()
    version = client.wait_ready()
    if expected_version(args) and version != expected_version(args):
        raise RuntimeError(f"controller reports {version}, expected {expected_version(args)}")
    client.login(email[1], password[1])
    passed(f"fresh install of {version}: services, packages, private files and login")

    port = free_port()
    upstream, marker = start_upstream(port)
    try:
        status, host = client.request("POST", "/proxy-hosts", {
            "server_id": 1, "domain_names": [DOMAIN], "forward_scheme": "http",
            "forward_host": "127.0.0.1", "forward_port": port, "http_only": True})
        if status != 201:
            raise RuntimeError(f"creating the proxy host returned {status}")
        state = {"version": version, "email": email[1], "host_id": host["id"], "port": port}
        secret = STATE / "admin-password"
        secret.write_text(password[1])
        secret.chmod(0o600)
        (STATE / "state.json").write_text(json.dumps(state))
        expect_traffic(marker, "proxy host created through the API serves traffic through Caddy")

        config = Path("/etc/posternproxy/config.env")
        before = sha256(config)
        output = install(assets)
        if "Password:" in output or "Existing admin credentials are unchanged." not in output:
            raise RuntimeError("reinstall reset or printed the administrator login")
        if sha256(config) != before:
            raise RuntimeError("reinstall replaced the controller configuration")
        expect_services("posternproxy", "caddy")
        client = Client()
        client.login(email[1], password[1])
        expect_host(client, host["id"])
        expect_traffic(marker, "reinstall keeps configuration, login, proxy host and traffic")

        if run("systemctl", "restart", "caddy", "posternproxy", timeout=120).returncode:
            raise RuntimeError("restarting caddy and posternproxy failed")
        expect_services("posternproxy", "caddy")
        client = Client()
        client.login(email[1], password[1])
        expect_host(client, host["id"])
        expect_traffic(marker, "service restart keeps login, proxy host and traffic")
    finally:
        upstream.terminate()
    shutil.rmtree(work)
    print(f"\nInstall phase passed. Reboot the VM, then run:\n  sudo python3 {Path(__file__).name} --after-reboot",
          flush=True)


def after_reboot(_args):
    if os.geteuid() != 0:
        raise RuntimeError("run as root on the disposable VM")
    state = json.loads((STATE / "state.json").read_text())
    for unit in ("posternproxy", "caddy", "fail2ban"):
        if run("systemctl", "is-enabled", unit).stdout.strip() != "enabled":
            raise RuntimeError(f"{unit} is not enabled at boot")
    expect_services("posternproxy", "caddy", "fail2ban")
    client = Client()
    if client.wait_ready() != state["version"]:
        raise RuntimeError("controller version changed across reboot")
    client.login(state["email"], (STATE / "admin-password").read_text())
    expect_host(client, state["host_id"])
    upstream, marker = start_upstream(state["port"])
    try:
        expect_traffic(marker, "after reboot: services enabled and running, login, proxy host and traffic")
    finally:
        upstream.terminate()
    print(f"\nFresh-VM qualification of {state['version']} passed. Destroy this VM.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    source = parser.add_mutually_exclusive_group()
    source.add_argument("--release", help="release tag to download from GitHub, e.g. v1.0.0")
    source.add_argument("--bundle", help="local posternproxy-linux-<arch>.tar.gz, e.g. from a workflow run")
    parser.add_argument("--checksums", help="checksums.txt to verify --bundle against")
    parser.add_argument("--expect-version", help="version the controller must report (defaults to --release)")
    parser.add_argument("--after-reboot", action="store_true", help="run the post-reboot checks")
    args = parser.parse_args()
    if not args.after_reboot and not (args.release or args.bundle):
        parser.error("give --release or --bundle, or --after-reboot")
    try:
        after_reboot(args) if args.after_reboot else first_install(args)
    except (RuntimeError, OSError, subprocess.SubprocessError, urllib.error.URLError) as error:
        print(f"FAIL {error}", file=sys.stderr, flush=True)
        sys.exit(1)


if __name__ == "__main__":
    main()
