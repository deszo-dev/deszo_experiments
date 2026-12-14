"""Isolated linux/amd64 IAM-01 stack. Public interfaces are loopback only."""

import base64
import datetime as dt
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tempfile
import time
from urllib.parse import urlsplit

import requests
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa

ROOT = Path(__file__).resolve().parents[1]
PROFILE = json.loads((ROOT / "iam-01/profile.json").read_bytes())
IMAGES = json.loads((ROOT / "iam-01/images.json").read_bytes())
D0 = json.loads((ROOT / "iam-00/D0.json").read_bytes())
D0["objects"].append(PROFILE["add_object"])
AS = PROFILE["authority"]
ADMIN = AS.replace("as.", "admin.")
UP = AS.replace("as.", "idp.")
NATIVE = PROFILE["native_redirect"]
WEB = PROFILE["web_redirect"]
RS = D0["resources"][0]["uri"]
HOSTS = ("as.iam.test", "admin.iam.test", "idp.iam.test", "web.iam.test", "a.iam.test")
BASE = ["docker", "--context", "desktop-linux"]
LABEL = "io.deszo.run"
GIB = 1024**3


def now():
    return dt.datetime.now(dt.timezone.utc).isoformat(timespec="seconds")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, data):
    if not isinstance(data, str):
        data = json.dumps(data, indent=2, ensure_ascii=False)
    path.write_text(data + "\n", encoding="utf-8", newline="\n")


def docker(*args, timeout=55, check=True):
    res = subprocess.run([*BASE, *args], capture_output=True, timeout=timeout)
    if check and res.returncode:
        # No daemon diagnostics containing arguments, env or callback URLs in reports.
        raise RuntimeError("docker_" + args[0] + "_exit_" + str(res.returncode))
    return res.stdout.decode("utf8", errors="replace").strip()


def local_resolver():
    # This standalone test process never routes client traffic off-host.
    orig = socket.getaddrinfo

    def resolve(host, port, *args, **kwargs):
        if host in HOSTS:
            host = "127.0.0.1"
        if host not in (None, "localhost", "127.0.0.1", "::1"):
            raise OSError("non_lab_destination")
        return orig(host, port, *args, **kwargs)

    socket.getaddrinfo = resolve


def certificates(path):
    def key():
        return rsa.generate_private_key(public_exponent=65537, key_size=2048)

    def name(cn):
        return x509.Name([x509.NameAttribute(x509.NameOID.COMMON_NAME, cn)])

    root, leaf = key(), key()
    t = dt.datetime.now(dt.timezone.utc)
    pem = serialization.Encoding.PEM
    base = (
        x509.CertificateBuilder()
        .issuer_name(name("IAM-01 disposable CA"))
        .not_valid_before(t - dt.timedelta(minutes=2))
        .not_valid_after(t + dt.timedelta(hours=3))
    )
    ca = (
        base.subject_name(name("IAM-01 disposable CA"))
        .public_key(root.public_key())
        .serial_number(x509.random_serial_number())
        .add_extension(x509.BasicConstraints(True, 0), True)
        .add_extension(
            x509.KeyUsage(True, False, False, False, False, True, True, False, False),
            True,
        )
        .sign(root, hashes.SHA256())
    )
    cert = (
        base.subject_name(name(HOSTS[0]))
        .public_key(leaf.public_key())
        .serial_number(x509.random_serial_number())
        .add_extension(
            x509.SubjectAlternativeName([x509.DNSName(h) for h in HOSTS]), False
        )
        .add_extension(x509.BasicConstraints(False, None), True)
        .add_extension(
            x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), False
        )
        .sign(root, hashes.SHA256())
    )
    (path / "ca.pem").write_bytes(ca.public_bytes(pem))
    (path / "leaf.pem").write_bytes(cert.public_bytes(pem))
    (path / "leaf.key").write_bytes(
        leaf.private_bytes(
            pem, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
        )
    )
    spki = leaf.public_key().public_bytes(
        serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo
    )
    return base64.b64encode(hashlib.sha256(spki).digest()).decode()


def preflight():
    ctx = json.loads(
        subprocess.check_output(["docker", "context", "inspect", "desktop-linux"])
    )
    if (
        ctx[0]["Endpoints"]["docker"]["Host"]
        != "npipe:////./pipe/dockerDesktopLinuxEngine"
    ):
        raise RuntimeError("expected_local_desktop_linux")
    info = docker(
        "info",
        "--format",
        "{{.ID}} {{.ServerVersion}} {{.OSType}} {{.Architecture}} {{.NCPU}} {{.MemTotal}}",
    ).split()
    vhd = Path(os.environ["LOCALAPPDATA"]) / "Docker/wsl/disk/docker_data.vhdx"
    free = shutil.disk_usage(vhd.parent).free
    if (
        info[2:4] != ["linux", "x86_64"]
        or int(info[4]) < 4
        or int(info[5]) < 6 * GIB
        or free < 24 * GIB
    ):
        raise RuntimeError("insufficient_host_capacity")
    return dict(
        context="desktop-linux",
        engine=info[1],
        platform="linux/amd64",
        cpu=int(info[4]),
        ram=int(info[5]),
        host="Windows Docker Desktop WSL2",
        host_free=free,
        vhdx_length=vhd.stat().st_size,
        compose=docker("compose", "version", "--short"),
    )


class Lab:
    def __init__(self, arm):
        self.arm = arm
        self.run_id = "iam01-" + arm.lower() + "-" + secrets.token_hex(5)
        self.host = preflight()
        self.temp = tempfile.TemporaryDirectory(prefix=self.run_id + "-")
        self.path = Path(self.temp.name)
        self.pin = certificates(self.path)
        self.ca = str(self.path / "ca.pem")
        self.users = {
            u: "Aa9!" + secrets.token_hex(19)
            for u in ("u1", "u2", "u3", "u4", "operator")
        }
        self.secrets = {
            k: secrets.token_hex(32)
            for k in ("db", "web", "svc", "up", "admin", "session")
        }
        self.clients = {"native": "lab-native", "web": "lab-web", "svc": "lab-svc"}
        self.redirect = {"native": NATIVE, "web": WEB}
        self.http = requests.Session()
        self.http.trust_env = False
        self.http.verify = self.ca
        self.labels = {
            LABEL: self.run_id,
            "io.deszo.project": "EXP-002",
            "io.deszo.retention": "ephemeral",
        }
        self.stack = {
            "services": {},
            "networks": {
                "lab": {"internal": True, "labels": self.labels},
                "edge": {"labels": self.labels},
            },
            "volumes": {},
        }
        self.images = {}
        self.config = self.path / "compose.json"
        self.started = False
        self.observed = {}
        self.scope = "openid research:read"
        self.resource = False
        self.issuer = AS
        self.app_port = 8080
        self.admin_port = None
        self.has_idp = False
        self.owned = {}

    def call(self, method, url, **kwargs):
        parsed = urlsplit(url)
        if (
            parsed.scheme != "https"
            or parsed.hostname not in HOSTS
            or parsed.port not in (19443, 19444, 19445)
        ):
            raise ValueError("unexpected_endpoint")
        return self.http.request(
            method,
            url,
            timeout=kwargs.pop("timeout", 12),
            allow_redirects=False,
            **kwargs,
        )

    def mount(self, source, target):
        return {
            "type": "bind",
            "source": (self.path / source).as_posix(),
            "target": target,
            "read_only": True,
        }

    def volume(self, name, target):
        self.stack["volumes"][name] = {"labels": self.labels}
        return {"type": "volume", "source": name, "target": target}

    def service(self, name, image, cpu, mem, **kw):
        ref = IMAGES[image]["image"]
        self.images[name] = ref
        service = dict(
            image=ref,
            platform="linux/amd64",
            pull_policy="never",
            labels=self.labels,
            networks=["lab"],
            restart="no",
            cpus=cpu,
            mem_limit=f"{mem}m",
            memswap_limit=f"{mem}m",
            pids_limit=300,
            logging={"driver": "local", "options": {"max-size": "1m", "max-file": "2"}},
            security_opt=["no-new-privileges:true"],
            **kw,
        )
        self.stack["services"][name] = service
        return service

    def postgres(self):
        write(self.path / "db.pass", self.secrets["db"])
        self.service(
            "db",
            "db",
            0.75,
            768,
            environment={
                "POSTGRES_USER": "lab",
                "POSTGRES_DB": "lab",
                "POSTGRES_PASSWORD_FILE": "/run/db.pass",
            },
            volumes=[
                self.mount("db.pass", "/run/db.pass"),
                self.volume("data", "/var/lib/postgresql/data"),
            ],
            healthcheck={
                "test": ["CMD", "pg_isready", "-U", "lab", "-d", "lab"],
                "interval": "2s",
                "timeout": "3s",
                "retries": 25,
            },
        )
        return {"db": {"condition": "service_healthy"}}

    def gateway(self):
        routes = {"as.iam.test": f"app:{self.app_port}"}
        if self.admin_port:
            routes["admin.iam.test"] = f"app:{self.admin_port}"
        if self.has_idp:
            routes["idp.iam.test"] = "up:8080"
        cfg = "{\n admin off\n auto_https off\n log {\n output discard\n }\n}\n"
        for host, backend in routes.items():
            cfg += (
                f"https://{host}:19443 {{\n tls /tls/leaf.pem /tls/leaf.key\n"
                f" reverse_proxy {backend}\n}}\n"
            )
        write(self.path / "Caddyfile", cfg)
        gw = self.service(
            "gateway",
            "proxy",
            0.25,
            192,
            user="1000:1000",
            read_only=True,
            ports=["127.0.0.1:19443:19443"],
            tmpfs=["/data", "/config", "/tmp"],
            cap_drop=["ALL"],
            volumes=[
                self.mount("Caddyfile", "/etc/caddy/Caddyfile"),
                self.mount("leaf.pem", "/tls/leaf.pem"),
                self.mount("leaf.key", "/tls/leaf.key"),
            ],
        )
        gw["networks"] = {"lab": {"aliases": list(routes)}, "edge": {}}

    def compose(self, *args, **opts):
        return docker(
            "compose", "-p", self.run_id, "-f", str(self.config), *args, **opts
        )

    def list_owned(self, kind):
        command = {
            "container": ["ps", "-aq", "--no-trunc"],
            "volume": ["volume", "ls", "-q"],
            "network": ["network", "ls", "-q", "--no-trunc"],
        }[kind]
        return docker(
            *command,
            "--filter",
            f"label={LABEL}={self.run_id}",
            "--filter",
            f"label=com.docker.compose.project={self.run_id}",
        ).splitlines()

    def start(self):
        self.gateway()
        write(self.config, self.stack)
        if docker(
            "ps", "-aq", "--filter", f"label=com.docker.compose.project={self.run_id}"
        ):
            raise RuntimeError("project_exists")
        self.compose("config", "--quiet")
        self.started = True
        if self.arm == "A9":
            self.compose(
                "up",
                "--detach",
                "--no-build",
                "--pull",
                "never",
                "up",
                "gateway",
                timeout=100,
            )
            self.containers = {"app": {"id": self.compose("ps", "-aq", "up")}}
            self.ready(UP + "/realms/alpha/.well-known/openid-configuration", 210)
        self.compose("up", "--detach", "--no-build", "--pull", "never", timeout=120)
        self.owned = {k: self.list_owned(k) for k in ("container", "volume", "network")}
        self.containers = {}
        cpu = ram = 0
        for cid in self.owned["container"]:
            data = docker(
                "inspect",
                "--format",
                '{{index .Config.Labels "com.docker.compose.service"}} {{.HostConfig.NanoCpus}} {{.HostConfig.Memory}} {{.Config.Image}} {{.Image}}',
                cid,
            )
            name, cp, m, ref, digest = data.split()
            if (
                ref.split("@")[-1] != self.images[name].split("@")[-1]
                or not int(m)
                or not int(cp)
            ):
                raise RuntimeError("container_spec_mismatch")
            self.containers[name] = dict(
                id=cid, cpu=int(cp) / 1e9, ram=int(m), image_id=digest
            )
            if name != "up" or self.arm == "A9":
                cpu += int(cp)
                ram += int(m)
        if set(self.containers) != set(self.images) or cpu > 4e9 or ram > 4 * GIB:
            raise RuntimeError("invalid_stack_or_limits")

    def ready(self, url, seconds=125):
        until = time.monotonic() + seconds
        last = 0
        while time.monotonic() < until:
            try:
                r = self.call("GET", url, timeout=4)
                last = r.status_code
                if r.status_code == 200 and r.headers.get(
                    "Content-Type", ""
                ).startswith("application/json"):
                    return r.json()
            except requests.exceptions.SSLError as exc:
                if "CERTIFICATE_VERIFY_FAILED" in str(exc):
                    raise
                # A port may open before the TLS listener is accepting handshakes.
                last = "handshake_not_ready"
            except (requests.ConnectionError, requests.Timeout):
                pass
            if (
                docker(
                    "inspect",
                    "--format",
                    "{{.State.Status}}",
                    self.containers["app"]["id"],
                )
                == "exited"
            ):
                raise RuntimeError("app_exited")
            time.sleep(1.5)
        raise RuntimeError(f"readiness_http_{last}")

    def stop(self):
        self.http.close()
        if self.started:
            volumes = self.list_owned("volume")
            self.compose("down", "--timeout", "8", timeout=90)
            for v in volumes:
                stamp = docker(
                    "volume",
                    "inspect",
                    "--format",
                    '{{index .Labels "io.deszo.run"}} {{index .Labels "io.deszo.retention"}}',
                    v,
                )
                if stamp != self.run_id + " ephemeral":
                    raise RuntimeError("unowned_volume")
                docker("volume", "rm", v)
            if any(self.list_owned(k) for k in ("container", "network", "volume")):
                raise RuntimeError("cleanup_incomplete")
        self.temp.cleanup()
