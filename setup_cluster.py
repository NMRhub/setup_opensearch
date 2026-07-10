#!/usr/bin/env -S uv run
# /// script
# requires-python = ">=3.10"
# dependencies = [
#     "pyyaml",
#     "ldap3",
#     "bcrypt",
# ]
# ///
"""Set up an OpenSearch cluster with OpenSearch Dashboards from config.yaml.

Reads the cluster topology and FreeIPA servers from a YAML config (see
config.yaml) and the LDAP authentication backend from an LDAP snippet (see
ldap_snippet.yaml). On startup it downloads the FreeIPA CA certificate
(https://<ipa-server>/ipa/config/ca.crt), then prompts for the
``svc-opensearch`` bind-DN password and validates it against the FreeIPA
LDAPS servers before touching any host.

The script then, over SSH:

  * generates a local CA and per-node / admin TLS certificates,
  * installs and configures OpenSearch on every cluster node,
  * installs and configures OpenSearch Dashboards on every dashboard node,
  * applies the security configuration (internal users + LDAP auth domain).

Run with ``uv run setup_cluster.py`` (or ``./setup_cluster.py``).
"""
import argparse
import hashlib
import logging
import secrets
import shlex
import ssl
import subprocess
import sys
import tempfile
import time
from pathlib import Path

import bcrypt
import yaml
from ldap3 import Connection, Server, Tls
from ldap3.core.exceptions import LDAPException

log = logging.getLogger("setup_cluster")

# Default versions / paths -- kept here so they are easy to bump in one place.
BIND_DN = "uid=svc-opensearch,cn=users,cn=accounts,dc=nmrhub,dc=org"
OS_CONF_DIR = "/etc/opensearch"
OS_SECURITY_DIR = "/etc/opensearch/opensearch-security"
DASH_CONF_DIR = "/etc/opensearch-dashboards"
HTTP_PORT = 9200
TRANSPORT_PORT = 9300
# Docroot nginx serves ACME HTTP-01 challenges from; certbot writes into
# <LE_WEBROOT>/.well-known/acme-challenge/ during a webroot renewal.
LE_WEBROOT = "/var/www/letsencrypt"


# --------------------------------------------------------------------------- #
# Config loading
# --------------------------------------------------------------------------- #
def load_config(config_path: Path, ldap_path: Path) -> dict:
    """Load and minimally validate the cluster config and LDAP snippet."""
    with config_path.open() as fh:
        cfg = yaml.safe_load(fh)
    with ldap_path.open() as fh:
        ldap_snippet = yaml.safe_load(fh)

    for key in ("servers", "dashboards", "ssh", "install"):
        if not cfg.get(key):
            sys.exit(f"config {config_path}: missing required key '{key}'")
    for key in ("account", "key"):
        if not cfg["ssh"].get(key):
            sys.exit(f"config {config_path}: missing required key 'ssh.{key}'")
    for key in ("opensearch", "dashboard"):
        if not cfg["install"].get(key):
            sys.exit(f"config {config_path}: missing required key 'install.{key}'")
        deb = Path(cfg["install"][key])
        if not deb.exists():
            sys.exit(f"config {config_path}: install.{key} package not found: {deb}")
    if not (cfg.get("ipa") or {}).get("servers"):
        sys.exit(f"config {config_path}: missing required key 'ipa.servers'")
    if "authc" not in ldap_snippet:
        sys.exit(f"ldap snippet {ldap_path}: missing top-level 'authc'")

    # The LDAPS endpoints come from config.yaml (ipa.servers), not the snippet:
    # one source of truth for the FreeIPA hosts.
    hosts = [f"{s}:636" for s in cfg["ipa"]["servers"]]
    for domain in ldap_snippet["authc"].values():
        domain["authentication_backend"]["config"]["hosts"] = hosts

    cfg["ldap"] = ldap_snippet
    return cfg


def ldap_backend_config(cfg: dict) -> dict:
    """Return the LDAP authentication_backend.config block from the snippet."""
    domains = cfg["ldap"]["authc"]
    # The snippet has a single auth domain; grab its backend config.
    domain = next(iter(domains.values()))
    return domain["authentication_backend"]["config"]


# --------------------------------------------------------------------------- #
# FreeIPA CA download + password prompt + LDAP validation
# --------------------------------------------------------------------------- #
def fetch_ipa_ca(ipa_servers: list[str], dest: Path) -> Path:
    """Download the FreeIPA CA certificate to *dest* and return it.

    FreeIPA publishes its CA at https://<server>/ipa/config/ca.crt. Each server
    is tried in turn. -k (no verification) is a deliberate bootstrap: the IPA
    web server's own certificate is signed by the very CA being fetched, so it
    can't be verified against the system store. The fetched CA is then used
    with CERT_REQUIRED for the LDAPS bind validation, so a bogus download
    fails loudly right away instead of being silently trusted by the cluster.
    """
    for server in ipa_servers:
        url = f"https://{server}/ipa/config/ca.crt"
        result = subprocess.run(["curl", "-fsSk", "-o", str(dest), url],
                                text=True, capture_output=True)
        if result.returncode == 0 and \
                "BEGIN CERTIFICATE" in dest.read_text(errors="replace"):
            log.info("fetched FreeIPA CA from %s -> %s", url, dest)
            return dest
        log.warning("could not fetch %s: %s", url, result.stderr.strip())
    sys.exit("could not download the FreeIPA CA certificate from any "
             "ipa.servers host")


def prompt_and_validate_password(cfg: dict, ldap_ca: Path,
                                 password_file: Path | None = None) -> str:
    """Prompt for (or read from file) the svc-opensearch bind password and validate it.

    Binds to each FreeIPA host in turn until one answers; a successful bind
    confirms the password. When *password_file* is given the password is read
    from that file (first line, stripped) and validated exactly once — no
    interactive retry. Otherwise re-prompts up to three times on bad credentials.
    """
    import getpass

    backend = ldap_backend_config(cfg)
    hosts = backend["hosts"]

    tls = Tls(validate=ssl.CERT_REQUIRED, ca_certs_file=str(ldap_ca))

    def _try_bind(password: str) -> str | None:
        """Return the password on success, or an error string on failure."""
        for host in hosts:
            hostname, _, port = host.partition(":")
            server = Server(hostname, port=int(port or 636), use_ssl=True, tls=tls)
            try:
                conn = Connection(server, user=BIND_DN, password=password,
                                  auto_bind=True, receive_timeout=10)
                conn.unbind()
                log.info("validated svc-opensearch password against %s", hostname)
                return None  # success
            except LDAPException as exc:
                if "invalidCredentials" in str(exc):
                    return "invalid credentials"
                log.debug("LDAP host %s unavailable: %s", hostname, exc)
                last = str(exc)
        return last  # all hosts failed

    if password_file is not None:
        password = password_file.read_text().splitlines()[0].strip()
        if not password:
            sys.exit(f"--ldap-password-file {password_file}: file is empty")
        err = _try_bind(password)
        if err:
            sys.exit(f"Could not validate svc-opensearch password from file: {err}")
        return password

    for attempt in range(1, 4):
        password = getpass.getpass(f"Password for {BIND_DN}: ")
        if not password:
            print("Empty password; try again.", file=sys.stderr)
            continue
        err = _try_bind(password)
        if err is None:
            return password
        print(f"Validation failed ({err}). Attempt {attempt}/3.", file=sys.stderr)

    sys.exit("Could not validate svc-opensearch password; aborting.")


# --------------------------------------------------------------------------- #
# Local command + SSH helpers
# --------------------------------------------------------------------------- #
class Runner:
    """Runs local and remote (SSH) commands, honouring --dry-run."""

    def __init__(self, account: str, key: Path, dry_run: bool):
        self.account = account
        self.key = key
        self.dry_run = dry_run
        self.ssh_base = [
            "ssh", "-i", str(key),
            "-o", "StrictHostKeyChecking=accept-new",
            "-o", "BatchMode=yes",
        ]

    def local(self, cmd: list[str], *, check=True, capture=False) -> subprocess.CompletedProcess:
        log.debug("local: %s", " ".join(shlex.quote(c) for c in cmd))
        if self.dry_run and not capture:
            print("  [dry-run] " + " ".join(shlex.quote(c) for c in cmd))
            return subprocess.CompletedProcess(cmd, 0, "", "")
        return subprocess.run(cmd, check=check, text=True,
                              capture_output=capture)

    def ssh(self, host: str, remote_cmd: str, *, check=True,
            capture=False) -> subprocess.CompletedProcess:
        target = f"{self.account}@{host}"
        cmd = self.ssh_base + [target, remote_cmd]
        log.debug("ssh %s: %s", host, remote_cmd)
        if self.dry_run:
            print(f"  [dry-run] ssh {target}: {remote_cmd}")
            return subprocess.CompletedProcess(cmd, 0, "", "")
        try:
            return subprocess.run(cmd, check=check, text=True,
                                  capture_output=capture)
        except subprocess.CalledProcessError:
            print(f"failed {shlex.join(cmd)}",file=sys.stderr)
            raise

    def upload(self, host: str, local_path: Path, remote_path: str | None = None) -> str:
        """scp a local file (e.g. a .deb) to *host*. Returns the remote path.

        Defaults to /tmp/<name>, which the ssh user can write without sudo.
        Unlike push(), this copies the file verbatim (binary-safe).
        """
        target = f"{self.account}@{host}"
        local_path = Path(local_path)
        if remote_path is None:
            remote_path = f"/tmp/{local_path.name}"
        log.info("uploading %s -> %s:%s", local_path.name, host, remote_path)
        if self.dry_run:
            print(f"  [dry-run] scp {local_path} -> {target}:{remote_path}")
            return remote_path
        try:
            subprocess.run(
                scp := ["scp", "-i", str(self.key),
                 "-o", "StrictHostKeyChecking=accept-new",
                 "-o", "ConnectTimeout=60",
                 str(local_path), f"{target}:{remote_path}"],
                check=True, text=True)
        except subprocess.CalledProcessError:
            print(f"failed {shlex.join(scp)}",file=sys.stderr)
            raise
        return remote_path

    def push(self, host: str, content: str, remote_path: str, *, mode="0644",
             sudo=True) -> bool:
        """Write *content* to *remote_path* on *host* (via a temp file + sudo).

        Idempotent: if the remote file already has identical content the write
        is skipped. Returns True if the file was (re)written, False if it was
        already up to date -- callers use this to decide whether a service
        restart is needed.
        """
        target = f"{self.account}@{host}"
        staging = f"/tmp/setup_opensearch.{secrets.token_hex(4)}"
        log.debug("push %s -> %s:%s", remote_path, host, remote_path)
        if self.dry_run:
            print(f"  [dry-run] write {len(content)} bytes to {target}:{remote_path} (mode {mode})")
            return True
        # Compare checksums before copying (sudo: the target dir is often not
        # readable by the ssh account, e.g. /etc/opensearch is 0750 root).
        digest = hashlib.sha256(content.encode()).hexdigest()
        prefix = "sudo " if sudo else ""
        # 2>/dev/null: a missing file is the normal first-run case, not an
        # error worth showing ("sha256sum: ...: No such file or directory").
        same = self.ssh(host,
                        f"echo '{digest}  {remote_path}' | "
                        f"{prefix}sha256sum -c --status 2>/dev/null", check=False)
        if same.returncode == 0:
            log.debug("push %s:%s unchanged, skipping", host, remote_path)
            return False
        with tempfile.NamedTemporaryFile("w", suffix=".tmp", delete=False) as tmp:
            tmp.write(content)
            local_tmp = tmp.name
        try:
            subprocess.run(
                ["scp", "-i", str(self.key),
                 "-o", "StrictHostKeyChecking=accept-new",
                 local_tmp, f"{target}:{staging}"],
                check=True, text=True)
            install = (f"{prefix}install -D -m {mode} {staging} {shlex.quote(remote_path)} "
                       f"&& rm -f {staging}")
            subprocess.run(self.ssh_base + [target, install], check=True, text=True)
        finally:
            Path(local_tmp).unlink(missing_ok=True)
        return True

    def service_active(self, host: str, unit: str) -> bool:
        """True if *unit* is currently active on *host*."""
        if self.dry_run:
            return False
        result = self.ssh(host, f"systemctl is-active --quiet {unit}",
                          check=False)
        return result.returncode == 0


def load_or_create_secrets(workdir: Path, dry_run: bool) -> dict:
    """Load cluster secrets from *workdir*/secrets.yaml, generating on first run.

    Persisting them makes re-runs idempotent: otherwise every run would rotate
    the admin/kibanaserver passwords (breaking a previously-applied security
    index), the cookie password (invalidating dashboard sessions), and the
    VRRP auth (splitting the keepalived pair mid-rollout).
    """
    secrets_file = workdir / "secrets.yaml"
    if secrets_file.exists():
        with secrets_file.open() as fh:
            data = yaml.safe_load(fh)
        needed = {"admin_pw", "kibana_pw", "admin_hash", "kibana_hash",
                  "cookie_password", "vrrp_auth"}
        if needed <= set(data or {}):
            log.info("reusing secrets from %s", secrets_file)
            return data
        log.warning("%s missing keys, regenerating", secrets_file)
    def h(pw: str) -> str:
        return bcrypt.hashpw(pw.encode(), bcrypt.gensalt(rounds=12)).decode()

    admin_pw = secrets.token_urlsafe(24)
    kibana_pw = secrets.token_urlsafe(24)
    data = {
        "admin_pw": admin_pw,
        "kibana_pw": kibana_pw,
        # Hashes are persisted too: bcrypt salts are random, so re-hashing on
        # every run would make internal_users.yml differ each time and force a
        # needless securityadmin re-apply.
        "admin_hash": h(admin_pw),
        "kibana_hash": h(kibana_pw),
        # Shared across dashboard nodes so sessions survive a VIP failover.
        "cookie_password": secrets.token_urlsafe(32),
        "vrrp_auth": secrets.token_hex(4),  # VRRP PASS is limited to 8 chars
    }
    if not dry_run:
        workdir.mkdir(parents=True, exist_ok=True)
        secrets_file.touch(mode=0o600)
        secrets_file.write_text(yaml.safe_dump(data))
    return data


# --------------------------------------------------------------------------- #
# TLS material (local CA + node/admin certs)
# --------------------------------------------------------------------------- #
def generate_pki(runner: Runner, nodes: list[str], workdir: Path) -> dict:
    """Generate a CA, one cert per node, and an admin cert under *workdir*.

    Returns a dict describing the distinguished names so callers can wire up
    ``nodes_dn`` / ``admin_dn`` in opensearch.yml.
    """
    workdir.mkdir(parents=True, exist_ok=True)
    ca_key = workdir / "root-ca.key"
    ca_pem = workdir / "root-ca.pem"

    if not (ca_key.exists() and ca_pem.exists()):
        log.info("generating local CA")
        runner.local(["openssl", "genrsa", "-out", str(ca_key), "4096"])
        runner.local([
            "openssl", "req", "-new", "-x509", "-sha256", "-days", "3650",
            "-key", str(ca_key), "-out", str(ca_pem),
            "-subj", "/O=nmrhub/OU=opensearch/CN=opensearch-ca",
        ])
    else:
        log.info("reusing existing CA in %s", workdir)

    dns = {"admin": "CN=admin,OU=opensearch,O=nmrhub", "nodes": {}}

    def make_cert(name: str, cn: str, san: str | None):
        key = workdir / f"{name}.key"
        csr = workdir / f"{name}.csr"
        crt = workdir / f"{name}.pem"
        if key.exists() and crt.exists():
            log.debug("reusing existing cert %s", crt)
            return f"CN={cn},OU=opensearch,O=nmrhub"
        runner.local(["openssl", "genrsa", "-out", str(key), "2048"])
        runner.local([
            "openssl", "req", "-new", "-key", str(key), "-out", str(csr),
            "-subj", f"/O=nmrhub/OU=opensearch/CN={cn}",
        ])
        ext_args = []
        if san:
            extfile = workdir / f"{name}.ext"
            extfile.write_text(f"subjectAltName={san}\n")
            ext_args = ["-extfile", str(extfile)]
        runner.local([
            "openssl", "x509", "-req", "-sha256", "-days", "3650",
            "-in", str(csr), "-CA", str(ca_pem), "-CAkey", str(ca_key),
            "-CAcreateserial", "-out", str(crt), *ext_args,
        ])
        return f"CN={cn},OU=opensearch,O=nmrhub"

    # Admin cert (used by securityadmin.sh) -- no SAN needed.
    make_cert("admin", "admin", None)
    for node in nodes:
        dns["nodes"][node] = make_cert(node, node, f"DNS:{node}")

    return dns


# --------------------------------------------------------------------------- #
# Config rendering
# --------------------------------------------------------------------------- #
def render_opensearch_yml(node: str, nodes: list[str], dns: dict) -> str:
    nodes_dn = sorted(dns["nodes"].values())
    doc = {
        "cluster.name": "nmrhub-opensearch",
        "node.name": node,
        "network.host": "0.0.0.0",
        "http.port": HTTP_PORT,
        "transport.port": TRANSPORT_PORT,
        # Distinct list copies: reusing one object makes PyYAML emit an
        # anchor/alias (&id001/*id001), and OpenSearch's settings parser reads
        # the alias as the literal node name "id001" -- bootstrap then hangs
        # forever waiting to discover a node called id001.
        "discovery.seed_hosts": list(nodes),
        "cluster.initial_cluster_manager_nodes": list(nodes),
        # Transport TLS (required by the security plugin).
        "plugins.security.ssl.transport.pemcert_filepath": f"certs/{node}.pem",
        "plugins.security.ssl.transport.pemkey_filepath": f"certs/{node}.key",
        "plugins.security.ssl.transport.pemtrustedcas_filepath": "certs/root-ca.pem",
        "plugins.security.ssl.transport.enforce_hostname_verification": False,
        # HTTP TLS.
        "plugins.security.ssl.http.enabled": True,
        "plugins.security.ssl.http.pemcert_filepath": f"certs/{node}.pem",
        "plugins.security.ssl.http.pemkey_filepath": f"certs/{node}.key",
        "plugins.security.ssl.http.pemtrustedcas_filepath": "certs/root-ca.pem",
        # Who may write the security index / act as a node.
        "plugins.security.nodes_dn": nodes_dn,
        "plugins.security.authcz.admin_dn": [dns["admin"]],
        # Roles allowed to call the security REST API. Default is empty (no
        # one), which also makes Dashboards hide its whole "Security" section.
        "plugins.security.restapi.roles_enabled":
            ["all_access", "security_rest_api_access"],
        "plugins.security.allow_default_init_securityindex": True,
        "plugins.security.audit.type": "internal_opensearch",
    }
    return yaml.safe_dump(doc, default_flow_style=False, sort_keys=False)


def render_security_config(cfg: dict, bind_password: str,
                            ldap_ca_remote: str | None = None) -> str:
    """Render opensearch-security/config.yml merging the LDAP snippet."""
    authc = {
        # Keep internal-user basic auth so admin / kibanaserver still work.
        "basic_internal_auth_domain": {
            "description": "Authenticate via internal users database",
            "http_enabled": True,
            "transport_enabled": True,
            "order": 0,
            "http_authenticator": {"type": "basic", "challenge": False},
            "authentication_backend": {"type": "intern"},
        },
    }
    # Merge the LDAP auth domain(s) from the snippet, injecting the password.
    for name, domain in cfg["ldap"]["authc"].items():
        domain = yaml.safe_load(yaml.safe_dump(domain))  # deep copy
        backend_cfg = domain["authentication_backend"]["config"]
        backend_cfg["password"] = bind_password
        # With enable_ssl and no CA configured, the plugin falls back to the
        # (unset) transport truststore and every LDAPS connect fails with
        # "Empty file path for plugins.security.ssl.transport.truststore_filepath".
        if ldap_ca_remote and not backend_cfg.get("pemtrustedcas_filepath"):
            backend_cfg["pemtrustedcas_filepath"] = ldap_ca_remote
        authc[name] = domain

    doc = {
        "_meta": {"type": "config", "config_version": 2},
        "config": {"dynamic": {"authc": authc}},
    }
    return yaml.safe_dump(doc, default_flow_style=False, sort_keys=False)


def render_internal_users(admin_hash: str, kibana_hash: str) -> str:
    doc = {
        "_meta": {"type": "internalusers", "config_version": 2},
        "admin": {
            "hash": admin_hash,
            "reserved": True,
            "backend_roles": ["admin"],
            "description": "Cluster admin user",
        },
        "kibanaserver": {
            "hash": kibana_hash,
            "reserved": True,
            "description": "OpenSearch Dashboards server user",
        },
    }
    return yaml.safe_dump(doc, default_flow_style=False, sort_keys=False)


def render_roles_mapping() -> str:
    """Map roles to backend identities.

    LDAP-authenticated users get read access plus Dashboards access. Edit the
    ``users``/``backend_roles`` lists below to tighten this for your site.
    """
    doc = {
        "_meta": {"type": "rolesmapping", "config_version": 2},
        "all_access": {
            "reserved": True,
            "backend_roles": ["admin"],
            "description": "Maps admin to all_access",
        },
        # The static role carrying Dashboards-server permissions is
        # "kibana_server" (underscore); the internal user is "kibanaserver".
        "kibana_server": {"reserved": True, "users": ["kibanaserver"]},
        # Every successfully-authenticated LDAP user gets these roles.
        "readall": {"reserved": False, "users": ["*"],
                    "description": "Read access for all LDAP users"},
        "kibana_user": {"reserved": False, "users": ["*"],
                        "description": "Dashboards access for all LDAP users"},
    }
    return yaml.safe_dump(doc, default_flow_style=False, sort_keys=False)


def render_dashboards_yml(opensearch_nodes: list[str],
                          kibana_pw: str, cookie_password: str) -> str:
    doc = {
        # Bind to loopback only -- the public entrypoint is the nginx proxy.
        # (No server.publicBaseUrl here: that is a Kibana-only setting and
        # OpenSearch Dashboards' config schema rejects unknown keys.)
        "server.host": "127.0.0.1",
        "opensearch.hosts": [f"https://{n}:{HTTP_PORT}" for n in opensearch_nodes],
        "opensearch.username": "kibanaserver",
        "opensearch.password": kibana_pw,
        "opensearch.ssl.verificationMode": "none",
        "opensearch_security.multitenancy.enabled": False,
        "opensearch.requestHeadersAllowlist": ["authorization", "securitytenant"],
        # Shared across all dashboard nodes so an encrypted session cookie is
        # valid whichever node serves the request (required for HA failover).
        "opensearch_security.cookie.password": cookie_password,
    }
    return yaml.safe_dump(doc, default_flow_style=False, sort_keys=False)


def render_nginx_conf(server_name: str, cert_path: str, key_path: str) -> str:
    """TLS-terminating reverse proxy in front of the local Dashboards instance.

    Certificates come from Let's Encrypt (HTTP-01) or an externally supplied
    file; nginx only reads them. HTTP is redirected to HTTPS, except the ACME
    challenge path, which is served from the webroot so certbot can renew
    without stopping nginx (keeping the keepalived VIP anchored). With
    keepalived, *server_name* is the shared service name so the cert is valid
    behind the VIP.
    """
    return f"""\
server {{
    listen 80;
    listen [::]:80;
    server_name {server_name};
    # Served for Let's Encrypt HTTP-01 renewals (see setup_cluster.py webroot).
    location ^~ /.well-known/acme-challenge/ {{
        root {LE_WEBROOT};
        default_type "text/plain";
    }}
    location / {{
        return 301 https://$host$request_uri;
    }}
}}

server {{
    # "listen ... http2" is the pre-1.25 form; Ubuntu 24.04 ships nginx 1.24,
    # which does not know the newer "http2 on;" directive.
    listen 443 ssl http2;
    listen [::]:443 ssl http2;
    server_name {server_name};

    ssl_certificate     {cert_path};
    ssl_certificate_key {key_path};
    ssl_protocols       TLSv1.2 TLSv1.3;
    ssl_prefer_server_ciphers off;

    location / {{
        proxy_pass http://127.0.0.1:5601;
        proxy_http_version 1.1;
        proxy_set_header Host              $host;
        proxy_set_header X-Real-IP         $remote_addr;
        proxy_set_header X-Forwarded-For   $proxy_add_x_forwarded_for;
        proxy_set_header X-Forwarded-Proto $scheme;
        # WebSocket upgrade (used by some Dashboards features).
        proxy_set_header Upgrade           $http_upgrade;
        proxy_set_header Connection        "upgrade";
        proxy_read_timeout 300s;
    }}
}}
"""


NGINX_CHECK_SCRIPT = "#!/bin/sh\npgrep -x nginx > /dev/null 2>&1\n"


def render_keepalived_conf(priority: int, interface: str, router_id: int,
                           vip: str, cidr: int, auth_pass: str) -> str:
    """VRRP config floating the dashboards VIP between nodes.

    Active/passive with no preemption: every node starts as BACKUP, the
    highest-priority live node claims the VIP, and it stays put when a former
    master recovers (nopreempt) -- avoiding a second failover blip. If the
    holder's nginx dies the tracked health check drops its priority so the VIP
    moves. The VIP carries its /CIDR prefix and is bound to *interface*.
    """
    return f"""\
global_defs {{
    enable_script_security
    script_user root
}}

vrrp_script chk_nginx {{
    script "/etc/keepalived/check_nginx.sh"
    interval 2
    weight -40
    fall 2
    rise 2
}}

vrrp_instance dashboards {{
    state BACKUP
    nopreempt
    interface {interface}
    virtual_router_id {router_id}
    priority {priority}
    advert_int 1
    authentication {{
        auth_type PASS
        auth_pass {auth_pass}
    }}
    virtual_ipaddress {{
        {vip}/{cidr} dev {interface}
    }}
    track_script {{
        chk_nginx
    }}
}}
"""


# --------------------------------------------------------------------------- #
# Install steps
# --------------------------------------------------------------------------- #
def install_local_deb(runner: Runner, host: str, deb: Path, env: str = "") -> bool:
    """Upload a local .deb to *host* and install it with dependency resolution.

    Uses apt-get on the absolute file path so any OS-level dependencies are
    pulled from the configured repos, while the (large) package itself comes
    from the locally staged file instead of an artifacts.opensearch.org
    download. *env* is an optional inline assignment (e.g. a password var).

    Idempotent: skipped (returns False) when the same package version is
    already installed on the host, avoiding the large upload.
    """
    if not runner.dry_run:
        pkg = runner.local(["dpkg-deb", "-f", str(deb), "Package"],
                           capture=True).stdout.strip()
        ver = runner.local(["dpkg-deb", "-f", str(deb), "Version"],
                           capture=True).stdout.strip()
        have = runner.ssh(
            host, f"dpkg-query -W -f '${{db:Status-Status}} ${{Version}}' "
                  f"{shlex.quote(pkg)} 2>/dev/null",
            check=False, capture=True)
        if have.returncode == 0 and have.stdout.strip() == f"installed {ver}":
            log.info("%s %s already installed on %s, skipping", pkg, ver, host)
            return False
    remote_deb = runner.upload(host, deb)
    prefix = f"export {env} && " if env else ""
    runner.ssh(host,
               f"{prefix}sudo -E apt-get install -y {shlex.quote(remote_deb)} && "
               f"rm -f {shlex.quote(remote_deb)}")
    return True


def install_opensearch_node(runner: Runner, node: str, nodes: list[str],
                            dns: dict, admin_pw: str, workdir: Path, deb: Path):
    log.info("=== OpenSearch node %s ===", node)
    # 2.12+ requires a strong initial admin password at install time.
    changed = install_local_deb(
        runner, node, deb,
        env=f"OPENSEARCH_INITIAL_ADMIN_PASSWORD={shlex.quote(admin_pw)}")

    # The deb's demo configuration drops demo certs in the config dir and sets
    # allow_unsafe_democertificates=true. We replace opensearch.yml (dropping
    # that flag) and supply our own certs under certs/, so the leftover demo
    # certs must be removed or the security plugin refuses to start in
    # production ("Demo certificates found"). rm -f is naturally idempotent.
    runner.ssh(node, "sudo rm -f "
                     f"{OS_CONF_DIR}/esnode.pem {OS_CONF_DIR}/esnode-key.pem "
                     f"{OS_CONF_DIR}/kirk.pem {OS_CONF_DIR}/kirk-key.pem "
                     f"{OS_CONF_DIR}/root-ca.pem {OS_CONF_DIR}/root-ca-key.pem "
                     f"{OS_CONF_DIR}/root-ca.srl")

    # Production mode (network.host != loopback) enforces bootstrap checks;
    # raise vm.max_map_count past the 262144 minimum or the node won't start.
    # (sysctl -w is idempotent; a changed node cert/config is what matters
    # for restart decisions, not this.)
    runner.push(node, "vm.max_map_count=262144\n",
                "/etc/sysctl.d/99-opensearch.conf")
    runner.ssh(node, "sudo sysctl -w vm.max_map_count=262144")

    # Push TLS material. The admin cert goes to every node (not just the one
    # apply_security uses) so securityadmin.sh can be run anywhere for ops.
    for fname in ("root-ca.pem", f"{node}.pem", f"{node}.key",
                  "admin.pem", "admin.key"):
        content = (workdir / fname).read_text() if not runner.dry_run else ""
        changed |= runner.push(node, content, f"{OS_CONF_DIR}/certs/{fname}",
                               mode="0600")
    runner.ssh(node, f"sudo chown -R opensearch:opensearch {OS_CONF_DIR}/certs")

    # Main config.
    changed |= runner.push(node, render_opensearch_yml(node, nodes, dns),
                           f"{OS_CONF_DIR}/opensearch.yml")
    # Reasonable JVM heap default; admins can tune /etc/opensearch/jvm.options.d.
    changed |= runner.push(node, "-Xms2g\n-Xmx2g\n",
                           f"{OS_CONF_DIR}/jvm.options.d/heap.options")

    # Idempotent service handling: leave a healthy, unchanged node alone.
    active = runner.service_active(node, "opensearch")
    if active and not changed:
        log.info("opensearch on %s unchanged and active; not restarting", node)
        return

    # Start non-blocking: a Type=notify service blocks `systemctl start` until
    # the node is ready, but the first node can't become ready until quorum
    # forms with its peers. --no-block lets all nodes come up together; quorum
    # then forms once the other nodes start (securityadmin waits for it).
    verb = "restart" if active else "start"
    runner.ssh(node, "sudo systemctl daemon-reload && "
                     "sudo systemctl enable opensearch && "
                     f"sudo systemctl {verb} --no-block opensearch")


def check_connectivity(runner: Runner, sources: list[str], targets: list[str],
                       port: int, what: str, *, wait: int = 180) -> None:
    """Verify every source host can open TCP *port* on every target host.

    A host firewall that rejects the port (e.g. an iptables REJECT with
    icmp-host-prohibited, which clients report as "No route to host") leaves
    the cluster unable to bootstrap -- or dashboards unable to reach it --
    while each host looks healthy in isolation. Fail with a firewall-shaped
    message instead of letting later steps spin on retries.

    Failed probes are retried until *wait* seconds elapse: nodes restarted
    with --no-block are often still booting when this check runs (OpenSearch
    can take a minute-plus to bind the port), which shows up as a transient
    "Connection refused" rather than a real firewall problem.
    """
    log.info("=== checking %s connectivity (:%d) ===", what, port)
    pairs = [(src, dst) for src in sources for dst in targets if src != dst]
    deadline = time.monotonic() + wait
    while True:
        failures = []
        for src, dst in pairs:
            # Prefer nc; fall back to bash /dev/tcp if nc is not installed.
            # Keep stderr: a probe that fails for a non-network reason (shell
            # quirk, missing tool) must be distinguishable from a blocked port.
            probe = (f"nc -z -w 5 {dst} {port} || "
                     f"timeout 5 bash -c 'exec 3<>/dev/tcp/{dst}/{port}'")
            result = runner.ssh(src, probe, check=False, capture=True)
            if not runner.dry_run and result.returncode != 0:
                detail = (result.stderr or result.stdout or "").strip()
                failures.append(((src, dst),
                                 f"{src} -> {dst}:{port}"
                                 + (f"  ({detail})" if detail else "")))
        if not failures or time.monotonic() >= deadline:
            break
        # Retry only the pairs that failed; the rest are proven good.
        pairs = [pair for pair, _ in failures]
        log.info("%d probe(s) failed (services may still be starting); "
                 "retrying for up to %d more seconds ...",
                 len(failures), int(deadline - time.monotonic()))
        time.sleep(5)
    if failures:
        sys.exit(
            f"{what} connectivity check failed (after waiting {wait}s):\n  "
            + "\n  ".join(msg for _, msg in failures)
            + f"\nIf the detail shows a connect timeout/refusal, open TCP "
              f"{port} between these hosts in the host firewall "
              "(iptables/nftables) and re-run."
        )


def apply_security(runner: Runner, node: str, security_files: dict, dns_admin_files: Path):
    """Push the security config to *node* and run securityadmin.sh there."""
    log.info("=== applying security config via %s ===", node)
    changed = False
    for relpath, content in security_files.items():
        changed |= runner.push(node, content, f"{OS_SECURITY_DIR}/{relpath}",
                               mode="0640")
    runner.ssh(node, f"sudo chown -R opensearch:opensearch {OS_SECURITY_DIR}")

    # Admin cert for securityadmin.
    for fname in ("admin.pem", "admin.key", "root-ca.pem"):
        content = (dns_admin_files / fname).read_text() if not runner.dry_run else ""
        changed |= runner.push(node, content, f"{OS_CONF_DIR}/certs/{fname}",
                               mode="0600")
    # Chown the whole certs dir (root owns files just pushed via sudo install).
    # Do NOT use a shell glob like admin.* here: it is expanded by the
    # unprivileged ssh login shell, which cannot list the mode-0750
    # /etc/opensearch dir, so the glob silently fails to match.
    runner.ssh(node, f"sudo chown -R opensearch:opensearch {OS_CONF_DIR}/certs")

    # Idempotency: securityadmin overwrites the whole security index, so only
    # skip it when the on-disk config is unchanged AND the plugin reports the
    # index as initialized (a prior run may have pushed files then died before
    # applying them). The health endpoint is unauthenticated by design.
    if not changed and not runner.dry_run:
        health = runner.ssh(
            node,
            f"curl -sk https://localhost:{HTTP_PORT}/_plugins/_security/health",
            check=False, capture=True)
        if '"status":"UP"' in (health.stdout or ""):
            log.info("security config unchanged and index initialized; "
                     "skipping securityadmin")
            return

    # Wait for the node to accept connections, then apply.
    # NOTE: OpenSearch 3.x securityadmin drives the security index over the REST
    # API (HTTP port), not the legacy Netty transport port. Pointing -p at 9300
    # makes the HTTP/2 client speak HTTP to the binary transport listener; the
    # TLS handshake succeeds but the node then closes the socket
    # ("ConnectionClosedException: Connection is closed"). Use the HTTP port.
    securityadmin = (
        "sudo -u opensearch JAVA_HOME=/usr/share/opensearch/jdk "
        "/usr/share/opensearch/plugins/opensearch-security/tools/securityadmin.sh "
        f"-cd {OS_SECURITY_DIR} "
        f"-cacert {OS_CONF_DIR}/certs/root-ca.pem "
        f"-cert {OS_CONF_DIR}/certs/admin.pem "
        f"-key {OS_CONF_DIR}/certs/admin.key "
        f"-h {node} -p {HTTP_PORT} -icl -nhnv"
    )
    # Wait for the http listener, then retry securityadmin until a cluster
    # manager is elected (quorum can lag the listener). The trailing test makes
    # the ssh call fail loudly if it never succeeds.
    runner.ssh(node,
               "echo 'waiting for OpenSearch http ...'; "
               "for i in $(seq 1 60); do "
               f"  curl -sk -o /dev/null https://localhost:{HTTP_PORT} && break; "
               "  sleep 5; done; "
               "ok=0; "
               "for i in $(seq 1 12); do "
               f"  if {securityadmin}; then ok=1; break; fi; "
               "  echo \"  securityadmin failed, retrying ($i/12) ...\"; sleep 10; "
               "done; "
               "[ \"$ok\" = 1 ]")


def install_dashboard(runner: Runner, host: str, server_name: str,
                      opensearch_nodes: list[str], kibana_pw: str,
                      cookie_password: str, cert_path: str, key_path: str,
                      cert_src: Path | None, key_src: Path | None, deb: Path):
    log.info("=== Dashboards node %s ===", host)
    changed = install_local_deb(runner, host, deb)
    changed |= runner.push(host,
                           render_dashboards_yml(opensearch_nodes,
                                                 kibana_pw, cookie_password),
                           f"{DASH_CONF_DIR}/opensearch_dashboards.yml")
    if changed or not runner.service_active(host, "opensearch-dashboards"):
        runner.ssh(host, "sudo systemctl daemon-reload && "
                         "sudo systemctl enable opensearch-dashboards && "
                         "sudo systemctl restart opensearch-dashboards")
    else:
        log.info("opensearch-dashboards on %s unchanged and active; "
                 "not restarting", host)
    install_nginx_proxy(runner, host, server_name, cert_path, key_path,
                        cert_src, key_src)


def install_nginx_proxy(runner: Runner, host: str, server_name: str,
                        cert_path: str, key_path: str,
                        cert_src: Path | None, key_src: Path | None):
    """Install nginx as a TLS-terminating reverse proxy for Dashboards.

    If *cert_src*/*key_src* are given, the local cert/key are uploaded to
    *cert_path*/*key_path*; otherwise they are expected to already exist on the
    host (e.g. placed by the external DNS-challenge script). If neither is
    present we skip enabling the proxy rather than leaving nginx in a restart
    loop.
    """
    log.info("--- nginx proxy on %s ---", host)
    changed = False
    if cert_src and key_src:
        changed |= runner.push(host, cert_src.read_text(), cert_path, mode="0644")
        changed |= runner.push(host, key_src.read_text(), key_path, mode="0600")
    elif not runner.dry_run:
        check = runner.ssh(host, f"test -f {shlex.quote(cert_path)} && "
                                 f"test -f {shlex.quote(key_path)}", check=False)
        if check.returncode != 0:
            log.error("cert %s / key %s not found on %s -- upload them via "
                      "tls.dashboard_cert_src/key_src or run your cert script "
                      "first; skipping nginx setup for this host",
                      cert_path, key_path, host)
            return

    runner.ssh(host, "dpkg-query -W nginx >/dev/null 2>&1 || "
                     "sudo apt-get install -y nginx")
    changed |= runner.push(host,
                           render_nginx_conf(server_name, cert_path, key_path),
                           "/etc/nginx/sites-available/opensearch-dashboards.conf")
    if changed or not runner.service_active(host, "nginx"):
        runner.ssh(host,
                   "sudo ln -sf /etc/nginx/sites-available/opensearch-dashboards.conf "
                   "/etc/nginx/sites-enabled/opensearch-dashboards.conf && "
                   "sudo rm -f /etc/nginx/sites-enabled/default && "
                   "sudo nginx -t && "
                   "sudo systemctl enable nginx && "
                   "sudo systemctl restart nginx")
    else:
        log.info("nginx on %s unchanged and active; not restarting", host)


def install_keepalived(runner: Runner, host: str, priority: int,
                       ha: dict, auth_pass: str):
    """Install + configure keepalived so the dashboards VIP fails over."""
    log.info("--- keepalived on %s (prio %d) ---", host, priority)
    runner.ssh(host, "dpkg-query -W keepalived >/dev/null 2>&1 || "
                     "sudo apt-get install -y keepalived")
    changed = runner.push(host, NGINX_CHECK_SCRIPT,
                          "/etc/keepalived/check_nginx.sh", mode="0755")
    conf = render_keepalived_conf(priority, ha["interface"],
                                  int(ha["vrrp_router_id"]), ha["vip"],
                                  int(ha.get("cidr", 32)), auth_pass)
    changed |= runner.push(host, conf, "/etc/keepalived/keepalived.conf")
    if changed or not runner.service_active(host, "keepalived"):
        runner.ssh(host, "sudo systemctl enable keepalived && "
                         "sudo systemctl restart keepalived")
    else:
        log.info("keepalived on %s unchanged and active; not restarting", host)


# --------------------------------------------------------------------------- #
# Let's Encrypt (HTTP-01) certificates for the dashboards nginx front end
# --------------------------------------------------------------------------- #
def vip_holder(runner: Runner, dashboards: list[str], vip: str) -> str | None:
    """Return the dashboard node currently holding *vip*, or None if unassigned."""
    if runner.dry_run:
        return None
    for host in dashboards:
        r = runner.ssh(host, f"ip -o addr show | grep -qw {shlex.quote(vip)}",
                       check=False)
        if r.returncode == 0:
            return host
    return None


def certbot_issue(runner: Runner, host: str, domains: list[str], email: str,
                  server_name: str, cert_path: str, key_path: str,
                  *, staging: bool) -> None:
    """Obtain or renew a Let's Encrypt cert for *domains* on *host* via HTTP-01.

    Prefers the webroot challenge when nginx is already serving, so nginx (and
    with it the keepalived VIP, whose health check tracks nginx) stays up during
    the challenge. Falls back to a standalone server on the first run, before
    nginx exists. --keep-until-expiring makes re-runs cheap: certbot is a no-op
    until the certificate is within 30 days of expiry.
    """
    log.info("--- certbot %s on %s ---", ",".join(domains), host)
    runner.ssh(host, "dpkg-query -W certbot >/dev/null 2>&1 || "
                     "(sudo apt-get update && sudo apt-get install -y certbot)")
    runner.ssh(host, f"sudo mkdir -p {LE_WEBROOT}")
    dflags = " ".join(f"-d {shlex.quote(d)}" for d in domains)
    staging_flag = " --staging" if staging else ""
    if runner.service_active(host, "nginx"):
        # nginx is up: ensure its :80 vhost serves the ACME webroot (a first
        # deployment may still have an older config without it), then use the
        # webroot challenge so nginx and the VIP do not move mid-challenge.
        runner.push(host, render_nginx_conf(server_name, cert_path, key_path),
                    "/etc/nginx/sites-available/opensearch-dashboards.conf")
        runner.ssh(host, "sudo nginx -t && sudo systemctl reload nginx")
        method = f"--webroot -w {LE_WEBROOT}"
    else:
        method = "--standalone --http-01-port 80"
    runner.ssh(host,
               f"sudo certbot certonly {method} --non-interactive --agree-tos "
               f"--email {shlex.quote(email)} --keep-until-expiring "
               f"--preferred-challenges http {dflags}{staging_flag}")


def read_remote(runner: Runner, host: str, path: str) -> str:
    """Read a root-owned remote file's contents (empty string under --dry-run)."""
    if runner.dry_run:
        return ""
    return runner.ssh(host, f"sudo cat {shlex.quote(path)}", capture=True).stdout


def install_le_deploy_hook(runner: Runner, host: str, lineage: str,
                           cert_path: str, key_path: str) -> None:
    """Copy renewed LE certs into the nginx path and reload nginx on renewal.

    certbot's own systemd timer renews unattended; this deploy hook keeps the
    nginx-read copy (and the live service) in sync without a script re-run. Peer
    nodes behind the VIP are refreshed on the next setup_cluster.py run.
    """
    hook = (f"#!/bin/sh\n"
            f"# Installed by setup_cluster.py: sync renewed LE cert into nginx.\n"
            f"cp /etc/letsencrypt/live/{lineage}/fullchain.pem {cert_path}\n"
            f"cp /etc/letsencrypt/live/{lineage}/privkey.pem {key_path}\n"
            f"chmod 0644 {cert_path}\n"
            f"chmod 0600 {key_path}\n"
            f"systemctl reload nginx 2>/dev/null || true\n")
    runner.push(host, hook,
                "/etc/letsencrypt/renewal-hooks/deploy/opensearch-dashboards.sh",
                mode="0755")


def setup_letsencrypt(runner: Runner, dashboards: list[str], ha_enabled: bool,
                      service_name: str | None, ha: dict, email: str,
                      cert_template: str, key_template: str,
                      *, staging: bool) -> None:
    """Issue LE certs (HTTP-01) and place them where nginx reads them.

    HA: the public name resolves to the keepalived VIP, so LE can only validate
    against whichever node currently holds it. Issue there and copy the cert to
    every node. On the very first run no node holds the VIP yet, so it is bound
    to the primary just for the challenge (keepalived takes ownership later).

    Non-HA: each node gets a cert for its own hostname, issued locally.
    """
    log.info("=== obtaining Let's Encrypt certificates (HTTP-01) ===")
    if ha_enabled:
        vip, iface = ha["vip"], ha["interface"]
        cidr = int(ha.get("cidr", 32))
        cert_path = cert_template.format(host=service_name)
        key_path = key_template.format(host=service_name)
        holder = vip_holder(runner, dashboards, vip)
        temp_vip = holder is None and not runner.dry_run
        if holder is None:
            holder = dashboards[0]
            if temp_vip:
                log.info("VIP %s not assigned yet; temporarily binding it to %s "
                         "for the ACME challenge", vip, holder)
                runner.ssh(holder,
                           f"sudo ip addr add {vip}/{cidr} dev {shlex.quote(iface)}",
                           check=False)
        try:
            certbot_issue(runner, holder, [service_name], email, service_name,
                          cert_path, key_path, staging=staging)
            cert = read_remote(runner, holder,
                               f"/etc/letsencrypt/live/{service_name}/fullchain.pem")
            key = read_remote(runner, holder,
                              f"/etc/letsencrypt/live/{service_name}/privkey.pem")
        finally:
            if temp_vip:
                runner.ssh(holder,
                           f"sudo ip addr del {vip}/{cidr} dev {shlex.quote(iface)}",
                           check=False)
        install_le_deploy_hook(runner, holder, service_name, cert_path, key_path)
        for host in dashboards:
            runner.push(host, cert, cert_path, mode="0644")
            runner.push(host, key, key_path, mode="0600")
    else:
        for host in dashboards:
            cert_path = cert_template.format(host=host)
            key_path = key_template.format(host=host)
            certbot_issue(runner, host, [host], email, host,
                          cert_path, key_path, staging=staging)
            cert = read_remote(runner, host,
                               f"/etc/letsencrypt/live/{host}/fullchain.pem")
            key = read_remote(runner, host,
                              f"/etc/letsencrypt/live/{host}/privkey.pem")
            runner.push(host, cert, cert_path, mode="0644")
            runner.push(host, key, key_path, mode="0600")
            install_le_deploy_hook(runner, host, host, cert_path, key_path)


# --------------------------------------------------------------------------- #
# Main
# --------------------------------------------------------------------------- #
def parse_args() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description=__doc__,
        formatter_class=argparse.ArgumentDefaultsHelpFormatter)
    parser.add_argument("-c", "--config", type=Path, default=Path("config.yaml"),
                        help="Cluster topology YAML")
    parser.add_argument("--ldap-snippet", type=Path, default=Path("ldap_snippet.yaml"),
                        help="LDAP authc snippet YAML")
    parser.add_argument('-p',"--ldap-password-file", type=Path, default=None,
                        metavar="FILE",
                        help="Read the svc-opensearch bind password from FILE "
                             "(first line, stripped) instead of prompting. "
                             "Useful for non-interactive runs.")
    parser.add_argument("--workdir", type=Path, default=Path("opensearch-pki"),
                        help="Local directory for generated TLS material")
    parser.add_argument("--cert-template", default=None,
                        help="Override config tls.dashboard_cert: path on each "
                             "dashboard host to the nginx TLS cert ({host} is "
                             "substituted)")
    parser.add_argument("--key-template", default=None,
                        help="Override config tls.dashboard_key: path on each "
                             "dashboard host to the nginx TLS key ({host} is "
                             "substituted)")
    parser.add_argument("--dashboards-only", action="store_true",
                        help="Only set up the Dashboards nodes (dashboards, "
                             "nginx proxy, keepalived); skip OpenSearch node "
                             "install and security config. Requires the "
                             "workdir secrets.yaml from the run that set up "
                             "the cluster, so kibanaserver credentials match.")
    parser.add_argument("-n", "--dry-run", action="store_true",
                        help="Print the actions instead of executing them")
    parser.add_argument("-y", "--yes", action="store_true",
                        help="Skip the confirmation prompt")
    parser.add_argument("-l", "--loglevel", default="INFO",
                        help="Python logging level")
    return parser.parse_args()


def main():
    args = parse_args()
    logging.basicConfig(level=getattr(logging, args.loglevel.upper()),
                        format="%(levelname)s %(message)s")

    cfg = load_config(args.config, args.ldap_snippet)
    nodes = cfg["servers"]
    dashboards = cfg["dashboards"]
    ssh = cfg["ssh"]
    key = Path(ssh["key"]).expanduser()
    if not key.exists():
        sys.exit(f"SSH key not found: {key}")

    # Resolve TLS cert paths: CLI flag overrides config tls.*, which in turn
    # overrides the Let's Encrypt default layout.
    tls = cfg.get("tls") or {}
    cert_template = (args.cert_template or tls.get("dashboard_cert")
                     or "/etc/letsencrypt/live/{host}/fullchain.pem")
    key_template = (args.key_template or tls.get("dashboard_key")
                    or "/etc/letsencrypt/live/{host}/privkey.pem")

    # Optional local cert/key to upload to the dashboard hosts.
    cert_src = Path(tls["dashboard_cert_src"]) if tls.get("dashboard_cert_src") else None
    key_src = Path(tls["dashboard_key_src"]) if tls.get("dashboard_key_src") else None
    if bool(cert_src) != bool(key_src):
        sys.exit("config: set both tls.dashboard_cert_src and dashboard_key_src, or neither")
    for label, p in (("dashboard_cert_src", cert_src), ("dashboard_key_src", key_src)):
        if p and not p.exists():
            sys.exit(f"config tls.{label}: file not found: {p}")

    # Optional Let's Encrypt (HTTP-01) issuance for the public dashboards cert.
    le = tls.get("letsencrypt") or {}
    le_email = le.get("email")
    le_staging = bool(le.get("staging", False))
    if le_email and cert_src:
        sys.exit("config: tls.letsencrypt and tls.dashboard_cert_src are mutually "
                 "exclusive (Let's Encrypt already provides the cert)")

    # Locally staged Debian packages (installed instead of an apt download).
    opensearch_deb = Path(cfg["install"]["opensearch"])
    dashboard_deb = Path(cfg["install"]["dashboard"])

    # HA: with keepalived, all dashboard nodes share one service name (the VIP)
    # and one cert; without it, each node serves under its own hostname.
    ha = cfg.get("dashboards_ha") or {}
    ha_enabled = ha.get("method") == "keepalived"
    if ha_enabled:
        for k in ("service_name", "vip", "interface", "vrrp_router_id"):
            if not ha.get(k):
                sys.exit(f"config: dashboards_ha.{k} is required for keepalived")
        service_name = ha["service_name"]
    else:
        service_name = None  # per-host name used instead

    # Dashboards-only mode reuses the cluster's existing credentials; without
    # the persisted secrets the freshly generated kibanaserver password could
    # never match the security index (which this mode does not touch).
    if args.dashboards_only and not args.dry_run \
            and not (args.workdir / "secrets.yaml").exists():
        sys.exit(f"--dashboards-only requires {args.workdir}/secrets.yaml "
                 "from the run that set up the cluster")

    # 1. Fetch the FreeIPA CA and validate the bind password BEFORE touching
    #    any host. (Dashboards-only runs never render the LDAP security
    #    config, so neither is needed.)
    bind_password = None
    ipa_ca = None
    if not args.dashboards_only:
        args.workdir.mkdir(parents=True, exist_ok=True)
        ipa_ca = fetch_ipa_ca(cfg["ipa"]["servers"], args.workdir / "ipa-ca.pem")
        bind_password = prompt_and_validate_password(cfg, ipa_ca,
                                                     args.ldap_password_file)

    print(f"\nAbout to configure:")
    if args.dashboards_only:
        print("  MODE             : dashboards only (cluster untouched)")
    else:
        print(f"  OpenSearch nodes : {', '.join(nodes)}")
    print(f"  Dashboards nodes : {', '.join(dashboards)}")
    print(f"  SSH as           : {ssh['account']} (key {key})")
    if not args.dashboards_only:
        print(f"  FreeIPA servers  : {', '.join(cfg['ipa']['servers'])} "
              f"(CA fetched -> {ipa_ca})")
        print(f"  LDAP bind DN     : {BIND_DN} (validated)")
    print(f"  Dashboards proxy : nginx TLS at {cert_template}")
    if not args.dashboards_only:
        print(f"  OpenSearch pkg   : {opensearch_deb}")
    print(f"  Dashboards pkg   : {dashboard_deb}")
    if le_email:
        env = " (staging)" if le_staging else ""
        print(f"  Dashboards cert  : Let's Encrypt HTTP-01 as {le_email}{env}")
    elif cert_src:
        print(f"  Dashboards cert  : uploading {cert_src} (+ key) to each node")
    if ha_enabled:
        print(f"  Dashboards HA    : keepalived VIP {ha['vip']} "
              f"({ha['interface']}) -> {service_name}")
    if args.dry_run:
        print("  MODE             : DRY RUN (no changes will be made)")
    if not args.yes and not args.dry_run:
        if input("\nProceed? [y/N] ").strip().lower() != "y":
            sys.exit("Aborted.")

    runner = Runner(ssh["account"], key, args.dry_run)

    # 2. Load-or-generate cluster-wide secrets and TLS material (both are
    #    persisted in the workdir so re-runs don't rotate anything).
    cluster_secrets = load_or_create_secrets(args.workdir, args.dry_run)
    admin_pw = cluster_secrets["admin_pw"]
    kibana_pw = cluster_secrets["kibana_pw"]
    cookie_password = cluster_secrets["cookie_password"]
    vrrp_auth = cluster_secrets["vrrp_auth"]

    if not args.dashboards_only:
        dns = generate_pki(runner, nodes, args.workdir)

        # 3. Install + configure every OpenSearch node.
        for node in nodes:
            install_opensearch_node(runner, node, nodes, dns, admin_pw,
                                    args.workdir, opensearch_deb)
        # Fail fast if a host firewall blocks the transport port between nodes;
        # the cluster can never bootstrap in that state.
        check_connectivity(runner, nodes, nodes, TRANSPORT_PORT,
                           "cluster transport")

        # 4. Apply the security configuration (internal users + LDAP) once.
        #    The FreeIPA CA must be on every node: whichever node receives a
        #    request runs the LDAP bind itself.
        ldap_ca_remote = f"{OS_CONF_DIR}/certs/ipa-ca.pem"
        for node in nodes:
            runner.push(node, ipa_ca.read_text(), ldap_ca_remote)
        security_files = {
            "config.yml": render_security_config(cfg, bind_password,
                                                 ldap_ca_remote),
            "internal_users.yml": render_internal_users(
                cluster_secrets["admin_hash"], cluster_secrets["kibana_hash"]),
            "roles_mapping.yml": render_roles_mapping(),
        }
        apply_security(runner, nodes[0], security_files, args.workdir)

    # 5. Install + configure Dashboards nodes, each behind an nginx TLS proxy.
    #    Under keepalived they share the service name / cert and join the VIP.
    check_connectivity(runner, dashboards, nodes, HTTP_PORT,
                       "dashboards -> opensearch REST")
    # Obtain/renew the public TLS cert before nginx needs it. LE certs land at
    # the same cert_template/key_template paths nginx reads below.
    if le_email:
        setup_letsencrypt(runner, dashboards, ha_enabled, service_name, ha,
                          le_email, cert_template, key_template, staging=le_staging)
    for index, host in enumerate(dashboards):
        server_name = service_name if ha_enabled else host
        cert_path = cert_template.format(host=server_name)
        key_path = key_template.format(host=server_name)
        install_dashboard(runner, host, server_name, nodes, kibana_pw,
                          cookie_password, cert_path, key_path,
                          cert_src, key_src, dashboard_deb)
        if ha_enabled:
            # All nodes start BACKUP (nopreempt); highest priority wins first.
            priority = 150 - index * 10
            install_keepalived(runner, host, priority, ha, vrrp_auth)

    # 6. Report the generated credentials.
    creds = args.workdir / "credentials.txt"
    body = (f"admin password:        {admin_pw}\n"
            f"kibanaserver password: {kibana_pw}\n")
    if not args.dry_run:
        creds.write_text(body)
        creds.chmod(0o600)
    print("\nDone. Generated internal-user credentials:")
    print(body)
    print(f"(also written to {creds})")
    if ha_enabled:
        print(f"  Dashboards (HA): https://{service_name}/  "
              f"(VIP {ha['vip']} on {ha['interface']})")
    else:
        for host in dashboards:
            print(f"  Dashboards: https://{host}/")
    print("LDAP users can now sign in to Dashboards with their FreeIPA uid.")


if __name__ == "__main__":
    main()
