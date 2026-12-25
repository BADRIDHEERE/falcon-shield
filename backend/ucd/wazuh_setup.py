"""Prepares the built-in Wazuh server: its certificates, and one limited account per UCD
service. Both steps can run at every start; they change only what is missing or old."""

import ipaddress
import os
import pathlib
import sys
import time
from datetime import UTC, datetime, timedelta

import httpx
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import ExtendedKeyUsageOID, NameOID

WAZUH_GROUP = 101  # wazuh-manager in the official image

# account: (what it may do, and to what)
ACCOUNTS = {
    "ucd-enroll": [(["enrollment_token:create", "enrollment_token:delete"], "*:*:*")],
    "ucd-collect": [(["agent:read", "agent:delete"], "agent:id:*")],
}


def _name(text: str) -> x509.Name:
    return x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, text)])


def _write(path: pathlib.Path, data: bytes, mode: int, group: int = 0) -> None:
    new = path.with_suffix(".new")
    new.unlink(missing_ok=True)
    with os.fdopen(os.open(new, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "wb") as f:
        f.write(data)
    os.chown(new, 0, group)
    new.chmod(mode)
    new.replace(path)


def _pem(key: ec.EllipticCurvePrivateKey) -> bytes:
    return key.private_bytes(
        serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8, serialization.NoEncryption()
    )


def _key_usage(ca: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not ca, key_cert_sign=ca, crl_sign=ca, content_commitment=False, key_encipherment=False,
        data_encipherment=False, key_agreement=False, encipher_only=False, decipher_only=False,
    )  # fmt: skip


def certificates(address: str, folder: pathlib.Path) -> None:
    """Devices trust the CA made here, so its key stays in `private`, away from Wazuh itself."""
    private, public, own, server = (folder / name for name in ("private", "public", "own", "server"))
    now = datetime.now(UTC)
    ca_file = public / "root-ca.pem"
    if not (private / "root-ca-key.pem").exists():
        key = ec.generate_private_key(ec.SECP256R1())
        ca = (
            x509.CertificateBuilder()
            .subject_name(_name("UCD device CA")).issuer_name(_name("UCD device CA"))
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=3650))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(_key_usage(ca=True), critical=True)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .sign(key, hashes.SHA256())
        )  # fmt: skip
        _write(ca_file, ca.public_bytes(serialization.Encoding.PEM), 0o644)
        _write(private / "root-ca-key.pem", _pem(key), 0o600)
        print("created the device CA")
    ca = x509.load_pem_x509_certificate(ca_file.read_bytes())
    ca_key = serialization.load_pem_private_key((private / "root-ca-key.pem").read_bytes(), None)

    names: list[x509.GeneralName] = []
    for host in dict.fromkeys(["wazuh", "localhost", "127.0.0.1", address]):
        try:
            names.append(x509.IPAddress(ipaddress.ip_address(host)))
        except ValueError:
            names.append(x509.DNSName(host))
    for service in ("remoted", "apid"):  # remoted talks to the devices, apid to UCD
        file = server / f"{service}.pem"
        if file.exists():
            old = x509.load_pem_x509_certificate(file.read_bytes())
            same = list(old.extensions.get_extension_for_class(x509.SubjectAlternativeName).value) == names
            if same and old.not_valid_after_utc > now + timedelta(days=30) and old.issuer == ca.subject:
                continue
        key = ec.generate_private_key(ec.SECP256R1())
        cert = (
            x509.CertificateBuilder()
            .subject_name(_name("UCD Wazuh server")).issuer_name(ca.subject)
            .public_key(key.public_key()).serial_number(x509.random_serial_number())
            .not_valid_before(now - timedelta(hours=1)).not_valid_after(now + timedelta(days=397))
            .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
            .add_extension(_key_usage(ca=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectAlternativeName(names), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_public_key(ca_key.public_key()), critical=False)
            .sign(ca_key, hashes.SHA256())
        )  # fmt: skip
        _write(server / f"{service}-key.pem", _pem(key), 0o640, WAZUH_GROUP)
        _write(file, cert.public_bytes(serialization.Encoding.PEM), 0o640, WAZUH_GROUP)
        print(f"created a certificate for {service}: {address}")
    _write(own / "root-ca.pem", ca_file.read_bytes(), 0o600)
    # indexer-ca: Wazuh wants the file even while no OpenSearch is connected.
    for name in ("root-ca.pem", "indexer-ca.pem"):
        _write(server / name, ca_file.read_bytes(), 0o640, WAZUH_GROUP)
    os.chown(server, 0, WAZUH_GROUP)
    server.chmod(0o750)


def accounts(url: str, ca: str, admin_password: str, passwords: dict[str, str]) -> None:
    import ssl

    with httpx.Client(base_url=url, verify=ssl.create_default_context(cafile=ca), timeout=15, trust_env=False) as c:

        def sign_in(user: str, password: str) -> httpx.Response:
            return c.post("/security/user/authenticate", params={"raw": "true"}, auth=(user, password))

        deadline = time.monotonic() + 120
        while True:
            try:
                r = sign_in("wazuh", admin_password)
                if r.status_code == 200:
                    break
                problem = f"HTTP {r.status_code}"
            except httpx.HTTPError as e:
                problem = type(e).__name__
            if time.monotonic() > deadline:
                sys.exit(f"Wazuh did not accept the administrator: {problem}")
            time.sleep(2)
        c.headers["Authorization"] = f"Bearer {r.text}"

        def call(method: str, path: str, **kwargs) -> list[dict]:
            r = c.request(method, path, **kwargs)
            body = r.json()
            if r.status_code != 200 or body.get("error") != 0:
                sys.exit(f"{method} {path}: HTTP {r.status_code} {body.get('detail') or body.get('message')}")
            return body["data"]["affected_items"]

        def find(path: str, key: str, name: str) -> dict | None:
            return next((x for x in call("GET", path, params={"limit": 500}) if x[key] == name), None)

        for user, rights in ACCOUNTS.items():
            role = find("/security/roles", "name", user) or call("POST", "/security/roles", json={"name": user})[0]
            wanted = []
            for n, (actions, resource) in enumerate(rights):
                name = f"{user}-{n}"
                policy = {"actions": actions, "resources": [resource], "effect": "allow"}
                old = find("/security/policies", "name", name)
                if old is None:
                    old = call("POST", "/security/policies", json={"name": name, "policy": policy})[0]
                elif old["policy"] != policy:
                    call("PUT", f"/security/policies/{old['id']}", json={"policy": policy})
                wanted.append(old["id"])
            missing = [str(p) for p in wanted if p not in role["policies"]]
            if missing:
                call("POST", f"/security/roles/{role['id']}/policies", params={"policy_ids": ",".join(missing)})
            account = find("/security/users", "username", user)
            if account is None:
                body = {"username": user, "password": passwords[user]}
                account = call("POST", "/security/users", json=body)[0]
            elif sign_in(user, passwords[user]).status_code != 200:
                call("PUT", f"/security/users/{account['id']}", json={"password": passwords[user]})
            if role["id"] not in account["roles"]:
                call("POST", f"/security/users/{account['id']}/roles", params={"role_ids": role["id"]})
    print("Wazuh accounts are up to date")
