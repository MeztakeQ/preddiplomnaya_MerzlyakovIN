"""Локальный TLS: фиксированные пути, закрытый ключ остаётся на сервере."""
import ipaddress
import json
import os
from datetime import datetime, timedelta, timezone
from pathlib import Path
from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.x509.oid import NameOID, ExtendedKeyUsageOID
from django.conf import settings


def loopback_request(request):
    host = request.get_host().split(":")[0] if not request.get_host().startswith("[") else request.get_host().split("]")[0] + "]"
    try:
        local_address = ipaddress.ip_address(request.META.get("REMOTE_ADDR", "")).is_loopback
    except ValueError:
        local_address = False
    return host in ("localhost", "127.0.0.1", "[::1]") and local_address


def can_manage(request):
    return settings.ALLOW_LOCAL_TLS_SETUP and loopback_request(request)


def paths():
    directory = Path(settings.LOCAL_TLS_DIR)
    return directory / "localhost.pem", directory / "localhost-key.pem"


def certificate_info():
    cert_path, key_path = paths()
    result = {"exists": cert_path.exists(), "valid": False, "error": "", "preferred": False, "port": 8443}
    try:
        config = json.loads(Path(settings.LOCAL_TLS_CONFIG).read_text(encoding="utf-8"))
        result["preferred"] = config.get("enabled") is True
        port = config.get("port", 8443)
        if type(port) is int and 1024 <= port <= 65535:
            result["port"] = port
    except FileNotFoundError:
        pass
    except (ValueError, OSError):
        result["error"] = "Не удалось прочитать локальные настройки HTTPS."
    if cert_path.exists():
        try:
            cert = x509.load_pem_x509_certificate(cert_path.read_bytes())
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
            encode = lambda public: public.public_bytes(serialization.Encoding.DER, serialization.PublicFormat.SubjectPublicKeyInfo)
            match = encode(key.public_key()) == encode(cert.public_key())
            san = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName).value
            names = san.get_values_for_type(x509.DNSName)
            addresses = san.get_values_for_type(x509.IPAddress)
            now = datetime.now(timezone.utc)
            result.update(expires=cert.not_valid_after_utc, days=(cert.not_valid_after_utc-now).days,
                fingerprint=cert.fingerprint(hashes.SHA256()).hex().upper(),
                valid=match and cert.not_valid_before_utc <= now < cert.not_valid_after_utc
                      and "localhost" in names and ipaddress.ip_address("127.0.0.1") in addresses)
            if not result["valid"]:
                result["error"] = "Сертификат истёк, не подходит для localhost или не соответствует ключу."
        except (ValueError, OSError, x509.ExtensionNotFound, TypeError):
            result["error"] = "Не удалось проверить сертификат и его закрытый ключ."
    return result


def atomic_write(path, content, private=False):
    temporary = path.with_name(path.name + ".new")
    # O_EXCL не позволяет перезаписать заранее подготовленную постороннюю ссылку.
    created = False
    try:
        with open(temporary, "xb", opener=lambda name, flags: os.open(name, flags, 0o600 if private else 0o644)) as stream:
            created = True
            stream.write(content)
        os.replace(temporary, path)
    finally:
        if created and temporary.exists():
            temporary.unlink()


def prepare_local_https(port=8443, renew=False):
    if not 1024 <= port <= 65535:
        raise ValueError("Выберите порт от 1024 до 65535.")
    cert_path, key_path = paths()
    cert_path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = certificate_info()
    if info["exists"] and not info["valid"] and not renew:
        raise ValueError("Сертификат требует обновления. Выберите обновление сертификата явно.")
    if not info["exists"] or renew:
        # При продлении сохраняем ключ: незавершённая запись сертификата не портит предыдущую пару.
        if key_path.exists():
            key = serialization.load_pem_private_key(key_path.read_bytes(), password=None)
        else:
            key = ec.generate_private_key(ec.SECP256R1())
            atomic_write(key_path, key.private_bytes(serialization.Encoding.PEM,
                serialization.PrivateFormat.PKCS8, serialization.NoEncryption()), private=True)
        subject = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "localhost")])
        now = datetime.now(timezone.utc)
        cert = (x509.CertificateBuilder().subject_name(subject).issuer_name(subject).public_key(key.public_key())
                .serial_number(x509.random_serial_number()).not_valid_before(now-timedelta(minutes=5))
                .not_valid_after(now+timedelta(days=90))
                .add_extension(x509.BasicConstraints(ca=False, path_length=None), critical=True)
                .add_extension(x509.ExtendedKeyUsage([ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
                .add_extension(x509.SubjectAlternativeName([x509.DNSName("localhost"),
                    x509.IPAddress(ipaddress.ip_address("127.0.0.1")),
                    x509.IPAddress(ipaddress.ip_address("::1"))]), critical=False)
                .sign(key, hashes.SHA256()))
        atomic_write(cert_path, cert.public_bytes(serialization.Encoding.PEM))
    # DER-файл открывается штатным мастером сертификатов Windows и подходит для certutil -hashfile.
    public = x509.load_pem_x509_certificate(cert_path.read_bytes()).public_bytes(serialization.Encoding.DER)
    atomic_write(cert_path.with_suffix(".cer"), public)
    atomic_write(Path(settings.LOCAL_TLS_CONFIG), json.dumps({"enabled": True, "port": port}).encode())
    return certificate_info()
