"""Local certificate authority for explicit HTTPS interception.

Interception stays off unless the configuration sets ``intercept: true``.
The generated CA is written only under the directory the operator chose.
This module does not install that CA into the system trust store.
"""

from __future__ import annotations

import datetime
import ipaddress
import os
import ssl
from pathlib import Path

from cryptography import x509
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from cryptography.x509.oid import NameOID


class LocalAuthority:
    """Create or load a CA and issue a certificate for one intercepted hostname."""

    def __init__(self, directory: Path) -> None:
        self.directory = directory
        self.directory.mkdir(parents=True, exist_ok=True)
        self.ca_key_path = directory / "ca.key"
        self.ca_cert_path = directory / "ca.pem"
        self._key = self._load_or_create()

    def _load_or_create(self) -> rsa.RSAPrivateKey:
        if self.ca_key_path.is_file() and self.ca_cert_path.is_file():
            loaded = serialization.load_pem_private_key(self.ca_key_path.read_bytes(), password=None)
            if not isinstance(loaded, rsa.RSAPrivateKey):
                raise TypeError("CA key must be an RSA private key")
            return loaded
        key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "Chaos Proxy Local CA")])
        now = datetime.datetime.now(datetime.UTC)
        subject_key = x509.SubjectKeyIdentifier.from_public_key(key.public_key())
        certificate = (
            x509.CertificateBuilder()
            .subject_name(name)
            .issuer_name(name)
            .public_key(key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=365))
            .add_extension(x509.BasicConstraints(ca=True, path_length=0), critical=True)
            .add_extension(_key_usage(signing=True), critical=True)
            .add_extension(subject_key, critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(subject_key), critical=False)
            .sign(key, hashes.SHA256())
        )
        key_bytes = key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption())
        self.ca_key_path.write_bytes(key_bytes)
        os.chmod(self.ca_key_path, 0o600)
        self.ca_cert_path.write_bytes(certificate.public_bytes(serialization.Encoding.PEM))
        return key

    @property
    def certificate_pem(self) -> bytes:
        return self.ca_cert_path.read_bytes()

    def issue_files(self, hostname: str) -> tuple[Path, Path]:
        """Write a leaf certificate and key for hostname. Return their paths."""
        leaf_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        now = datetime.datetime.now(datetime.UTC)
        issuer = x509.load_pem_x509_certificate(self.certificate_pem).subject
        subject_key = x509.SubjectKeyIdentifier.from_public_key(self._key.public_key())
        builder = (
            x509.CertificateBuilder()
            .subject_name(x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, hostname)]))
            .issuer_name(issuer)
            .public_key(leaf_key.public_key())
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=30))
            .add_extension(x509.SubjectAlternativeName([_alt_name(hostname)]), critical=False)
            .add_extension(_key_usage(signing=False), critical=True)
            .add_extension(x509.ExtendedKeyUsage([x509.ExtendedKeyUsageOID.SERVER_AUTH]), critical=False)
            .add_extension(x509.SubjectKeyIdentifier.from_public_key(leaf_key.public_key()), critical=False)
            .add_extension(x509.AuthorityKeyIdentifier.from_issuer_subject_key_identifier(subject_key), critical=False)
        )
        leaf = builder.sign(self._key, hashes.SHA256())
        cert_path = self.directory / f"{_safe(hostname)}.pem"
        key_path = self.directory / f"{_safe(hostname)}.key"
        cert_path.write_bytes(leaf.public_bytes(serialization.Encoding.PEM) + self.certificate_pem)
        key_path.write_bytes(leaf_key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.TraditionalOpenSSL, serialization.NoEncryption()))
        os.chmod(key_path, 0o600)
        return cert_path, key_path

    def server_context(self, hostname: str) -> ssl.SSLContext:
        """Return a server context whose certificate names this host and is signed by the CA."""
        cert_path, key_path = self.issue_files(hostname)
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        context.load_cert_chain(cert_path, key_path)
        return context


def _key_usage(*, signing: bool) -> x509.KeyUsage:
    return x509.KeyUsage(
        digital_signature=not signing,
        content_commitment=False,
        key_encipherment=not signing,
        data_encipherment=False,
        key_agreement=False,
        key_cert_sign=signing,
        crl_sign=signing,
        encipher_only=False,
        decipher_only=False,
    )


def _alt_name(hostname: str) -> x509.GeneralName:
    try:
        return x509.IPAddress(ipaddress.ip_address(hostname))
    except ValueError:
        return x509.DNSName(hostname)


def _safe(hostname: str) -> str:
    return "".join(character if character.isalnum() or character in {".", "-"} else "_" for character in hostname)
