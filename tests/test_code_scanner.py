import pytest

from pqc_toolkit.code_scanner import scan_source
from pqc_toolkit.models import Usage

IMPORT = "from cryptography.hazmat.primitives.asymmetric import rsa\n"


def test_detects_rsa_key_generation():
    findings = scan_source(IMPORT + "rsa.generate_private_key()\n", "app.py")
    assert len(findings) == 1
    assert findings[0].algorithm == "RSA"
    assert findings[0].location.line == 2


def test_ignores_comments():
    assert scan_source(IMPORT + "# rsa.generate_private_key()\n", "app.py") == []


def test_ignores_other_libraries():
    assert scan_source("import rsa\nrsa.generate_private_key()\n", "app.py") == []


@pytest.mark.parametrize(
    ("module", "call", "algorithm", "usage"),
    [
        ("ec", "ec.generate_private_key(curve)", "EC", Usage.UNKNOWN),
        ("x25519", "x25519.X25519PrivateKey.generate()", "X25519", Usage.KEY_ESTABLISHMENT),
        ("ed25519", "ed25519.Ed25519PrivateKey.generate()", "Ed25519", Usage.SIGNATURE),
        ("ec", "ec.derive_private_key(number, curve)", "EC", Usage.UNKNOWN),
        (
            "x25519",
            "x25519.X25519PrivateKey.from_private_bytes(data)",
            "X25519",
            Usage.KEY_ESTABLISHMENT,
        ),
        (
            "ed25519",
            "ed25519.Ed25519PrivateKey.from_private_bytes(data)",
            "Ed25519",
            Usage.SIGNATURE,
        ),
        ("dh", "dh.generate_parameters(generator=2, key_size=2048)", "DH", Usage.KEY_ESTABLISHMENT),
        ("ec", "key.sign(data, ec.ECDSA(algorithm))", "ECDSA", Usage.SIGNATURE),
        ("ec", "key.exchange(ec.ECDH(), peer_key)", "ECDH", Usage.KEY_ESTABLISHMENT),
        (
            "padding",
            "key.encrypt(data, padding.OAEP(mgf, algorithm, None))",
            "RSA",
            Usage.ENCRYPTION,
        ),
        ("padding", "key.sign(data, padding.PSS(mgf, 32), algorithm)", "RSA", Usage.SIGNATURE),
        ("padding", "key.sign(data, padding.PKCS1v15(), algorithm)", "RSA", Usage.UNKNOWN),
    ],
)
def test_detects_other_algorithms(module, call, algorithm, usage):
    source = f"from cryptography.hazmat.primitives.asymmetric import {module}\n{call}\n"
    findings = scan_source(source, "app.py")
    assert len(findings) == 1
    assert findings[0].algorithm == algorithm
    assert findings[0].usage is usage


def test_ignores_calls_without_a_name():
    assert scan_source("factory()()\n", "app.py") == []


@pytest.mark.parametrize(
    "source",
    [
        "from cryptography.hazmat.primitives.asymmetric import rsa as r\n"
        "r.generate_private_key()\n",
        "from cryptography.hazmat.primitives.asymmetric.rsa import generate_private_key\n"
        "generate_private_key()\n",
        "import cryptography.hazmat.primitives.asymmetric.rsa as r\nr.generate_private_key()\n",
        "import cryptography.hazmat.primitives.asymmetric.rsa\n"
        "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key()\n",
    ],
    ids=["from-alias", "function", "import-alias", "full-path"],
)
def test_detects_every_import_style(source):
    findings = scan_source(source, "app.py")
    assert len(findings) == 1
    assert findings[0].algorithm == "RSA"


def test_ignores_relative_imports():
    source = (
        "from .cryptography.hazmat.primitives.asymmetric import rsa\nrsa.generate_private_key()\n"
    )
    assert scan_source(source, "app.py") == []


@pytest.mark.parametrize(
    ("module", "call", "algorithm", "usage"),
    [
        ("serialization", "serialization.load_pem_private_key(data)", "Unknown", Usage.UNKNOWN),
        ("serialization", "serialization.load_pem_public_key(data)", "Unknown", Usage.UNKNOWN),
        ("hashes", "hashes.SHA1()", "SHA-1", Usage.HASH),
    ],
)
def test_detects_loaded_keys_and_hashes(module, call, algorithm, usage):
    source = f"from cryptography.hazmat.primitives import {module}\n{call}\n"
    findings = scan_source(source, "app.py")
    assert len(findings) == 1
    assert findings[0].algorithm == algorithm
    assert findings[0].usage is usage


def test_detects_hashlib():
    findings = scan_source("import hashlib\nhashlib.md5(data)\nhashlib.sha256(data)\n", "app.py")
    assert [finding.algorithm for finding in findings] == ["MD5"]
