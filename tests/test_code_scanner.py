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
