from pqc_toolkit.code_scanner import scan_source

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
