"""Find uses of the library in Python code."""

import ast

from pqc_toolkit.models import CodeLocation, Finding, Usage
from pqc_toolkit.rules import assess

ASYMMETRIC = "cryptography.hazmat.primitives.asymmetric"

# Full name of each call -> (algorithm, usage)
KEY_GENERATION = {
    f"{ASYMMETRIC}.rsa.generate_private_key": ("RSA", Usage.UNKNOWN),
    f"{ASYMMETRIC}.ec.generate_private_key": ("EC", Usage.UNKNOWN),
    f"{ASYMMETRIC}.x25519.X25519PrivateKey.generate": ("X25519", Usage.KEY_ESTABLISHMENT),
    f"{ASYMMETRIC}.ed25519.Ed25519PrivateKey.generate": ("Ed25519", Usage.SIGNATURE),
    f"{ASYMMETRIC}.dh.generate_parameters": ("DH", Usage.KEY_ESTABLISHMENT),
    # The scheme chosen reveals what the key is used for
    f"{ASYMMETRIC}.ec.ECDSA": ("ECDSA", Usage.SIGNATURE),
    f"{ASYMMETRIC}.ec.ECDH": ("ECDH", Usage.KEY_ESTABLISHMENT),
    f"{ASYMMETRIC}.padding.OAEP": ("RSA", Usage.ENCRYPTION),
    f"{ASYMMETRIC}.padding.PSS": ("RSA", Usage.SIGNATURE),
    # PKCS1v15 is used both to encrypt and to sign
    f"{ASYMMETRIC}.padding.PKCS1v15": ("RSA", Usage.UNKNOWN),
}


def _full_name(node: ast.expr, imports: dict[str, str]) -> str | None:
    """Return the full name of what is being called, or None if it is unknown."""
    if isinstance(node, ast.Name):
        return imports.get(node.id)
    if isinstance(node, ast.Attribute):
        parent = _full_name(node.value, imports)
        if parent is not None:
            return f"{parent}.{node.attr}"
    return None


def scan_source(source: str, path: str) -> list[Finding]:
    tree = ast.parse(source)
    imports = {}
    findings = []

    # Saves in imports the meaning of each imported name
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom) and node.level == 0:
            for name in node.names:
                imports[name.asname or name.name] = f"{node.module}.{name.name}"
        elif isinstance(node, ast.Import):
            for name in node.names:
                if name.asname:
                    imports[name.asname] = name.name
                else:
                    root = name.name.split(".")[0]
                    imports[root] = root

    # Searches for vulnerable calls
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        full_name = _full_name(node.func, imports)
        if full_name in KEY_GENERATION:
            algorithm, usage = KEY_GENERATION[full_name]
            findings.append(
                Finding(
                    algorithm=algorithm,
                    usage=usage,
                    location=CodeLocation(path, node.lineno),
                    evidence=full_name,
                    assessment=assess(algorithm, usage),
                )
            )

    return findings
