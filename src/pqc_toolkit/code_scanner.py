"""Find uses of the cryptography library in Python code."""

import ast
from pathlib import Path

from pqc_toolkit.models import CodeLocation, Finding, Usage
from pqc_toolkit.rules import assess

ASYMMETRIC = "cryptography.hazmat.primitives.asymmetric"
SERIALIZATION = "cryptography.hazmat.primitives.serialization"
HASHES = "cryptography.hazmat.primitives.hashes"

# Folders with code that is not part of the project
IGNORED_FOLDERS = {".git", ".venv", "venv", "__pycache__", "build", "dist"}

# Full name of each call -> (algorithm, usage)
VULNERABLE_CALLS = {
    f"{ASYMMETRIC}.rsa.generate_private_key": ("RSA", Usage.UNKNOWN),
    f"{ASYMMETRIC}.ec.generate_private_key": ("EC", Usage.UNKNOWN),
    f"{ASYMMETRIC}.x25519.X25519PrivateKey.generate": ("X25519", Usage.KEY_ESTABLISHMENT),
    f"{ASYMMETRIC}.ed25519.Ed25519PrivateKey.generate": ("Ed25519", Usage.SIGNATURE),
    f"{ASYMMETRIC}.dh.generate_parameters": ("DH", Usage.KEY_ESTABLISHMENT),
    # Keys rebuilt from stored data
    f"{ASYMMETRIC}.ec.derive_private_key": ("EC", Usage.UNKNOWN),
    f"{ASYMMETRIC}.x25519.X25519PrivateKey.from_private_bytes": ("X25519", Usage.KEY_ESTABLISHMENT),
    f"{ASYMMETRIC}.ed25519.Ed25519PrivateKey.from_private_bytes": ("Ed25519", Usage.SIGNATURE),
    # The scheme chosen reveals what the key is used for
    f"{ASYMMETRIC}.ec.ECDSA": ("ECDSA", Usage.SIGNATURE),
    f"{ASYMMETRIC}.ec.ECDH": ("ECDH", Usage.KEY_ESTABLISHMENT),
    f"{ASYMMETRIC}.padding.OAEP": ("RSA", Usage.ENCRYPTION),
    f"{ASYMMETRIC}.padding.PSS": ("RSA", Usage.SIGNATURE),
    # PKCS1v15 is used both to encrypt and to sign
    f"{ASYMMETRIC}.padding.PKCS1v15": ("RSA", Usage.UNKNOWN),
    # Keys loaded from a file: the algorithm is inside the file
    f"{SERIALIZATION}.load_pem_private_key": ("Unknown", Usage.UNKNOWN),
    f"{SERIALIZATION}.load_der_private_key": ("Unknown", Usage.UNKNOWN),
    f"{SERIALIZATION}.load_ssh_private_key": ("Unknown", Usage.UNKNOWN),
    f"{SERIALIZATION}.load_pem_public_key": ("Unknown", Usage.UNKNOWN),
    f"{SERIALIZATION}.load_der_public_key": ("Unknown", Usage.UNKNOWN),
    f"{SERIALIZATION}.load_ssh_public_key": ("Unknown", Usage.UNKNOWN),
    # Hashes broken by classical attacks
    f"{HASHES}.MD5": ("MD5", Usage.HASH),
    f"{HASHES}.SHA1": ("SHA-1", Usage.HASH),
    "hashlib.md5": ("MD5", Usage.HASH),
    "hashlib.sha1": ("SHA-1", Usage.HASH),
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


def find_python_files(root: Path) -> list[Path]:
    """Return the Python files in a folder, or the file itself if root is a file."""
    if root.is_file():
        return [root]
    return sorted(
        file
        for file in root.rglob("*.py")
        if not IGNORED_FOLDERS.intersection(file.relative_to(root).parts)
    )


def scan_source(source: str | bytes, path: str) -> list[Finding]:
    tree = ast.parse(source, filename=path)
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
        if full_name in VULNERABLE_CALLS:
            algorithm, usage = VULNERABLE_CALLS[full_name]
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
