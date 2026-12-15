"""Find uses of the library in Python code."""

import ast

from pqc_toolkit.models import CodeLocation, Finding, Usage
from pqc_toolkit.rules import assess

RSA_KEYGEN = "cryptography.hazmat.primitives.asymmetric.rsa.generate_private_key"


def scan_source(source: str, path: str) -> list[Finding]:
    tree = ast.parse(source)
    imports = {}
    findings = []

    # Saves in imports the meaning of each imported name
    for node in ast.walk(tree):
        if isinstance(node, ast.ImportFrom):
            for name in node.names:
                imports[name.name] = f"{node.module}.{name.name}"

    # Searchs calls and adds a Finding if they are RSA_KEYGEN
    for node in ast.walk(tree):
        if not isinstance(node, ast.Call):
            continue
        func = node.func
        if not (isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name)):
            continue
        full_name = f"{imports.get(func.value.id)}.{func.attr}"
        if full_name == RSA_KEYGEN:
            findings.append(
                Finding(
                    algorithm="RSA",
                    usage=Usage.UNKNOWN,
                    location=CodeLocation(path, node.lineno),
                    evidence=full_name,
                    assessment=assess("RSA", Usage.UNKNOWN),
                )
            )

    return findings
