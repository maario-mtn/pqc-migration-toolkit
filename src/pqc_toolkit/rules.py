"""Which algorithms are vulnerable, and how urgent each use of them is."""

from pqc_toolkit.models import Assessment, Priority, Threat, Usage

# The usages each algorithm supports. "EC" is an elliptic-curve key whose
# purpose (ECDH or ECDSA) cannot be told from the key alone.
QUANTUM_VULNERABLE: dict[str, frozenset[Usage]] = {
    "RSA": frozenset({Usage.KEY_ESTABLISHMENT, Usage.ENCRYPTION, Usage.SIGNATURE, Usage.UNKNOWN}),
    "EC": frozenset({Usage.UNKNOWN}),
    "DH": frozenset({Usage.KEY_ESTABLISHMENT}),
    "ECDH": frozenset({Usage.KEY_ESTABLISHMENT}),
    "X25519": frozenset({Usage.KEY_ESTABLISHMENT}),
    "ECDSA": frozenset({Usage.SIGNATURE}),
    "Ed25519": frozenset({Usage.SIGNATURE}),
}

CLASSICALLY_BROKEN: dict[str, frozenset[Usage]] = {
    "MD5": frozenset({Usage.HASH}),
    "SHA-1": frozenset({Usage.HASH}),
}

_CONFIDENTIALITY = Assessment(
    threat=Threat.QUANTUM,
    priority=Priority.HIGH,
    reason="Data captured today could be decrypted later by a quantum computer.",
    recommendation="Use hybrid key establishment with ML-KEM, such as X25519MLKEM768 in TLS.",
)

_SIGNATURE = Assessment(
    threat=Threat.QUANTUM,
    priority=Priority.MEDIUM,
    reason="Signatures could be forged once a capable quantum computer exists.",
    recommendation="Plan a move to ML-DSA. Start with signatures that must stay valid for years.",
)

_UNKNOWN = Assessment(
    threat=Threat.QUANTUM,
    priority=Priority.REVIEW,
    reason="The algorithm is quantum-vulnerable, but its purpose could not be determined.",
    recommendation="Find out what the key is for: ML-KEM replaces key establishment, "
    "ML-DSA replaces signatures.",
)

_LOADED_KEY = Assessment(
    threat=Threat.QUANTUM,
    priority=Priority.REVIEW,
    reason="A key is loaded here, but its algorithm is only known when the program runs.",
    recommendation="Check which algorithm the key uses. RSA and elliptic curves are vulnerable.",
)

_BROKEN_HASH = Assessment(
    threat=Threat.CLASSICAL,
    priority=Priority.NOTICE,
    reason="Practical collision attacks exist today, without a quantum computer.",
    recommendation="Use SHA-256 or stronger wherever security depends on the hash.",
)

_BY_USAGE: dict[Usage, Assessment] = {
    Usage.KEY_ESTABLISHMENT: _CONFIDENTIALITY,
    Usage.ENCRYPTION: _CONFIDENTIALITY,
    Usage.SIGNATURE: _SIGNATURE,
    Usage.UNKNOWN: _UNKNOWN,
    Usage.HASH: _BROKEN_HASH,
}


def assess(algorithm: str, usage: Usage) -> Assessment | None:
    """Assess one use of an algorithm.

    Return None if no rule covers the algorithm. That means "not covered",
    not "safe". Raise ValueError if the algorithm cannot have that usage,
    because that is a bug in the caller.
    """
    if algorithm == "Unknown":
        return _LOADED_KEY
    usages = QUANTUM_VULNERABLE.get(algorithm) or CLASSICALLY_BROKEN.get(algorithm)
    if usages is None:
        return None
    if usage not in usages:
        raise ValueError(f"{algorithm} cannot be used for {usage}")
    return _BY_USAGE[usage]
