import pytest

from pqc_toolkit.models import Priority, Threat, Usage
from pqc_toolkit.rules import CLASSICALLY_BROKEN, QUANTUM_VULNERABLE, assess


@pytest.mark.parametrize(
    ("algorithm", "usage", "priority"),
    [
        ("RSA", Usage.ENCRYPTION, Priority.HIGH),
        ("RSA", Usage.SIGNATURE, Priority.MEDIUM),
        ("RSA", Usage.UNKNOWN, Priority.REVIEW),
        ("EC", Usage.UNKNOWN, Priority.REVIEW),
        ("DH", Usage.KEY_ESTABLISHMENT, Priority.HIGH),
        ("ECDH", Usage.KEY_ESTABLISHMENT, Priority.HIGH),
        ("X25519", Usage.KEY_ESTABLISHMENT, Priority.HIGH),
        ("ECDSA", Usage.SIGNATURE, Priority.MEDIUM),
        ("Ed25519", Usage.SIGNATURE, Priority.MEDIUM),
        ("MD5", Usage.HASH, Priority.NOTICE),
        ("SHA-1", Usage.HASH, Priority.NOTICE),
    ],
)
def test_priority(algorithm, usage, priority):
    assert assess(algorithm, usage).priority is priority


@pytest.mark.parametrize(
    ("table", "threat"),
    [(QUANTUM_VULNERABLE, Threat.QUANTUM), (CLASSICALLY_BROKEN, Threat.CLASSICAL)],
)
def test_every_rule_reports_the_threat_of_its_table(table, threat):
    for algorithm, usages in table.items():
        for usage in usages:
            assert assess(algorithm, usage).threat is threat


def test_algorithm_without_a_rule_is_not_assessed():
    assert assess("ML-KEM-768", Usage.KEY_ESTABLISHMENT) is None


def test_impossible_usage_is_rejected():
    with pytest.raises(ValueError, match="Ed25519"):
        assess("Ed25519", Usage.KEY_ESTABLISHMENT)


def test_key_with_unknown_algorithm_needs_review():
    assessment = assess("Unknown", Usage.UNKNOWN)
    assert assessment.priority is Priority.REVIEW
    assert "algorithm" in assessment.recommendation
