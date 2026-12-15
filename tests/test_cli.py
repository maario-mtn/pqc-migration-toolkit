from pqc_toolkit.cli import scan

RSA = (
    "from cryptography.hazmat.primitives.asymmetric import rsa\n"
    "rsa.generate_private_key(65537, 2048)\n"
)
ECDH = "from cryptography.hazmat.primitives.asymmetric import ec\nec.ECDH()\n"


def test_scans_folders_and_puts_the_most_urgent_first(tmp_path, capsys):
    (tmp_path / "a.py").write_text(RSA)
    (tmp_path / "folder").mkdir()
    (tmp_path / "folder" / "b.py").write_text(ECDH)

    scan(tmp_path)

    output = capsys.readouterr().out
    assert output.index("ECDH") < output.index("RSA")
    assert "2 findings, 2 files scanned, 0 skipped" in output


def test_scans_a_single_file(tmp_path, capsys):
    file = tmp_path / "a.py"
    file.write_text(RSA)
    scan(file)
    assert "1 findings, 1 files scanned" in capsys.readouterr().out


def test_ignores_virtual_environments(tmp_path, capsys):
    (tmp_path / ".venv").mkdir()
    (tmp_path / ".venv" / "library.py").write_text(RSA)
    scan(tmp_path)
    assert "0 findings, 0 files scanned" in capsys.readouterr().out


def test_reports_broken_files_and_continues(tmp_path, capsys):
    (tmp_path / "a_broken.py").write_text("def (:\n")
    (tmp_path / "b.py").write_text(RSA)

    scan(tmp_path)

    captured = capsys.readouterr()
    assert "1 findings, 1 files scanned, 1 skipped" in captured.out
    assert "a_broken.py" in captured.err
