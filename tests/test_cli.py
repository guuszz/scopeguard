from pathlib import Path

from scopeguard.cli import run

SCOPE = """version: 1
engagement: test
rules:
  allow: [example.test, '*.example.test']
  deny: [admin.example.test]
"""


def test_validate_and_check_exit_codes(tmp_path: Path, capsys):
    scope = tmp_path / "scope.yaml"
    scope.write_text(SCOPE, encoding="utf-8")
    assert run(["validate", str(scope)]) == 0
    assert "VALID engagement=test" in capsys.readouterr().out

    assert run(["check", "app.example.test", "--scope", str(scope)]) == 0
    assert "ALLOW" in capsys.readouterr().out

    assert run(["check", "admin.example.test", "--scope", str(scope)]) == 2
    assert "DENY" in capsys.readouterr().out


def test_init_does_not_replace_existing_file(tmp_path: Path, capsys):
    output = tmp_path / "scope.yaml"
    assert run(["init", str(output)]) == 0
    original = output.read_text(encoding="utf-8")
    assert run(["init", str(output)]) == 1
    assert output.read_text(encoding="utf-8") == original
    assert "already exists" in capsys.readouterr().err

