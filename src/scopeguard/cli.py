"""Command-line interface for ScopeGuard."""

from __future__ import annotations

import argparse
import json
import sys
from dataclasses import asdict
from pathlib import Path

from .config import load_config
from .core import ScopeError, normalize_target

TEMPLATE = """version: 1
engagement: local-lab

rules:
  allow:
    - example.test
    - "*.example.test"
    - 10.10.0.0/16
    - https://api.example.test/v1/
  deny:
    - admin.example.test
    - 10.10.10.10
"""


def _parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(prog="scopeguard", description="Validate targets before execution.")
    parser.add_argument("--version", action="version", version="scopeguard 0.1.0")
    commands = parser.add_subparsers(dest="command", required=True)

    init = commands.add_parser("init", help="create an example scope file")
    init.add_argument("path", nargs="?", default="scope.yaml")
    init.add_argument("--force", action="store_true")

    validate = commands.add_parser("validate", help="validate and compile a scope file")
    validate.add_argument("scope")

    check = commands.add_parser("check", help="check targets against a scope")
    check.add_argument("targets", nargs="+")
    check.add_argument("--scope", default="scope.yaml")
    check.add_argument("--json", action="store_true", dest="as_json")

    normalize = commands.add_parser("normalize", help="normalize targets or a target file")
    normalize.add_argument("inputs", nargs="+")
    normalize.add_argument("--json", action="store_true", dest="as_json")
    return parser


def _expand_inputs(inputs: list[str]) -> list[str]:
    expanded: list[str] = []
    for item in inputs:
        path = Path(item)
        if path.is_file():
            expanded.extend(
                line.strip() for line in path.read_text(encoding="utf-8").splitlines()
                if line.strip() and not line.lstrip().startswith("#")
            )
        else:
            expanded.append(item)
    return expanded


def run(argv: list[str] | None = None) -> int:
    args = _parser().parse_args(argv)
    try:
        if args.command == "init":
            output = Path(args.path)
            if output.exists() and not args.force:
                raise ScopeError(f"file already exists: {output}; use --force to replace it")
            output.write_text(TEMPLATE, encoding="utf-8")
            print(f"CREATED {output}")
            return 0

        if args.command == "validate":
            config = load_config(args.scope)
            print(f"VALID engagement={config.engagement} allow={len(config.allow)} deny={len(config.deny)}")
            return 0

        if args.command == "check":
            scope = load_config(args.scope).compile()
            decisions = [scope.check(target) for target in _expand_inputs(args.targets)]
            if args.as_json:
                print(json.dumps([asdict(item) for item in decisions], indent=2))
            else:
                for item in decisions:
                    status = "ALLOW" if item.allowed else "DENY"
                    suffix = f" rule={item.matched_rule}" if item.matched_rule else ""
                    print(f"{status:<5} {item.normalized} reason={item.reason}{suffix}")
            return 0 if all(item.allowed for item in decisions) else 2

        if args.command == "normalize":
            targets = [normalize_target(item) for item in _expand_inputs(args.inputs)]
            if args.as_json:
                print(json.dumps([asdict(item) for item in targets], indent=2))
            else:
                for target in targets:
                    print(target.normalized)
            return 0
    except ScopeError as exc:
        print(f"ERROR {exc}", file=sys.stderr)
        return 1
    return 1


def main() -> None:
    raise SystemExit(run())


if __name__ == "__main__":
    main()

