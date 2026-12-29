#!/usr/bin/env python3
"""The Rust, npm and Python packages must have one version, and a release tag must have it too.

The gateway image has its own version and its own tag."""
import json
import re
import sys
from pathlib import Path

root = Path(__file__).parent.parent


def toml(path):
    return re.search(r'^version = "(.+)"$', (root / path).read_text(), re.M)[1]


if sys.argv[1:] and sys.argv[1].startswith("refs/tags/gateway-v"):
    image, gateway = sys.argv[1].removeprefix("refs/tags/gateway-v"), toml("gateway/Cargo.toml")
    sys.exit(None if image == gateway else f"The tag is for {image}, but the gateway has {gateway}.")

versions = {p: toml(p) for p in ("Cargo.toml", "dtls/Cargo.toml", "bindings/python/Cargo.toml", "bindings/python/pyproject.toml", "bindings/wasm/Cargo.toml", "bindings/wasm-dtls/Cargo.toml", "bindings/shared/Cargo.toml")}
versions["bindings/typescript/package.json"] = json.loads((root / "bindings/typescript/package.json").read_text())["version"]
tag = sys.argv[1].removeprefix("refs/tags/v") if sys.argv[1:] and sys.argv[1].startswith("refs/tags/v") else None
print(versions, tag or "no tag")
if len(set(versions.values()) | ({tag} if tag else set())) != 1:
    sys.exit("The versions are different.")
if tag and f"## {versions['Cargo.toml']}" not in (root / "CHANGELOG.md").read_text().replace("[", "").replace("]", ""):
    sys.exit(f"CHANGELOG.md has no section for {versions['Cargo.toml']}.")
