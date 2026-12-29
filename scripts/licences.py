"""Prints the licence texts of the other projects whose code is in one of our programs.

A package or an image that we publish must contain them. The arguments are those of `cargo tree`:

    python3 scripts/licences.py -p coap-gateway --features vendored-openssl > LICENSE-THIRD-PARTY.txt
"""

import json
import pathlib
import re
import subprocess
import sys

LICENCE = re.compile(r"(licen[sc]e|copying|copyright|notice|unlicense)", re.IGNORECASE)


def run(*command):
    return subprocess.run(command, stdout=subprocess.PIPE, check=True).stdout.decode()


def cargo(*args):
    return run("cargo", *args, "--locked")


def texts(folder):
    files = sorted(f for f in folder.iterdir() if f.is_file() and LICENCE.match(f.name))
    return [f.read_text("utf-8", "replace").strip() for f in files]


def standard_library():
    """Each Rust program contains a part of it."""
    folder = pathlib.Path(run("rustc", "--print", "sysroot").strip(), "share/doc/rust/licenses")
    holder, text = "<year> <copyright holders>", (folder / "MIT.txt").read_text("utf-8").strip()
    assert holder in text
    return text.replace(holder, "The Rust Project Developers")


def main():
    metadata = json.loads(cargo("metadata", "--format-version", "1", "--all-features"))
    packages = {(p["name"], p["version"]): p for p in metadata["packages"]}
    # Some of these only help to build the program. It does no harm to name them too.
    edges = ("--edges", "normal,build,no-proc-macro", "--prefix", "none", "--format", "{p}")
    parts = {tuple(line.split()[:2]) for line in cargo("tree", *sys.argv[1:], *edges).splitlines() if line}
    # The same text can have other line breaks.
    users = {}
    for name, version in sorted(parts):
        package = packages[name, version[1:]]
        # Our DTLS crate is a changed copy of dimpl. The others without a source are only ours.
        if package["source"] is None and name != "coap-verified-dtls":
            continue
        folder = pathlib.Path(package["manifest_path"]).parent
        found = texts(folder) + (texts(folder / "openssl") if name == "openssl-src" else [])
        if not found:
            raise SystemExit(f"{name} {version} ({package['license']}) has no licence text. Add it here by hand.")
        title = "dimpl, changed" if name == "coap-verified-dtls" else f"{name} {version[1:]}"
        for text in found:
            users.setdefault(" ".join(text.split()), (text, []))[1].append(title)
    if not users:
        raise SystemExit("no part of another project: are the arguments correct?")
    print("This program contains code of the projects below. These are their licences.")
    users["std"] = (standard_library(), ["the Rust standard library"])
    for text, names in users.values():
        print(f"\n{'=' * 80}\n{', '.join(names)}\n{'=' * 80}\n\n{text}")


if __name__ == "__main__":
    main()
