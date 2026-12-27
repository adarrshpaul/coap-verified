# How to publish a version

[`release-packages.yml`](../.github/workflows/release-packages.yml) builds the Rust, npm and Python packages, installs each
one in an empty project and tests it. A pull request that changes a package file runs all of this except the wheel for
macOS, and publishes nothing.
A tag publishes, after the maintainer approves it on GitHub.

No registry key is stored anywhere: each registry trusts this workflow of this repository.

## One time

1. On GitHub, under Settings, Environments, make an environment with the name `release` and add yourself as a required reviewer.
2. **PyPI:** under Publishing, add a pending publisher: project `coap-verified`, this repository, workflow
   `release-packages.yml`, environment `release`.
3. **crates.io** and **npm** accept a trusted workflow only for a package that exists. So publish the first version from
   your computer, after `cargo login` and `npm login`:

   ```bash
   cargo publish -p coap-verified-dtls -p coap-verified --all-features
   ```

   ```bash
   cd bindings/typescript && npm ci && npm run build && npm publish --access public
   ```

   Then add the trusted publisher in the settings of the package on both sites, with the same values as for PyPI.

The rules of the registries can change. Read their page about trusted publishing first.

## Each version

1. Put the new version into all files that `python3 scripts/check_versions.py` prints.
2. In `CHANGELOG.md`, rename "Not released" to the version and its date.
3. Merge, wait for the checks on `main`, and run the workflow by hand one time. This also tests the wheel for macOS.
4. Push the tag `v` with the version, and approve the environment. A registry that already has this version is skipped,
   so this also works for the first version, and again after a run that stopped in the middle.

The gateway image has its own tag, `gateway-v` with its version ([`release-image.yml`](../.github/workflows/release-image.yml)).

A version cannot be replaced after it is published, only withdrawn (`cargo yank`, `npm deprecate`).
