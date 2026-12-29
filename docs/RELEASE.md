# How to publish a version

[`release-packages.yml`](../.github/workflows/release-packages.yml) builds the Rust, npm and Python packages, installs each
one in an empty project and tests it. A pull request that changes a package file runs all of this except the wheel for
macOS, and publishes nothing.
A tag publishes, after the maintainer approves it on GitHub.

No registry key is stored anywhere: each registry trusts this workflow of this repository.

## One time

1. **GitHub:** under Settings, Environments, make an environment with the name `release` and add yourself as a required
   reviewer. Do this before the first tag: else GitHub makes the environment itself, and nobody has to approve anything.
2. **npm:** sign in, then trust the workflow. The package must exist, and `npm` must have version 11.15 or later.

   ```bash
   npm login
   ```

   ```bash
   npm trust github coap-verified --repo adarrshpaul/coap-verified --file release-packages.yml --env release --allow-publish
   ```

3. **PyPI:** at <https://pypi.org/manage/account/publishing/>, add a pending publisher: project `coap-verified`, owner
   `adarrshpaul`, repository `coap-verified`, workflow `release-packages.yml`, environment `release`.
4. **crates.io** also accepts a trusted workflow only for a crate that exists. So a person published the
   first version (0.3.0), after `cargo login`:

   ```bash
   cargo publish -p coap-verified-dtls -p coap-verified --all-features
   ```

   Then add the trusted publisher in the settings of both crates, with the same values as for PyPI. Without it, the last
   step of the next release fails. The token is not needed after that: `cargo logout`, and revoke it on crates.io.
5. **The image in the modules.** After a release, change the default of `image` in `deploy/*/common.tf`, and the versions in the
   READMEs. `deploy/aws/setup.sh` takes the npm version from that default.
6. **Images in the public gallery of AWS:** [`aws-images.yml`](../.github/aws-images.yml) makes the repository, and a role
   that can only push to it, and only from a tag `gateway-v*` of this repository. No key is stored on GitHub. After `aws login`:

   ```bash
   aws cloudformation deploy --region us-east-1 --stack-name coap-gateway-images --template-file .github/aws-images.yml --capabilities CAPABILITY_IAM
   ```

   ```bash
   gh secret set AWS_IMAGE_ROLE --body "$(aws cloudformation describe-stacks --region us-east-1 --stack-name coap-gateway-images --query 'Stacks[0].Outputs[0].OutputValue' --output text)"
   ```

   ```bash
   gh variable set AWS_REGISTRY --body "$(aws ecr-public describe-registries --region us-east-1 --query 'registries[0].registryUri' --output text)"
   ```

   If the account trusts GitHub already, the first command fails. Then add `--parameter-overrides GitHubProvider=` with the
   ARN from `aws iam list-open-id-connect-providers`.

The rules of the registries can change. Read their page about trusted publishing first.

## Each version

1. Put the new version into all files that `python3 scripts/check_versions.py` prints.
2. In `CHANGELOG.md`, rename "Not released" to the version and its date.
3. Merge, wait for the checks on `main`, and run `release-packages.yml` by hand one time. This also tests the wheel for macOS.
4. Push the tag `v` with the version, and approve the environment. A registry that already has this version is skipped,
   so this also works for the first version, and again after a run that stopped in the middle. If GitHub has no free
   macOS machine, the run stops after 15 minutes: start its failed jobs again.

A version cannot be replaced after it is published, only withdrawn (`cargo yank`, `npm deprecate`).

## The gateway image

It has its own version in `gateway/Cargo.toml` and its own tag, `gateway-v` with that version.
[`release-image.yml`](../.github/workflows/release-image.yml) builds it for Intel and Arm. libcoap then sends requests with
DTLS through each of the two, and only after that they go to the registries. Run it by hand first: that publishes nothing.

GitHub keeps a new package private. After the first tag, open Packages, `coap-gateway`, Package settings, and change the
visibility to public.
