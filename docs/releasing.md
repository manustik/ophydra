# Releasing Ophydra

Release process for maintainers. No step requires a long-lived token in GitHub
Actions; registry credentials and signing material (if ever added) must be
registered in the maintainer's sensitive-data registry and never committed.

## 1. Prepare the version

1. Update `[workspace.package].version` in `Cargo.toml` (and path dependency
   versions in `[workspace.dependencies]` to the same version). If `LICENSE`
   changed, refresh the `crates/*/LICENSE` copies; CI verifies they match the
   root license and Cargo includes them in each published crate.
2. Run `cargo check --workspace` so `Cargo.lock` records the new versions.
3. Move `CHANGELOG.md` entries from `Unreleased` into a dated version section
   with comparison links.
4. Update `SECURITY.md` supported-versions table and any docs that mention the
   current release.
5. Open a pull request; wait for all required checks, the `security-approved`
   label and a green `security-guard` re-run, then merge (rebase or squash;
   linear history only).

## 2. Tag and release assets

1. Create and push an annotated tag from the reviewed `main` commit:
   `git tag -a vX.Y.Z -m "Ophydra vX.Y.Z"` then `git push origin vX.Y.Z`.
   Tags matching `v*` are protected against updates and deletion; a broken
   release requires a new patch tag, never moving the old one.
2. `.github/workflows/release.yml` runs on the tag:
   - **build** (Ubuntu 22.04 / Windows): Linux x86_64/aarch64 static musl,
     macOS x86_64/aarch64 via `cargo-zigbuild`, Windows x86_64 MSVC; archives
     packaged by `scripts/package_release.py` with per-archive `.sha256`,
     build provenance attestations (`actions/attest-build-provenance`) and
     workflow artifacts.
   - **smoke-linux**: asserts the x86_64 musl binary is statically linked and
     runs `version`, `demo` and `run examples/lab.toml` in Ubuntu 22.04/24.04,
     Debian 12, Fedora, Kali Rolling and Alpine containers.
   - **packages**: downloads the Linux archives, builds `.deb` and `.rpm`
     packages for amd64/arm64 with `nfpm` (`packaging/nfpm.yaml`), checksums
     them (`packages.sha256`) and smoke-tests installation/execution in Ubuntu
     22.04 and Fedora containers.
   - **publish** (tags only): aggregates all `*.sha256` files into
     `SHA256SUMS`, verifies `sha256sum -c SHA256SUMS`, creates the release if
     needed and uploads portable archives, `.deb`/`.rpm` packages and
     `SHA256SUMS`.
3. Edit the generated release notes to summarise the release.

`workflow_dispatch` on `release.yml` performs a build/smoke/package dry run
without publishing (`publish` is tag-gated).

## 3. macOS runtime smoke

`.github/workflows/macos-smoke.yml` downloads the macOS archives and executes
the native binary (`version`, `demo --no-save`, `--format json run
examples/lab.toml --no-save`). On Apple Silicon it also runs the x86_64 binary
when Rosetta is available; otherwise both Mach-O binaries are inspected with
`file`. GitHub macOS runner capacity can delay the job; it is not a release
gate and never blocks publishing.

Releases created automatically by `release.yml` use `GITHUB_TOKEN`, and GitHub
does not start new workflows from `GITHUB_TOKEN`-triggered events. For those
releases (or whenever the `release: published` trigger does not fire), dispatch
the smoke workflow manually after publishing:

```bash
gh workflow run macos-smoke.yml --repo manustik/ophydra --ref main -f tag=vX.Y.Z
```

## 4. crates.io Trusted Publishing

The `publish-crates.yml` workflow is manual only and never triggered by a tag
push. It uses crates.io Trusted Publishing (GitHub OIDC) and stores no token.

### One-time maintainer setup (outside the repository)

1. Reserve the crate names with the maintainer's crates.io account (first
   publication of a brand-new crate requires a crates.io account/API token;
   if an API token is created, register it in the sensitive-data registry and
   never commit it). Crates in dependency order (including dev-dependencies):
   `ophydra-core`, `ophydra-net`, `ophydra-conformance`, `ophydra-lab`,
   `ophydra-engine`, `ophydra-report`, `ophydra-store`, `ophydra-cli`.
2. First publication of `ophydra-net` (v0.8.0) is manual: use a short-lived
   crates.io API token (registered in the sensitive-data registry, never
   committed), run `cargo publish -p ophydra-net --locked` from the reviewed
   release tag, then revoke/delete the token and remove it from the registry.
   The `publish-crates.yml` job does not need the token: once the crate exists,
   configure Trusted Publishing for it and the workflow skips the already
   published version in dependency order.
3. For each crate, open crates.io → crate → **Settings → Trusted Publishing**
   and add a GitHub publisher:
   - repository: `manustik/ophydra`
   - workflow filename: `publish-crates.yml`
   - environment: leave empty (or configure a protected environment and add
     it to both crates.io and the workflow job).
4. Ensure each crate's `readme`, `description`, `license` and `repository`
   metadata is present (already configured in the manifests).

### Publishing a release tag

1. Confirm the tag matches the workspace version and its release assets exist.
2. Actions → **Publish to crates.io** → Run workflow with `tag: vX.Y.Z`.
3. The workflow validates the tag/version match, runs fmt/clippy/tests/rustdoc,
   obtains a short-lived crates.io token through
   `rust-lang/crates-io-auth-action`, and publishes each crate in dependency
   order, skipping versions already visible on crates.io and waiting for
   dependent versions to appear before continuing.

Before the first real publication, verify packaging locally with
`cargo package --list -p <crate> --allow-dirty` and, once the names exist,
`cargo publish --dry-run -p ophydra-core --locked`.

## 5. Post-release checks

- Confirm `SHA256SUMS` verifies and an attestation check succeeds:
  `gh attestation verify <asset> --repo manustik/ophydra`.
- Confirm the `macos-smoke` run (if a macOS runner was available).
- Confirm main CI, Scorecard and release workflow runs are green.
- Update `docs/roadmap.md`/maintainer notes if the release closes a milestone.

## Safety rules

- Never move or delete protected `v*` tags.
- Never commit tokens, certificates, private keys or `.env` files; register
  any newly created secret in the maintainer's sensitive-data registry.
- Release notes and archives contain only synthetic data and public docs.
- Additional live adapters, credential-model changes and plugin loading remain
  gated by ADRs 0010-0014 and are never enabled as part of a routine release;
  the reviewed Phase 6D HTTP/SSH adapters/verified TLS, Phase 6E streaming
  credentials and Phase 7 wave-2 control-only FTP adapter are part of
  v0.8.0/v0.9.0/v0.11.0.
