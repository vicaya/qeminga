# Working on qeminga

qeminga is a minimum secure subset of the QEMU guest agent, written in safe
Rust. This file is the contract for coding agents (and humans) contributing
to the repository.

- **Specification:** [`docs/design.md`](docs/design.md) is normative. Do not
  change behaviour it specifies without a design change.
- **Work queue:** [`docs/tasks.md`](docs/tasks.md). Pick a task there, claim
  it, implement it test-first, mark it done.
- **Ambiguities:** resolved ones are listed in `docs/tasks.md` §3; unresolved
  ones in §4. Add to §4 instead of guessing.

## Workflow (TDD, always)

1. Branch from `main`: `task/<id>-<slug>` (for example `task/t1.2-frame-decoder`).
2. Write the failing tests named in the task first. Run `cargo test` and
   confirm they fail *for the expected reason* (a missing function is not
   the expected reason for a behaviour test — add the stub, then see the
   assertion fail).
3. Write the smallest production change that makes them pass.
4. Refactor with the tests green. Commit at every green step.
5. Run the full check suite below before pushing. All of it must pass.
6. Update the task's **Status** in `docs/tasks.md` in the same PR.

Commit subjects reference the task and acceptance criteria:
`T1.2: discard-until-newline on oversized frames (AC4)`.

## Checks

These are exactly what CI runs. Run them locally before every push. CI
runs the two `cargo test` lines and the privileged suite below natively
on both supported architectures (`ubuntu-24.04` for x86-64,
`ubuntu-24.04-arm` for aarch64); the aarch64 cross-check is the local
stand-in on an x86-64 machine. A change that touches only Markdown no
check reads skips every job that builds (`scripts/ci/docs-only.sh`
decides; `README.md`, `docs/design.md`, `docs/testing.md`, and
`packaging/README.md` are parsed by tests, so they count as code and run
everything).

```sh
cargo fmt --all --check
cargo clippy --all-targets --all-features --locked -- -D warnings
cargo test --all-features --locked
cargo test --locked                       # default features too
RUSTDOCFLAGS="-D warnings" cargo doc --no-deps --all-features --locked
scripts/check-unsafe.sh
scripts/check-shell.sh                    # shellcheck 0.11.0 over every shell script (see below)
scripts/ci/check-shell-selftest.sh        # cases the shell lint must fail on, through the same shellcheck
cargo deny check                          # cargo install cargo-deny --locked
cargo audit --deny warnings              # cargo install cargo-audit --locked
cargo check --target aarch64-unknown-linux-gnu --all-targets --all-features --locked
cargo build --release --locked --features seccomp
scripts/ci/coverage.sh                    # cargo llvm-cov + 85 % floor on production lines; cargo install cargo-llvm-cov --locked; rustup component add llvm-tools-preview
```

`scripts/check-shell.sh` is written against the shellcheck release it pins
(`SHELLCHECK_VERSION`, currently 0.11.0), which CI installs; releases
differ in what they report, so another version only warns locally and
fails under CI. Distribution packages are often older (Ubuntu 24.04 has
0.9.0): take the release binary from
<https://github.com/koalaman/shellcheck/releases>.

`cargo test` also needs `jq` on `PATH` (`apt-get install jq`; GitHub's
runners have it): `tests/libvirt_tcg_smoke.rs` drives
`scripts/ci/libvirt-tcg-smoke.sh`, which reads and writes JSON with it,
and those tests stop with that message when it is missing.

Privileged tests (root / `CAP_SYS_ADMIN`) are `#[ignore]`d, named
`privileged_*`, and run serially (several share one loop-mounted
filesystem) with:

```sh
sudo -E cargo test --features seccomp,suspend_ram,test-fakes -- --ignored --test-threads=1 privileged_
```

The end-to-end suite (`tests/e2e_*.rs`) spawns the real binary against a
pty. The `test-fakes` Cargo feature lets that binary swap the kernel shim
for the scripted fake when `QEMINGA_TEST_FAKE_KERNEL` is set, which is
how `guest-shutdown` silence is observed without rebooting the host.
`--all-features` therefore includes it; **release binaries are built with
`--features seccomp`, never `--all-features`.** `--all-features` also
turns on `seccomp-log`, so a debug build of it only logs unlisted
syscalls: runs that must exercise the enforced filter (the privileged
suite, AC15) name their features explicitly, as above. Running the
end-to-end suite (or `tests/startup.rs`) as root needs the `qeminga`
account, since the daemon refuses to start as root without it (exit 77):
create it with `sudo systemd-sysusers packaging/sysusers.d/qeminga.conf`,
or run the tests unprivileged.

A separate workflow (`.github/workflows/libvirt-tcg.yml`) runs AC16
against real libvirt under QEMU's TCG accelerator on both architectures:
it installs the release candidate of the same run in a disposable guest
and never builds in the lane. A hosted KVM workflow
(`.github/workflows/libvirt-kvm-hosted.yml`) exercises the `x86_64`
release candidate under real KVM (`qemu:///session`, zero `sudo` during
the run) on GitHub-hosted `ubuntu-24.04` runners using the
`99-kvm4all.rules` udev workaround (`OPTIONS+="static_node=kvm"`). A
companion `workflow_dispatch`-only workflow
(`.github/workflows/libvirt-kvm.yml`) runs the same release candidate
under real KVM on self-hosted `x86_64` and `aarch64` runners
provisioned with `scripts/setup-kvm-runner.sh` (unprivileged
`qemu:///session`, zero `sudo`, hardened systemd sandbox and pre-job
allowlist hook). A nightly AWS EC2 arm64 Spot KVM workflow
(`.github/workflows/libvirt-kvm-aws-arm64.yml`, driven by
`scripts/ci/libvirt-kvm-aws-arm64.sh`) exercises the `aarch64` release
candidate on an ephemeral AWS EC2 arm64 Spot instance via OIDC assume-role
when `AWS_KVM_ARM64_ROLE_ARN` is configured and `main` has new non-docs
changes (skipping cleanly when credentials are not configured). None of those
workflows is part of the local checks above; recipes for running them locally,
configuring AWS OIDC, and donating a KVM runner are in `docs/testing.md`, and
`tests/libvirt_tcg_smoke.rs`, `tests/libvirt_kvm.rs`,
`tests/libvirt_kvm_aws_arm64.rs`, and `tests/kvm_runner_setup.rs` (part of
`cargo test`) cover their scripts and workflow shapes.

## Code rules

- **No `unsafe` outside `src/kernel/`.** The crate root has
  `#![deny(unsafe_code)]`; every other `.rs` file (modules, tests, benches,
  examples, build scripts, fuzz targets) starts with
  `#![forbid(unsafe_code)]`; `src/kernel/` may `#![allow(unsafe_code)]` and
  every `unsafe` block carries a `// SAFETY:` comment.
  `scripts/check-unsafe.sh` enforces this.
- **No `unwrap`/`expect`/`panic!`/`todo!` in production code.** Return
  `Result` with `thiserror` types. Tests may unwrap freely (`clippy.toml`).
- **OS access goes through traits** (`KernelOps`, `MountSource`,
  `OsInfoSource`, `InterfaceSource`, …) with fakes for tests. Production
  implementations are thin.
- **Static allowlist.** Commands are dispatched by a `match` on the method
  string (design §5.1). Never introduce a lookup table, registry, or
  plugin mechanism for commands.
- **Bounded input.** Every parser has an explicit size bound and a
  `proptest` property test; decoders are fuzz targets.
- **Async discipline.** Blocking syscalls (`FIFREEZE`, `FITHAW`, `FITRIM`)
  run under `tokio::task::spawn_blocking`; never hold a `std::sync::Mutex`
  across an `.await`; time-based tests use `start_paused = true`.
- **Audit everything.** Every received command produces exactly one audit
  record (design §9) via `tracing`; field values are structured, never
  formatted into the message.
- **Public items are documented** (`missing_docs` is on).
- **Dependencies:** adding one needs a sentence in the PR explaining why and
  a green `cargo deny check`. `Cargo.lock` is committed; always build with
  `--locked` in CI.
- **Wire format** is QEMU guest-agent (QMP-style) JSON, one message per
  line, as described in `docs/tasks.md` C-1. Use the fixtures in
  `tests/fixtures/qga/` and add to them.

- **Shell scripts are shellcheck-clean.** Every `*.sh` file and every file
  with an `sh`/`bash`/`dash` `#!` line is linted at every severity by
  `scripts/check-shell.sh`, as the dialect its `#!` line runs unless a
  `# shellcheck shell=` directive names one. Silence a finding only with a
  `# shellcheck disable=SCxxxx # reason` directive directly above the
  command it covers, never file-wide or in a config file.

## Layout

```
src/lib.rs          crate root, #![deny(unsafe_code)], pub mod declarations
src/main.rs         thin binary: args → qeminga::run
src/<module>.rs     one module per design §6 entry (may become a directory)
src/handlers/       one file per command family
src/kernel/         the only place `unsafe` may appear
tests/              integration and end-to-end tests (`tests/e2e/` harness)
tests/fixtures/     mountinfo, os-release, config, and wire-format samples
scripts/            CI helpers (`check-unsafe.sh`, `check-shell.sh`, loop-device setup)
packaging/          systemd unit, udev rule, sysusers, example config
docs/               design.md (spec), tasks.md (work queue)
```

## Definition of done for a task

- Tests listed in the task exist, were red first, and are green.
- All checks above pass locally and in CI.
- `docs/tasks.md` status updated; new open questions recorded.
- No behaviour outside the task's scope changed.
