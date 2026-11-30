# Testing qeminga

Automated coverage lives in CI (`AGENTS.md` §Checks, `.github/workflows/`):
unit and property tests, the unprivileged end-to-end suite over a pty,
the privileged job on loop-mounted filesystems, fuzzing, and the
packaging checks. The test and privileged jobs run natively on both
supported architectures (`ubuntu-24.04` for x86-64, `ubuntu-24.04-arm`
for aarch64; #51): the aarch64 privileged leg is the execution evidence
for the aarch64 seccomp profile (AC15), and each leg proves its
architecture (`uname -m`, `RUNNER_ARCH`, the rustc host triple) before
it builds anything. This page also covers interoperability with a real libvirt/QEMU host
(AC16, T5.4): an automated smoke lane under QEMU's TCG accelerator on
both architectures, an automated KVM smoke lane on GitHub-hosted x86-64
runners (`ubuntu-24.04`), a `workflow_dispatch`-only KVM smoke lane on
self-hosted x86-64 and aarch64 (arm64) runners with a hardened community
runner setup script (`scripts/setup-kvm-runner.sh`), and the manual
recipe for a KVM host.

## libvirt TCG smoke lane (CI)

`.github/workflows/libvirt-tcg.yml` (#53, part) runs AC16 against real
libvirt on GitHub-hosted runners, natively on each architecture
(`ubuntu-24.04`, `ubuntu-24.04-arm`). It calls
`.github/workflows/libvirt-tcg-lane.yml` once per architecture, so each
architecture's smoke job waits only for its own build, and one
architecture's failed build never skips the other's lane. Hosted arm64 runners offer no
nested KVM and the lane does not rely on it on x86-64 either: the guest
is a `<domain type='qemu'>`, i.e. QEMU's TCG emulator, and the lane
proves it (`info kvm` answers `kvm support: disabled`, the QEMU command
line carries `-accel tcg`) before it counts any result.

1. **Candidate.** The `candidate` job builds
   `cargo build --release --locked --features seccomp` on the hosted
   runner of its architecture and uploads the binary, the packaging
   files and a `manifest.json` (source SHA, architecture, version,
   SHA-256 of the binary and of each packaging file, build run). It
   also reports the SHA-256 of the binary it built as a job output. The
   `smoke` job has no toolchain and never builds. It checks the manifest
   against the commit, the architecture and the files beside it, which
   proves the artifact is *consistent*: the manifest travels in the same
   artifact, so whoever could replace one could replace both. What ties
   the installed binary to the build is the job output: the lane refuses
   a binary whose digest is not the one the build job reported
   (`run --expect-sha256`).
2. **Guest.** A disposable Ubuntu 24.04 server cloud image, pinned by
   release date and SHA-256 in the script. Because the digest is checked
   after every fetch, the bytes may come from anywhere: the job's
   `actions/cache` entry (keyed by `image-key`, the release and the
   digest), then `cloud-images.ubuntu.com`, then the archive host
   Canonical moves pruned serials to; anything with another digest is
   ignored (x86-64: `q35`, SeaBIOS,
   `qemu64`; aarch64: `virt`, UEFI from `qemu-efi-aarch64`,
   `cortex-a57`), with the `org.qemu.guest_agent.0` virtio-serial
   channel and as many vCPUs as the runner has CPUs (at most 8).
   Multi-threaded TCG, one host thread per vCPU, is QEMU's default for
   both pairs and libvirt has no setting for it; the lane reports the
   observed threading (`TCG threading: multi (N vCPU threads)`).
   Host-passthrough or host-model CPUs need KVM; of the TCG models,
   `qemu64` reached an installed agent faster than `max` on x86-64
   (181 s against 219 s with 4 vCPUs; 230 s with 2), and on aarch64
   `max` is avoided because its QARMA pointer authentication is slow
   under emulation. A read-only payload disk carries the candidate;
   cloud-init runs `scripts/ci/libvirt-tcg-guest.sh`, which masks
   `qemu-guest-agent` and installs qeminga with the steps of
   `packaging/README.md`, then checks from inside the guest that the
   installed binary has the candidate's digest, the service is active as
   uid 600 with `NoNewPrivs: 1` and `Seccomp: 2`, the upstream agent is
   not active, and the port belongs to `qeminga` with mode 0600. Its
   verdict and the unit's journal reach the host on the serial console.
3. **AC16.** The host checks that `guest-info` reports the candidate's
   version, runs `scripts/e2e-libvirt.sh --no-shutdown` against the
   domain, then `virsh shutdown --mode agent` and requires `domstate` to
   become exactly `shut off`.
4. **Evidence.** `result.json` (schema 1, suite `libvirt-tcg-smoke-v1`):
   source SHA, architecture, candidate digest, `virtualization`
   (`hypervisor: qemu`, `accelerator: tcg`, `machine`), the pinned image,
   and `production_install`, `accelerator_tcg`, `libvirt_interop`,
   `agent_shutdown`, each `pass`, `fail` or `not_run`; the result is
   `pass` only when all four pass under TCG. The artifact also holds the
   AC16 transcript, the serial console, the QEMU log, the domain XML and
   the libvirt/QEMU versions.
5. **Cleanup.** Every resource is named
   `qeminga-e2e-<run id>-<attempt>-<arch>` and lives in
   `/var/lib/libvirt/images/<that name>/` (`QEMINGA_E2E_IMAGES`
   overrides the root; it must be a plain absolute path of
   `[A-Za-z0-9._/-]`, because it is written into the domain XML
   unescaped). Before starting, the lane refuses a host that already has
   a `qeminga-e2e-*` domain or whose domains cannot be listed;
   afterwards (`if: always()`) it destroys and undefines only this run's
   domain and removes only its directory, and keeps the disks when the
   domain's state cannot be established. A run that failed before
   libvirt was installed has nothing to clean and the step says so
   instead of failing a second time.

This is smoke evidence on an emulated CPU, not KVM evidence and not a
release qualification. Not covered yet (the rest of #53): ext4/XFS data
disks, FSTRIM, a quiesced snapshot and its restore, the idle watchdog
through libvirt, and the private-controller release verification. Timeouts
are explicit: `QEMINGA_E2E_BOOT_TIMEOUT_SECS` (default 1800) bounds boot
plus install under emulation, `QEMINGA_E2E_SHUTDOWN_TIMEOUT_SECS`
(default 300) the agent shutdown, and the job has `timeout-minutes`.
To run it on an Ubuntu 24.04 machine of either architecture:

```sh
sudo apt-get install --no-install-recommends libvirt-daemon-system libvirt-clients \
  qemu-utils genisoimage dnsmasq-base qemu-system-x86   # aarch64: qemu-system-arm qemu-efi-aarch64
cargo build --release --locked --features seccomp
sha=$(git rev-parse HEAD)
scripts/ci/libvirt-tcg-smoke.sh manifest --out /tmp/candidate --binary target/release/qeminga \
  --arch "$(uname -m)" --source-sha "$sha" --version 0.1.0 --run-id 1 --run-attempt 1 --runner local
sudo scripts/ci/libvirt-tcg-smoke.sh run --arch "$(uname -m)" --candidate /tmp/candidate \
  --source-sha "$sha" --run-id 1 --run-attempt 1 --out /tmp/tcg-out \
  --expect-sha256 "$(sha256sum target/release/qeminga | cut -d' ' -f1)"
sudo scripts/ci/libvirt-tcg-smoke.sh cleanup --arch "$(uname -m)" --run-id 1 --run-attempt 1
```

## libvirt KVM smoke lanes & community runner setup (hosted x86_64; self-hosted x86_64 and arm64)

### GitHub-hosted x86_64 KVM smoke lane (CI)

`.github/workflows/libvirt-kvm-hosted.yml` (#53, part) exercises real
hardware-accelerated KVM on GitHub-hosted `ubuntu-24.04` (`x86_64`)
runners on every code-changing push to `main`, pull request, and
`workflow_dispatch` (gated on `scripts/ci/docs-only.sh`):

- **Why `x86_64` only on hosted runners:** standard GitHub-hosted Linux
  `x86_64` runners expose `/dev/kvm` via Azure nested virtualization
  (enabled since 2024-04-02), whereas GitHub-hosted `ubuntu-24.04-arm`
  runners do not expose `/dev/kvm` at any tier (Azure Arm VM SKUs do
  not yet offer nested virtualization).
- **`/dev/kvm` udev workaround, mode checks, and early-failure result:** on
  `ubuntu-24.04`, the `runner` user is not in the `kvm` group (and `usermod`
  cannot take effect inside an already-running Actions job). Before installing
  any packages or booting a guest, the `smoke` job checks `test -c /dev/kvm`,
  installs `/etc/udev/rules.d/99-kvm4all.rules` with
  `KERNEL=="kvm", GROUP="kvm", MODE="0666", OPTIONS+="static_node=kvm"`
  (`OPTIONS+="static_node=kvm"` applies the rule's permissions to the named
  static device node), runs `udevadm control --reload-rules`,
  `udevadm trigger --name-match=kvm`, and `udevadm settle`, and checks
  `test -r /dev/kvm && test -w /dev/kvm` as the unprivileged `runner` user.
  Because a normal `MODE="0666"` assignment can still be overridden by a later
  matching udev rule, both that fail-fast check before package installation and
  `scripts/ci/libvirt-kvm-smoke.sh`'s own `preflight` check after package
  installation detect any permissions regression. If an early step exits before
  `libvirt-kvm-smoke.sh run` installs its `EXIT` trap, an `if: always()` step
  invokes `scripts/ci/libvirt-kvm-smoke.sh ensure-result` before the summary
  and evidence upload — preserving any already-written valid run-bound report
  and otherwise writing a structured `libvirt-kvm-smoke-v1` failure
  `result.json` (`accelerator: "unknown"`, unexecuted checks `"not_run"`,
  unverified-digest sentinel). On the success path after evidence upload,
  `scripts/ci/libvirt-kvm-smoke.sh verify-pass` requires a validated passing
  `result.json` matching the run's architecture, source SHA, and candidate
  digest.
- **Unprivileged `qemu:///session` reuse:** the `candidate` job builds
  `cargo build --release --locked --features seccomp` on `ubuntu-24.04`
  and reports the binary's SHA-256 as a job output; the `smoke` job has
  no Rust toolchain, installs only minimal session virtualization
  packages (`libvirt-daemon`, `libvirt-daemon-driver-qemu`,
  `libvirt-clients`, `qemu-system-x86`, `qemu-utils`, `genisoimage` —
  no `libvirt-daemon-system`), and runs `scripts/ci/libvirt-kvm-smoke.sh`
  completely unprivileged under `QEMINGA_E2E_CONNECT=qemu:///session`
  with `<interface type='user'>` (libslirp), proving KVM acceleration
  (refusing any TCG fallback) and producing `suite: "libvirt-kvm-smoke-v1"`
  with `accelerator: "kvm"`. Because KVM on GitHub-hosted runners is an
  undocumented capability without an SLA, the hosted TCG smoke lane
  (`.github/workflows/libvirt-tcg.yml`) stays alongside it.

### AWS EC2 arm64 Spot KVM smoke lane (nightly CI)

`.github/workflows/libvirt-kvm-aws-arm64.yml` (backed by
`scripts/ci/libvirt-kvm-aws-arm64.sh`) exercises real hardware-accelerated
`aarch64` (`arm64`) KVM on an ephemeral AWS EC2 Spot instance (default
`c6g.metal`, Graviton bare metal — AWS nested virtualization is x86-only, so
arm64 `/dev/kvm` requires `.metal` unless AWS adds virtual arm64 nested
virtualization later):

- **Schedule & change gating:** triggers nightly (`schedule`, 04:17 UTC) and on
  manual `workflow_dispatch` (never `pull_request`, `pull_request_target`, or
  comments). The read-only `gate` job skips cleanly (exit `0`, zero AWS calls,
  zero arm64 build minutes) when `AWS_KVM_ARM64_ROLE_ARN` is unset or the ref
  is not `refs/heads/main`. On `schedule` (and on `workflow_dispatch` with
  `only_if_changed=true`), `gate` inspects the newest non-expired
  `libvirt-kvm-aws-arm64` artifact whose run of this workflow on `main` had a
  passing `kvm` job: if `main` has not moved or only changed Markdown files
  outside `scripts/ci/docs-only.sh`'s test-read set, the nightly run skips
  cleanly.
- **OIDC workload identity federation (zero static keys):** workflow-level
  permissions are `{}`; `id-token: write` is granted strictly to the `kvm` job,
  which assumes `AWS_KVM_ARM64_ROLE_ARN` via a commit-SHA-pinned
  `aws-actions/configure-aws-credentials` step. The Spot EC2 instance itself
  has **no IAM instance profile** and enforces IMDSv2 with hop limit 1
  (`HttpTokens=required,HttpPutResponseHopLimit=1`).
- **Ephemeral host hardening & cost safety:** `launch` verifies every
  configured instance type supports `arm64`, resolves the latest Canonical
  (`099720109477`) Ubuntu 24.04 arm64 EBS GP3 AMI (unless
  `AWS_KVM_ARM64_AMI_ID` is set), generates fresh per-run Ed25519 client and
  host keys, creates a temporary Security Group allowing TCP/22 strictly from
  the GitHub-hosted runner's current egress `/32`, requests a one-time Spot
  instance (30 GiB encrypted GP3 root volume with `DeleteOnTermination=true`,
  `InstanceInitiatedShutdownBehavior=terminate`, falling back across available
  AZs and comma-separated instance types on Spot capacity errors), arms a
  70-minute dead-man `/sbin/poweroff` timer in cloud-init (requiring at least
  one timer scheduler to succeed before marking the host ready, so even a lost
  runner cannot leave a host billing), and connects with
  `StrictHostKeyChecking=yes` pinned to the ephemeral host key as unprivileged
  `qeminga-ci` (group `kvm`, no `sudo`). `run-smoke` reuses
  `scripts/ci/libvirt-kvm-smoke.sh` under `qemu:///session`, extracts only
  allowlisted regular evidence files, and `teardown` (`if: always()`)
  unconditionally terminates the instance and deletes the temporary Security
  Group (reconciling orphaned IDs via persisted client tokens and group name
  even if a `CreateSecurityGroup` or `RunInstances` reply was lost) before
  local `ensure-result`, `stage-evidence`, upload, and `verify-pass` run.

**Configuration (Repository Secrets / Variables & `workflow_dispatch` inputs):**

| Setting | Kind | Default | Purpose |
|---|---|---|---|
| `AWS_KVM_ARM64_ROLE_ARN` | Secret or Variable | *(unset -> skip)* | AWS IAM role ARN assumed via GitHub OIDC. Workflow skips cleanly when unset. |
| `AWS_KVM_ARM64_REGION` / `inputs.region` | Variable / Input | `us-east-1` | Target AWS region. |
| `AWS_KVM_ARM64_INSTANCE_TYPE` / `inputs.instance_type` | Variable / Input | `c6g.metal` | EC2 arm64 instance type or comma-separated fallback list (e.g. `c6g.metal,c7g.metal,m6g.metal`). |
| `AWS_KVM_ARM64_SUBNET_ID` | Variable (optional) | *(default VPC public subnets)* | Pin a specific public subnet ID (required if the region has no default VPC). |
| `AWS_KVM_ARM64_AMI_ID` | Variable (optional) | *(latest Canonical 24.04 arm64 GP3)* | Explicit arm64 Ubuntu 24.04 AMI ID override. |
| `AWS_KVM_ARM64_SPOT_MAX_PRICE` | Variable (optional) | *(AWS Spot default)* | Optional hourly USD Spot cap (e.g. `1.50`). |

**Minimum AWS IAM OIDC trust policy** (attach to the IAM role in
`AWS_KVM_ARM64_ROLE_ARN` after adding GitHub's `token.actions.githubusercontent.com`
OIDC identity provider with audience `sts.amazonaws.com`):

`vicaya/qeminga` uses GitHub's immutable OIDC subject format (`@<owner_id>` /
`@<repo_id>`). For forks or other repositories, inspect your exact subject
prefix with `gh api repos/OWNER/REPO/actions/oidc/customization/sub` (and your
numeric repository ID) before installing the policy. Because `kvm` is a direct
job in `.github/workflows/libvirt-kvm-aws-arm64.yml` rather than a reusable
workflow, scope the trust policy with `sub`, `repository_id`, `ref`, and
`workflow` (matching the workflow's top-level `name:`), not `job_workflow_ref`:

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Effect": "Allow",
      "Principal": {
        "Federated": "arn:aws:iam::<ACCOUNT_ID>:oidc-provider/token.actions.githubusercontent.com"
      },
      "Action": "sts:AssumeRoleWithWebIdentity",
      "Condition": {
        "StringEquals": {
          "token.actions.githubusercontent.com:aud": "sts.amazonaws.com",
          "token.actions.githubusercontent.com:sub": "repo:vicaya@11239/qeminga@1336322369:ref:refs/heads/main",
          "token.actions.githubusercontent.com:repository_id": "1336322369",
          "token.actions.githubusercontent.com:ref": "refs/heads/main",
          "token.actions.githubusercontent.com:workflow": "libvirt KVM smoke (AWS EC2 arm64 Spot)"
        }
      }
    }
  ]
}
```

**One-time AWS account prerequisite for Spot:** on an AWS account that has
never launched an EC2 Spot instance before, an account administrator must ensure
the `AWSServiceRoleForEC2Spot` service-linked role exists once (so the nightly
CI role keeps strictly EC2-only permissions with zero `iam:*` actions):

```sh
aws iam get-role --role-name AWSServiceRoleForEC2Spot >/dev/null 2>&1 \
  || aws iam create-service-linked-role --aws-service-name spot.amazonaws.com
```

**Minimum AWS IAM permissions policy** (EC2-only, zero `iam:*` / `iam:PassRole`,
zero S3/SSM; destructive actions scoped strictly to resources tagged
`qeminga-managed=true` and `qeminga-workflow=libvirt-kvm-aws-arm64`):

```json
{
  "Version": "2012-10-17",
  "Statement": [
    {
      "Sid": "ReadOnlyDiscovery",
      "Effect": "Allow",
      "Action": [
        "ec2:DescribeImages",
        "ec2:DescribeInstances",
        "ec2:DescribeInstanceTypes",
        "ec2:DescribeInstanceTypeOfferings",
        "ec2:DescribeSecurityGroups",
        "ec2:DescribeSubnets",
        "ec2:DescribeVpcs"
      ],
      "Resource": "*"
    },
    {
      "Sid": "CreateTaggedSecurityGroup",
      "Effect": "Allow",
      "Action": "ec2:CreateSecurityGroup",
      "Resource": "arn:aws:ec2:*:<ACCOUNT_ID>:security-group/*",
      "Condition": {
        "StringEquals": {
          "aws:RequestTag/qeminga-managed": "true",
          "aws:RequestTag/qeminga-workflow": "libvirt-kvm-aws-arm64"
        }
      }
    },
    {
      "Sid": "LaunchTaggedSpotInstance",
      "Effect": "Allow",
      "Action": "ec2:RunInstances",
      "Resource": [
        "arn:aws:ec2:*:<ACCOUNT_ID>:instance/*",
        "arn:aws:ec2:*:<ACCOUNT_ID>:volume/*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:RequestTag/qeminga-managed": "true",
          "aws:RequestTag/qeminga-workflow": "libvirt-kvm-aws-arm64"
        }
      }
    },
    {
      "Sid": "LaunchDependencies",
      "Effect": "Allow",
      "Action": [
        "ec2:CreateSecurityGroup",
        "ec2:RunInstances"
      ],
      "Resource": [
        "arn:aws:ec2:*:<ACCOUNT_ID>:vpc/*",
        "arn:aws:ec2:*:<ACCOUNT_ID>:subnet/*",
        "arn:aws:ec2:*:<ACCOUNT_ID>:network-interface/*",
        "arn:aws:ec2:*::image/*"
      ]
    },
    {
      "Sid": "TagCreatedResources",
      "Effect": "Allow",
      "Action": "ec2:CreateTags",
      "Resource": [
        "arn:aws:ec2:*:<ACCOUNT_ID>:security-group/*",
        "arn:aws:ec2:*:<ACCOUNT_ID>:instance/*",
        "arn:aws:ec2:*:<ACCOUNT_ID>:volume/*"
      ],
      "Condition": {
        "StringEquals": {
          "ec2:CreateAction": ["CreateSecurityGroup", "RunInstances"]
        }
      }
    },
    {
      "Sid": "ManageAndTeardownOwnedResources",
      "Effect": "Allow",
      "Action": [
        "ec2:AuthorizeSecurityGroupIngress",
        "ec2:DeleteSecurityGroup",
        "ec2:TerminateInstances"
      ],
      "Resource": [
        "arn:aws:ec2:*:<ACCOUNT_ID>:security-group/*",
        "arn:aws:ec2:*:<ACCOUNT_ID>:instance/*"
      ],
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/qeminga-managed": "true",
          "aws:ResourceTag/qeminga-workflow": "libvirt-kvm-aws-arm64"
        }
      }
    },
    {
      "Sid": "AttachOwnedSecurityGroupOnLaunch",
      "Effect": "Allow",
      "Action": "ec2:RunInstances",
      "Resource": "arn:aws:ec2:*:<ACCOUNT_ID>:security-group/*",
      "Condition": {
        "StringEquals": {
          "aws:ResourceTag/qeminga-managed": "true",
          "aws:ResourceTag/qeminga-workflow": "libvirt-kvm-aws-arm64"
        }
      }
    }
  ]
}
```

### Self-hosted KVM smoke lane & community runner setup (x86_64 and arm64)

`.github/workflows/libvirt-kvm.yml` (calling `.github/workflows/libvirt-kvm-lane.yml`
independently per architecture) exercises real hardware-accelerated KVM on
self-hosted `x86_64` and `aarch64` (`arm64`) Linux servers alongside the
hosted TCG and hosted `x86_64` KVM lanes:

- **Trust boundary:** `libvirt-kvm.yml` is triggered **only** via
  `workflow_dispatch` (never `pull_request`, `pull_request_target`, or
  comments), with `permissions: contents: read` and zero secrets passed to
  the self-hosted runner. Inside the reusable `libvirt-kvm-lane.yml` itself,
  every job requires `workflow_dispatch`, `refs/heads/main`, and caller
  `.github/workflows/libvirt-kvm.yml`; a fixed GitHub-hosted `verify` job
  (`ubuntu-24.04`) proves `target_rev` is a 40-hex commit reachable from
  `vicaya/qeminga` `refs/heads/main` before either `candidate` or `kvm`
  schedules, and `candidate` derives its hosted runner label
  (`ubuntu-24.04` / `ubuntu-24.04-arm`) from a fixed architecture mapping
  (never a caller input). The `candidate` job builds
  `cargo build --release --locked --features seccomp`, and the `kvm` job
  verifies the binary against
  `--expect-sha256 "${{ needs.candidate.outputs.sha256 }}"` with no Rust
  toolchain, no `apt-get`, and no `sudo` on the self-hosted runner.
- **Native KVM on both architectures:** `scripts/ci/libvirt-kvm-smoke.sh`
  (sharing candidate manifest/digest checks, pinned Ubuntu cloud image
  digests, and verified image fetch with `scripts/ci/libvirt-tcg-smoke.sh`
  via `scripts/ci/libvirt-smoke-common.sh`) boots a disposable guest with
  `<domain type='kvm'>` and `<cpu mode='host-passthrough' check='none'/>`
  (`x86_64`: `q35`, SeaBIOS, `<apic/>`; `aarch64`: `virt`, UEFI from
  `qemu-efi-aarch64` / `edk2-aarch64`, `<gic version='host'/>` to match
  GICv2 or GICv3 arm64 servers automatically), proves KVM via `virsh dumpxml`,
  HMP `info kvm` (`kvm support: enabled`), and the QEMU command line
  (`-accel kvm` / `accel=kvm`, refusing any TCG fallback), installs the
  candidate via `scripts/ci/libvirt-tcg-guest.sh`, runs
  `scripts/e2e-libvirt.sh`, and records `suite: "libvirt-kvm-smoke-v1"`
  with `accelerator: "kvm"`.
- **Unprivileged by default:** defaults to `QEMINGA_E2E_CONNECT=qemu:///session`
  with QEMU user-mode networking (`<interface type='user'>` via `libslirp`)
  and refuses to run as root in session mode.

### Setting up a community-donated KVM runner (`x86_64` or `arm64`)

Community members with a Linux KVM server (bare metal or nested-KVM VPS,
`x86_64` or `aarch64`/`arm64`, Ubuntu/Debian or Fedora/RHEL with systemd
and cgroup v2) can check readiness and provision a hardened runner with
`scripts/setup-kvm-runner.sh`.

**GitHub-side dispatch restriction is mandatory:** never register a donated
runner directly on public `vicaya/qeminga`. In `actions/runner`, action
preparation runs before `ACTIONS_RUNNER_HOOK_JOB_STARTED`, and steps with
`if: always()` or `if: failure()` still execute after a hook failure, so a
hook alone cannot keep untrusted jobs off the runner. Register the runner
against either:

1. **Private controller repository (default, #53):** a private repository
   containing `.github/workflows/libvirt-kvm.yml` and
   `.github/workflows/libvirt-kvm-lane.yml` (optionally pinning a 40-hex
   commit in `qeminga-target.rev`; otherwise resolving `vicaya/qeminga`
   `refs/heads/main`). `install` checks repository visibility and refuses
   public repositories (including `vicaya/qeminga`).
2. **Restricted organization runner group:** an organization runner group
   (`--org https://github.com/<org> --runner-group <GROUP> --allow-repo vicaya/qeminga`)
   restricted in GitHub's runner-group settings to the reviewed repository
   and workflow/ref.

```sh
# 1. Read-only check (architecture, /dev/kvm, cgroup v2, libvirt/QEMU, AAVMF on arm64, RAM/disk, DNS)
scripts/setup-kvm-runner.sh preflight

# 2. One-command hardened setup against the private controller repository
#    (prompts for the 1-hour GitHub registration token with hidden input, or
#    pass --token-file /path/to/mode-0600-token or --token-file -)
sudo scripts/setup-kvm-runner.sh install \
  --repo https://github.com/<owner>/qeminga-kvm-controller

# Alternative: restricted GitHub organization runner group
# sudo scripts/setup-kvm-runner.sh install \
#   --org https://github.com/<org> \
#   --runner-group <restricted-group> \
#   --allow-repo vicaya/qeminga

# Inspect active hardening score, policy, and logs:
scripts/setup-kvm-runner.sh status
journalctl -u qeminga-kvm-runner.service -f
```

For one-shot ephemeral runs, pass `--ephemeral` or (with a private `--repo`
controller) `--jitconfig-file /path/to/jitconfig` (mode `0600`; organization
JIT provisioning is refused because JIT blobs do not cryptographically bind
the GitHub runner group, and unbound JIT blobs omitting or emptying
`gitHubUrl` are refused in favor of `--token-file` / interactive token
registration because shared `actions.githubusercontent.com` endpoints do
not identify the repository; the single-use credential is decoded after
package installation supplies `jq`, validated for its exact matching
`gitHubUrl` and direct-child workspace path `$INSTALL_DIR/<name>` or exact
`$STATE_DIR/work`, delivered via systemd `LoadCredential=`, and removed
automatically on service stop). You can inspect the generated unit and
hooks before touching the host with `render-unit` and `render-hooks`.

### Security-by-default controls on donated runners

1. **Dedicated locked account (`qeminga-runner`) and scoped ownership:**
   system user with `/usr/sbin/nologin`, no `sudo`, no `libvirt`, `docker`,
   or `adm` group; only supplementary group `kvm` (to open `/dev/kvm`).
   `install` validates every ancestor component from `/` down to each
   managed directory (refusing symlinks, non-root owners, and group- or
   world-writable modes), refuses to adopt unrelated pre-existing accounts
   (or accounts in any group beyond `{qeminga-runner, kvm}`), unmanaged
   pre-existing directories, or existing systemd units (including vendor
   units) without a matching unit ownership record. It reserves a fresh
   config directory exclusively as root before creating the service account
   (rolling back both the empty directory and newly created account if the
   initial record cannot be written), claims each remaining top-level
   managed directory exclusively via `mkdir` and publishes fresh systemd
   units via hard link (`link(2)`) so concurrent creations or systemd mask
   symlinks (`/dev/null`) fail atomically without mutating foreign files,
   and records the provisioned UID/GID, dedicated non-overlapping paths,
   and per-resource acquisition markers (`OWNED_CONFIG_DIR`,
   `OWNED_STATE_DIR`, `OWNED_INSTALL_DIR`, `OWNED_HOOK_DIR`, `OWNED_UNIT`)
   in root-owned `/etc/qeminga-runner/install.env` (`0600`) immediately
   upon creation and before initializing contents
   (`RECORD_STATE=installing`, finalized to `installed` only after startup
   readiness succeeds unless `--no-start` is set), so an interrupted first
   install (including a failure while initializing state subdirectories)
   stays recoverable without ever claiming a unit name or directory created
   independently afterwards, stops an existing runner service only when
   owned by this installation, and creates runtime state subdirectories
   (`work/`, `images/`, `image-cache/`, etc.) as the unprivileged runner
   user rather than root.
2. **Unprivileged `qemu:///session` isolation:** installs only minimal
   session packages (`libvirt-daemon`, `libvirt-daemon-driver-qemu`,
   `libvirt-clients`, `qemu-system-x86` or `qemu-system-arm` +
   `qemu-efi-aarch64`, `qemu-utils`, `genisoimage`, `git`, `jq`, `curl`,
   `python3`); no `libvirt-daemon-system`, no host bridge, no `docker`, and
   no access to the donor's own `qemu:///system` VMs.
3. **Kernel-enforced systemd sandbox:** `NoNewPrivileges=yes`, empty
   `CapabilityBoundingSet=` / `AmbientCapabilities=`, `ProtectSystem=strict`,
   `ProtectHome=yes`, `PrivateTmp=yes`, `ProtectProc=invisible`,
   `DevicePolicy=closed` with `DeviceAllow=/dev/kvm rw` only,
   `RestrictNamespaces=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`,
   `RestrictRealtime=yes`, `SystemCallArchitectures=native`,
   `SystemCallFilter=@system-service` (blocking mount, module, reboot, swap,
   raw I/O, clock, and debug syscalls), `UMask=0077`, `KillMode=control-group`,
   and host-protecting bounds (`MemoryMax=80%`, `TasksMax=512`, optional
   `--cpu-quota`). (`MemoryDenyWriteExecute` is omitted because `.NET`,
   Node.js, and QEMU need JIT mappings.)
4. **Verified cgroup BPF egress firewall:** denies a unit-specific loopback
   sentinel (`127.255.255.254/32`), cloud instance metadata
   (`169.254.0.0/16`, `fe80::/10`, and AWS IPv6 IMDS `fd00:ec2::254/128`
   unconditionally, even with `--no-lan-deny`), multicast, and private LANs
   (`10.0.0.0/8`, `172.16.0.0/12`, `192.168.0.0/16`, `100.64.0.0/10`,
   `fc00::/7`) by default while allowing `127.0.0.0/9` (`127.0.0.1`,
   `systemd-resolved` at `127.0.0.53`) and `::1/128`. Because systemd
   silently skips `IPAddressDeny=` on hosts or containers without cgroup
   BPF firewalling (and excludes `ExecStartPre=` from
   `RestartPreventExitStatus=`), the unit uses `Type=notify` with
   `NotifyAccess=main` and `TimeoutStartSec=60s`: the root-owned
   main-process launcher (`run-runner.sh` or `run-jit.sh`) invokes
   `check-egress-firewall.sh` before signaling `READY=1` as MainPID and
   `exec`'ing the runner listener (stripping `NOTIFY_SOCKET`). That check
   runs `/usr/bin/python3` in isolated mode (`-I -S`) under `env -i` so
   runner-writable `HOME` / user-site configuration cannot influence the
   verdict, proves this unit's cgroup BPF policy rejects the loopback
   sentinel (`127.255.255.254`), IMDS, and configured private LANs with
   `EPERM` (distinguishing unit policy from host-wide IMDS blocks), and
   exits `78` directly in the main process without sending `READY=1` so
   `systemctl start` / `install` fails immediately and
   `RestartPreventExitStatus=78` stops restarts on unsupported hosts.
   Because QEMU runs in the same cgroup, disposable guest VMs inherit the
   same block. Hosts with a private DNS resolver can pass
   `--allow-ip <ip>/32` (IMDS ranges, the loopback sentinel, and default
   routes are always refused).
5. **Host-enforced pre- and post-job hooks (defense-in-depth):** root-owned
   `/usr/local/libexec/qeminga-runner/hook-job-{started,completed}.sh`
   wired via systemd `Environment=` and configured by root-owned
   `/etc/qeminga-runner/policy.env` (`0640`). As a second check behind
   GitHub-side repo/runner-group restriction, `hook-job-started.sh`
   enforces exact whole-string allowlists on `GITHUB_REPOSITORY`,
   `GITHUB_EVENT_NAME` (default `workflow_dispatch` only; `pull_request`
   and `pull_request_target` are unconditionally refused), `GITHUB_REF`
   (default `refs/heads/main`), `GITHUB_WORKFLOW_REF` (default
   `.github/workflows/libvirt-kvm.yml`), and optional `--allow-actor`, plus
   checks `/dev/kvm` and stale `qeminga-e2e-*` domains. After every job,
   `hook-job-completed.sh` destroys/undefines any stray `qeminga-e2e-*`
   session domains (leaving unrelated domains alone and keeping disks if
   state is unknown), anchors image verification and recursive same-mount
   run-directory and `WORK_DIR` removal strictly to their trusted parent
   FDs via kernel `O_PATH | O_DIRECTORY | O_NOFOLLOW` ancestor traversal
   (supporting search-only `0711` parents), requires a non-empty
   `STATE_VOL` / `INSTALL_VOL` volume fingerprint recorded in root-owned
   `policy.env` (failing closed on legacy empty values and directing to
   `migrate-record --confirm-volumes`), verifies the opened parent FD
   against that unprivileged-verifiable fingerprint (matching filesystem
   type, filesystem-relative root path, `/dev/disk/by-uuid` UUID or mount
   source, and `f_fsid` — tolerating systemd's own `ProtectSystem=strict`
   self-bind-mounts while failing closed on parent overmounts or
   replacement bind mounts), plus `O_RDONLY | O_DIRECTORY | O_NOFOLLOW` on
   the enumerated directory and `/proc/self/mountinfo` +
   `/proc/self/fdinfo` `mnt_id` verification (so symlinks, cross-device
   mounts, and same-filesystem bind mounts — whether directly at
   `WORK_DIR`/`$STATE_DIR/images` or beneath them — fail closed without
   touching external targets), restricts `WORK_DIR` to exact
   `$STATE_DIR/work` or a single non-reserved child under `$INSTALL_DIR`,
   and keeps the SHA-256-verified image cache.
6. **Pinned, read-only runner binaries & safe update/reinstall/uninstall:**
   downloads official `actions/runner` over HTTPS TLS 1.2+ and checks the
   pinned SHA-256 digest for `linux-x64` or `linux-arm64` before
   extraction into a private `0700` root-owned sibling staging tree
   (`.qeminga-extract.*/payload`), where internal archive hard links are
   materialized into independent `st_nlink == 1` files, special files are
   refused, `bin/installdependencies.sh` executes FD-pinned relative to
   the staging descriptor (`./bin/installdependencies.sh`) without reopening
   pathnames in the live tree, and verified entries are published
   atomically via `rename(2)` into a volume-verified directory FD.
   `install`, `update`, `migrate-record`, and `uninstall` serialize
   overlapping invocations for the same `--config-dir` with an exclusive
   root-owned `flock` under `/run/.qeminga-runner.locks` (a hidden path
   outside the service `RuntimeDirectory=` namespace, with explicit
   collision checks against `--service` and any custom `QEMINGA_LOCK_DIR`)
   before reading `install.env`. Fresh installs write a durable
   `RECORD_STATE=user-pending` record with a unique `INSTALL_ID` before
   `useradd`, stamp `qeminga-runner-<INSTALL_ID>` into the new account's
   GECOS (verified via strict `getent passwd` lookup alongside numeric
   UID/GID across bootstrap, `install`, `update`, and `uninstall`, so an
   unavailable lookup or unrelated/recycled-UID account is never adopted,
   modified, or purged while legacy records without `INSTALL_ID` remain
   distinguishable during migration), record each owned path's backing
   volume fingerprint (`VOL_*`) using unprivileged-verifiable
   `/proc/self/mountinfo` + `/dev/disk/by-uuid` (never root-only `blkid`)
   or mount source + kernel `fstatvfs` `f_fsid` (catching directory
   overmounts and reusable `/dev/sdX` device names while ensuring the
   unprivileged cleanup hook agrees with the installer), enforce
   mount-bounded and strict `st_nlink == 1` ownership changes
   (`fs_ops safe-chown-tree` / `safe-chown-file`, rejecting multiply linked
   files and special files on both scan and still-open `os.fchown` FDs),
   render managed hooks, launchers, `policy.env`, `jitconfig`,
   `install.env`, and updated units completely to private sibling temp
   files and check producer exit status before `fsync`ing the staged file,
   calling mount-checked `rename(2)`, and `fsync`ing the parent directory
   (`fs_ops replace-file`, never piping concurrent producers or
   opening/truncating an existing destination file), and publish fresh
   systemd units with `ln -T` so an existing file, mask symlink, or
   directory destination fails closed. Registration tokens are refused on
   the command line (`--token` is rejected) and passed solely via the
   inherited `ACTIONS_RUNNER_INPUT_TOKEN` environment variable. Reinstalls
   require non-empty recorded `VOL_*` fingerprints for every owned
   directory and owned systemd unit (directing legacy empty records and
   preceding phased journals to `migrate-record --confirm-volumes` before
   downloading, stopping the service, or mutating files), check owned
   directories/unit for active mounts upfront, and inspect existing
   `.runner` registrations before stopping the service: matching persistent
   registrations are reused, incompatible ones are refused, provisioning
   `--jitconfig-file` refuses any leftover `.runner`/`.credentials`/
   `.credentials_rsaparams`/`.path`, and in-place persistent re-enrollment
   (`config.sh --replace`) over an already-`installed` runner lacking a
   matching `.runner` (including when the runner directory itself was
   deleted on the recorded volume) is refused — run
   `sudo scripts/setup-kvm-runner.sh uninstall --config-dir <dir>` (with
   `--token-file` when an executable local `config.sh` is still present to
   run `config.sh remove`; if the runner directory or `config.sh` is gone,
   `uninstall` clears local state and reports the recorded runner name and
   target so you can remove the registration manually in the repository or
   organization's **Settings → Actions → Runners** on GitHub) before
   re-enrolling so remote GitHub registration state is never mutated without
   rollback. For an existing
   owned `installed` runner, reinstall downloads, stages, validates, and
   prepares dependencies for the replacement bundle, durably journals
   `UPDATE_PHASE=preparing` with the verified stage and backup directory
   identities BEFORE copying pre-reinstall `policy.env`, `jitconfig`,
   hooks, launcher, and systemd unit (bytes, modes, and ownership) into the
   verified backup container (so a crash mid-snapshot is cleanly prunable
   by retrying `install`, `update`, or `uninstall` without touching
   originals), advances to `UPDATE_PHASE=publishing`, and shares `update`'s
   recoverable transactional replacement — restoring both binaries and
   snapshotted config/policy/unit (retaining `cfg_old/` and
   `config-manifest.json` until `UPDATE_PHASE=restored` is durably saved,
   with `systemctl daemon-reload`) before restarting the previous release
   if publication or service startup fails. Auto-updates are disabled by
   default (`--disableupdate`) so runner binaries stay kernel-read-only;
   GitHub requires runner updates within 30 days of a new release — update
   cleanly with `sudo scripts/setup-kvm-runner.sh update` (which requires a
   valid root-owned `install.env` in `installed` state — or retries an
   interrupted `updating` record — with non-empty recorded
   `VOL_INSTALL_DIR` and `VOL_UNIT`, directing legacy empty records,
   legacy pre-phase `updating` records, and preceding `376eed2`-format
   phased journals to `migrate-record --confirm-volumes` before download or
   service stop; verifies live numeric UID/GID, `INSTALL_ID` marker,
   recorded backing volumes, absence of nested mounts, and a working
   `systemctl` client / confirmed service state for any owned unit both
   before and after download; stages, sanitizes, and validates the complete
   bundle in a private `0700` sibling before stopping the service; records
   `UPDATE_PHASE=publishing`, the original `UPDATE_WAS_ACTIVE`, and both
   `.qeminga-extract.*` stage and `.qeminga-update-backup.*` backup paths
   with reboot/remount-surviving directory identities binding parent/target
   inodes, persistent volume fingerprint, and a root-owned `0600`
   `.qeminga-tx-id` marker published atomically via temp file + `fsync` +
   `link` in `install.env` (preserving recorded containers in exit traps if
   post-rename directory `fsync` fails or the journal cannot be read);
   publishes `manifest.json` atomically via
   `manifest.json.tmp` + `fsync` + `rename`, moves live entries into the
   verified backup container and `fsync`s the backup before placing
   replacements, and `fsync`s all published package files and directories
   before returning; keeps the complete backup through permission locking
   and service activation so a startup failure rolls back and restarts the
   previous release; durably records `UPDATE_PHASE=committed` after
   startup succeeds — or after permission locking with `--no-start` —
   BEFORE pruning the backup (enforcing `euid`/`0700` ownership and syncing
   the emptied container before unlinking `.qeminga-tx-id` last); and on
   retrying an `updating` record durably re-saves `preparing`, `committed`,
   or `restored` phases before pruning any backup (preserving backups across
   persistent config-directory sync errors), prunes an interrupted
   `preparing` stage/snapshot without touching live files, finishes pruning
   a `committed` backup without rolling back, or confirms any active owned
   service is stopped first (in both `publishing` and `restored` recovery,
   before re-locking permissions and while retaining restart intent),
   reclaims the recorded stage, restores the verified `publishing` backup
   (retaining the verified backup container and config blobs on disk until
   `UPDATE_PHASE=restored` is durably saved, and only then pruning it with
   parent-directory `fsync` — retrying the parent `fsync` on absent-path
   retries as well), re-locks permissions, reloads systemd, and preserves
   `UPDATE_WAS_ACTIVE`; and refuses mismatched flags, or opt in to GitHub
   self-updates with `--allow-auto-update`). Deliberate fail-closed
   exception to automatic container verification and pruning: every stage
   and backup verification or removal requires a matching `.qeminga-tx-id`
   marker rather than accepting or auto-removing a markerless directory
   (which cannot be reliably distinguished from filesystem inode reuse
   after removal). If recovery or cleanup stops with
   `missing transaction identity marker '.qeminga-tx-id' (leaving for inspection)`,
   preserve `install.env` untouched and check both `UPDATE_PHASE` in
   `install.env` and whether the diagnostic names a staging container
   (`.qeminga-extract.*`) or a backup container
   (`.qeminga-update-backup.*`). When `UPDATE_PHASE=publishing` and the
   diagnostic names the backup container, do **not** move or delete it:
   both `update` and `uninstall` require that backup and its contents at
   its recorded path to restore the previous installation, so keep the
   backup intact for restoration. Only when the container's sole remaining
   operation is pruning — any staging container, or a backup container in
   `preparing`, `committed`, or `restored` (for example if a crash stopped
   after unlinking `.qeminga-tx-id` and before `rmdir`, leaving rollback to
   retain the reference in `UPDATE_PHASE=restored`) — inspect the directory
   to confirm nothing needs to be kept, set it aside (for example `mv` it
   to an inspection path, or `rmdir` it once confirmed empty), and then
   re-run `sudo scripts/setup-kvm-runner.sh update` or `uninstall` so
   recovery syncs the parent directory and finishes cleanly.
   Operators upgrading legacy empty/4-field or verified root-only `blkid`
   UUID `VOL_*` records, pre-marker managed accounts, pre-phase `updating`
   journals, or preceding `376eed2`-format phased journals (using 7-field
   `p_dev/p_ino/p_mnt/t_dev/t_ino/t_mnt/vol` identities) can run
   `sudo scripts/setup-kvm-runner.sh migrate-record --confirm-volumes`
   and/or `--confirm-account-marker` after confirming the host storage and
   account (`migrate-record` refuses `user-pending` records, failed
   `getent passwd` lookups, mismatched legacy or strong UUID/fsid volumes,
   absent owned paths, and any non-empty GECOS including comma-separated
   contact metadata; upgrades legacy pre-phase `updating` records to
   `UPDATE_PHASE=restored` when `UPDATE_BACKUP_DIR` is empty or atomically
   publishes and container-`fsync`s `.qeminga-tx-id` and
   `UPDATE_PHASE=publishing` + `UPDATE_BACKUP_ID` after verifying a
   root-owned `0700` same-volume backup container;
   atomically verifies preceding `376eed2` `publishing`/`committed`/
   `restored` stage and backup containers on the same open directory
   descriptor and atomically publishes/syncs `.qeminga-tx-id` (including
   container `fsync` on reuse retries) while preserving `UPDATE_PHASE` —
   or, for a `376eed2` `committed` journal whose backup was already pruned
   before `RECORD_STATE=installed` was written, verifies the recorded
   parent inode and backing volume and finalizes the completed transaction
   as `installed`; checks moved `STAGED_*` payloads before vacated public
   paths during interrupted `partial-uninstall` recovery across all four
   slots — and when a released `OWNED_*=0` slot's `STAGED_*` directory was
   already deleted before clearing `STAGED_*`, verifies its recorded legacy
   volume fingerprint against the trusted parent directory after confirming
   no mount exists at or under the absent path; persists any newly
   generated `INSTALL_ID` to `install.env` before invoking `usermod` so
   interrupted attempts stay idempotent on retry; and refreshes
   `STATE_VOL`/`INSTALL_VOL` in `policy.env`). Remove only resources owned
   by the recorded installation with
   `sudo scripts/setup-kvm-runner.sh uninstall [--token-file PATH] [--purge-user]`
   (which requires a working `systemctl` client, verifies that systemd
   resolves the service name to the installation's recorded local unit
   fragment rather than a same-name vendor unit in another search-path
   directory, and confirms deactivation of any owned unit before restoring a
   `publishing` backup — then reconciles any interrupted `updating` phase via
   the shared durable journal-write-before-prune sequence, durably saving
   recovered `preparing`/`committed`/`restored` phases (including the
   decision to discard a `publishing` backup when the live runner directory
   is absent on the recorded volume) before pruning verified stage/backup
   containers — and **after** backup restoration and pruning confirms the
   owned unit is both stopped and disabled across persistent and `--runtime`
   scopes, checking `systemctl disable`, `systemctl --runtime disable` when
   runtime enablement is present, `is-enabled`, and absence of
   `.wants`/`.requires`/`.upholds` links before running guest domain cleanup,
   deregistration, or resource removal: if stopping fails before a
   `publishing` restore, the backup and `UPDATE_PHASE=publishing` journal
   stay untouched; if disabling fails afterward, backup restoration/pruning
   has already completed and `install.env` (with `OWNED_UNIT=1` and
   `UPDATE_PHASE=restored` when recovering from `updating`), the unit file,
   and all owned runner/state/hook/config directories remain on disk for
   retry; emits a manual **Settings → Actions → Runners** diagnostic naming
   the recorded runner and target before discarding local state whenever
   executable `config.sh` is unavailable for deregistration, directs legacy
   pre-phase and preceding `376eed2` phased `updating` records to
   `migrate-record --confirm-volumes`, and shares the same user, volume,
   and mount checks BEFORE any `runuser`, `chown`, service stop, or token
   handoff — leaving `install.env` intact on mismatch — stages and runs the
   current installer's own domain-only cleanup logic with a minimal
   `STATE_DIR`/`IMAGES_DIR`/`STATE_VOL` policy over a private temporary runtime dir once `OWNED_UNIT=0`, fails closed in the fallback
   path when `runuser` or the service account is unavailable and
   `$STATE_DIR/images` cannot be verified clean without following symlinks
   or crossing a mount, verifies each owned or staged path's recorded
   `VOL_*` backing volume before accepting absence as deleted or modifying
   it, refuses to stage or delete across any active mount or
   same-filesystem bind mount via `/proc/self/mountinfo` and kernel
   `fdinfo` `mnt_id`, moves each owned unit or directory via pure
   `rename(2)` (no copy-and-delete fallback on `EXDEV`) into a private
   root-only `0700` `.qeminga-removing.*` staging container recorded in
   `STAGED_*` before clearing `OWNED_*=0` and reloading systemd — refusing
   to purge the service account or remove `install.env` until every staged
   container is confirmed deleted so failed deletions stay recoverable on
   retry without touching replacement paths — preserves `$STATE_DIR/images`
   and `$STATE_DIR/.config` if session domain cleanup cannot confirm
   domains are gone, and when run without `--purge-user` retains a minimal
   `RECORD_STATE=user-only` UID/GID/marker record in
   `/etc/qeminga-runner/install.env` so a later default reinstall or
   `uninstall --purge-user` recognizes the surviving managed account).

### Running the KVM smoke script locally (unprivileged)

On any `x86_64` or `aarch64` Linux host where your account is in the `kvm`
group and `libvirt-daemon`, `libvirt-daemon-driver-qemu`, `libvirt-clients`,
`qemu-system-{x86,arm}` (plus `qemu-efi-aarch64` on arm64), `qemu-utils`,
`genisoimage`, `jq`, and `curl` are installed:

```sh
cargo build --release --locked --features seccomp
sha=$(git rev-parse HEAD)
scripts/ci/libvirt-kvm-smoke.sh manifest --out /tmp/candidate --binary target/release/qeminga \
  --arch "$(uname -m)" --source-sha "$sha" --version 0.1.0 --run-id 1 --run-attempt 1 --runner local
scripts/ci/libvirt-kvm-smoke.sh run --arch "$(uname -m)" --candidate /tmp/candidate \
  --source-sha "$sha" --run-id 1 --run-attempt 1 --out /tmp/kvm-out \
  --expect-sha256 "$(sha256sum target/release/qeminga | cut -d' ' -f1)"
scripts/ci/libvirt-kvm-smoke.sh cleanup --arch "$(uname -m)" --run-id 1 --run-attempt 1
```

## Manual run on a KVM host

### VM recipe

1. **Guest image.** Any Linux 5.4+ cloud image with systemd (Debian 12,
   Fedora 40, Ubuntu 24.04). ext4 or XFS root.
2. **Channel.** The domain XML needs the guest-agent virtio-serial port:

   ```xml
   <channel type='unix'>
     <source mode='bind'/>
     <target type='virtio' name='org.qemu.guest_agent.0'/>
   </channel>
   ```

   `virt-install --channel unix,mode=bind,target_type=virtio,name=org.qemu.guest_agent.0`
   adds it; most cloud-image workflows already have it because
   `qemu-guest-agent` is preinstalled.
3. **Install qeminga in the guest** (replacing `qemu-guest-agent`):

   ```sh
   cargo build --release --locked --features seccomp
   scp -r target/release/qeminga packaging/ guest:/tmp/
   # in the guest, as root:
   systemctl disable --now qemu-guest-agent.service
   install -m 0755 /tmp/qeminga /usr/bin/qeminga
   install -m 0644 /tmp/packaging/sysusers.d/qeminga.conf /usr/lib/sysusers.d/ && systemd-sysusers
   install -m 0644 /tmp/packaging/udev/99-qeminga.rules /etc/udev/rules.d/
   udevadm control --reload && udevadm trigger --subsystem-match=virtio-ports
   install -d /etc/qeminga && install -m 0644 /tmp/packaging/config.toml /etc/qeminga/
   install -m 0644 /tmp/packaging/systemd/qeminga.service /usr/lib/systemd/system/
   systemctl daemon-reload && systemctl enable --now qeminga.service
   journalctl -u qeminga -n 5     # expect the JSON "startup" and "channel_open" records
   ```

   See `packaging/README.md` for the same steps with explanations.

4. **Run the script from the host:**

   ```sh
   scripts/e2e-libvirt.sh [--connect qemu:///system] [--no-shutdown] <domain>
   ```

   It exits non-zero unless `virsh domfsfreeze`, `virsh domfsthaw`,
   `virsh domifaddr --source agent` and `virsh shutdown --mode agent`
   all succeed (plus `guest-info`, `guest-ping`, `guest-get-osinfo`,
   `domfsinfo`, and a check that `guest-exec` is refused). Attach its
   output to the pull request that changes protocol-facing code.

### What a passing run looks like

```
qeminga libvirt interoperability run: 2026-09-03T10:00:00Z domain=qeminga-test host=...
== guest-ping: virsh qemu-agent-command qeminga-test {"execute":"guest-ping"}
{"return":{}}
-- ok: guest-ping
...
== domfsfreeze: virsh domfsfreeze qeminga-test
Froze 1 filesystem(s)
-- ok: domfsfreeze
...
RESULT: PASS (AC16)
```

## Privileged tests locally

The enforced build, which is what CI gates on (AC15):

```sh
eval "$(sudo scripts/ci/mk-loop-fs.sh setup)"
sudo -E cargo test \
  --features seccomp,suspend_ram,test-fakes \
  --locked -- --ignored --test-threads=1 privileged_
sudo scripts/ci/mk-loop-fs.sh teardown
```

`--all-features` would build the `seccomp-log` filter, which only logs
unlisted syscalls instead of killing the process; that compatibility run
is a separate, clearly labelled step:

```sh
sudo -E cargo test --all-features --locked -- --ignored --test-threads=1 privileged_   # seccomp-log build: logs, does not enforce
```

The privileged E2E tests create a `qeminga` account requirement: when
run as root the daemon drops to it, so the account must exist
(`systemd-sysusers packaging/sysusers.d/qeminga.conf`).

## Fuzzing locally

```sh
cargo install cargo-fuzz
cargo +nightly fuzz run frame_decoder -- -max_total_time=60
```

## Coverage locally

```sh
rustup component add llvm-tools-preview
cargo install cargo-llvm-cov --locked
scripts/ci/coverage.sh                 # same command as CI; reports in target/coverage/
cargo llvm-cov --features seccomp-log,suspend_ram,test-fakes --locked --html   # target/llvm-cov/html/index.html
```

`scripts/ci/coverage.sh` runs every unprivileged suite under
`cargo llvm-cov`, writes `lcov.info`, `coverage.json` and `coverage.log`,
then `scripts/ci/coverage-gate.py` removes each file's inline
`#[cfg(test)] mod tests` block and the test-support files named by
`COVERAGE_EXCLUDE` (default `src/kernel/fake.rs`, the scripted kernel
double the end-to-end suite runs against) from the LCOV
(`lcov-production.info`, a line and branch report without function
records) and applies the floor (`COVERAGE_FLOOR_LINES`, 85 %) to the
remaining **production lines**; `coverage-summary.md` and
`coverage-summary.json` carry both figures and name the excluded files.
The gate requires the inline test module to be the last item of its
file, which every module here follows.

The measurement uses the seccomp logging build (`COVERAGE_FEATURES`):
the LLVM profile runtime calls `prctl(2)` with an argument other than
`PR_SET_NAME`, which the production filter kills, so an enforced
instrumented daemon never writes its profile. The privileged tests are
`#[ignore]`d and therefore not counted; the kernel shim, the capability
drop and the seccomp installer are the files with the lowest figures for
that reason. CI publishes the numbers as badges on the `badges` branch
(`scripts/ci/publish-badges.sh`, rendered by `scripts/ci/badge.sh`) and
then checks that the rendered README serves them as SVG images
(`scripts/ci/verify-badges-render.sh`). The publisher only publishes
figures for the current tip of their source branch (checked before
generating and before every push), so a slow run for an older commit
never overwrites a newer one's badges; overlapping writers of the badges
branch are resolved by regenerating on the fetched tip and retrying.

## AI maintenance workflow

The nightly AI maintenance workflow (`.github/workflows/ai-maintenance.yml`)
is developer tooling and does not touch the daemon. Its scripts have an
offline self-test that uses fake provider adapters, fake `gh` and `docker`
commands and a local remote, so it needs no network or API keys.
`tests/ai_maintenance.rs` runs it as part of `cargo test`, along with checks
on the workflow's isolation properties:

```sh
.github/actions/ai-maintenance/test/selftest.sh
```

With `--docker`, the self-test runs attempts in real containers instead: a
probe inside an attempt looks for the other attempts' keys in every file and
process it can see, and for the runner's files. It needs a Docker daemon and
network access to build the image, so it runs in the privileged suite as
`privileged_ai_maintenance_attempts_see_only_their_own_key`:

```sh
.github/actions/ai-maintenance/test/selftest.sh --docker
```

With `--image`, it builds the agent's image with the workflow's
`container-setup` (this repository's Rust toolchain and `python3`) and runs
repository checks in an attempt there as the agent's user. It takes several
minutes and runs in the privileged suite as
`privileged_ai_maintenance_image_runs_the_repository_checks`. Behind a
TLS-intercepting proxy, point `AI_SELFTEST_IMAGE` at a base image that
trusts the proxy's CA:

```sh
.github/actions/ai-maintenance/test/selftest.sh --image
```

Setup, the key-pool format and the security model are in
`.github/actions/ai-maintenance/README.md`.
