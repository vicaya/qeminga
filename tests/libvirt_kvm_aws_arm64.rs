//! Nightly AWS EC2 arm64 Spot KVM smoke lane (`.github/workflows/libvirt-kvm-aws-arm64.yml`
//! and `scripts/ci/libvirt-kvm-aws-arm64.sh`):
//!
//! - Uses AWS OIDC workload identity federation (`aws-actions/configure-aws-credentials`
//!   with `role-to-assume`, zero static AWS keys, `id-token: write` scoped strictly to
//!   the AWS orchestrator job).
//! - Skips cleanly when `AWS_KVM_ARM64_ROLE_ARN` is not configured.
//! - Runs nightly (`schedule`) only when `main` has non-docs-only changes since the last
//!   passing arm64 KVM run, and supports manual `workflow_dispatch`.
//! - Supports region (`AWS_KVM_ARM64_REGION` / `inputs.region`) and instance type
//!   (`AWS_KVM_ARM64_INSTANCE_TYPE` / `inputs.instance_type`, single or comma-separated
//!   fallback list) configuration.
//! - Provisions an ephemeral one-time arm64 Spot EC2 instance (zero IAM instance profile,
//!   IMDSv2 required with hop limit 1, ephemeral per-run Ed25519 client and host keys,
//!   temporary `${RUNNER_IP}/32:22` security group, 70-minute dead-man self-termination
//!   timer), runs `scripts/ci/libvirt-kvm-smoke.sh` unprivileged under `qemu:///session`,
//!   extracts only allowlisted regular evidence files, verifies the passing report locally,
//!   and unconditionally tears down the EC2 instance and security group.
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

use std::io::Write;
use std::os::unix::fs::{MetadataExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::process::{Command, Output, Stdio};

const SHA_A: &str = "1111111111111111111111111111111111111111";
const SHA_B: &str = "2222222222222222222222222222222222222222";
const DIGEST: &str = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
const VALID_ROLE_ARN: &str = "arn:aws:iam::123456789012:role/qeminga-kvm-arm64-ci";

fn root() -> &'static Path {
    Path::new(env!("CARGO_MANIFEST_DIR"))
}

fn aws_script() -> PathBuf {
    root().join("scripts/ci/libvirt-kvm-aws-arm64.sh")
}

fn aws_workflow_path() -> PathBuf {
    root().join(".github/workflows/libvirt-kvm-aws-arm64.yml")
}

fn aws_workflow() -> String {
    let path = aws_workflow_path();
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

fn text(out: &Output) -> String {
    format!(
        "{}{}",
        String::from_utf8_lossy(&out.stdout),
        String::from_utf8_lossy(&out.stderr)
    )
}

fn require_jq() {
    let ok = Command::new("jq")
        .arg("--version")
        .output()
        .is_ok_and(|o| o.status.success());
    assert!(
        ok,
        "jq is required by scripts/ci/libvirt-kvm-aws-arm64.sh and these tests"
    );
}

fn private_tempdir() -> tempfile::TempDir {
    tempfile::Builder::new()
        .permissions(std::fs::Permissions::from_mode(0o700))
        .tempdir()
        .unwrap()
}

fn write_executable(path: &Path, content: &str) {
    std::fs::write(path, content).unwrap();
    std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o755)).unwrap();
}

fn run_aws_script(args: &[&str], env: &[(&str, &str)], bin_dir: Option<&Path>) -> Output {
    let mut cmd = Command::new("bash");
    cmd.arg(aws_script()).args(args);
    if let Some(bin) = bin_dir {
        let path = format!(
            "{}:{}",
            bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        cmd.env("PATH", path);
    }
    for (k, v) in env {
        cmd.env(k, v);
    }
    cmd.output().unwrap()
}

fn job<'a>(text: &'a str, name: &str) -> &'a str {
    let key = format!("\n  {name}:\n");
    let start = text.find(&key).unwrap_or_else(|| panic!("no job {name}")) + 1;
    let body = &text[start + key.len() - 1..];
    let end = body
        .lines()
        .scan(0, |offset, line| {
            let at = *offset;
            *offset += line.len() + 1;
            Some((at, line))
        })
        .find(|(_, line)| {
            line.starts_with("  ")
                && !line.starts_with("   ")
                && line.trim_end().ends_with(':')
                && !line.trim_start().starts_with('#')
        })
        .map_or(body.len(), |(at, _)| at);
    &text[start..start + key.len() - 1 + end]
}

fn parse_kv_file(path: &Path) -> std::collections::BTreeMap<String, String> {
    let content = std::fs::read_to_string(path).unwrap_or_default();
    let mut map = std::collections::BTreeMap::new();
    for line in content.lines() {
        if let Some((k, v)) = line.split_once('=') {
            map.insert(k.to_owned(), v.to_owned());
        }
    }
    map
}

fn isolate_git(cmd: &mut Command) {
    let vars_out = Command::new("git")
        .args(["rev-parse", "--local-env-vars"])
        .output()
        .unwrap();
    assert!(vars_out.status.success());
    for var in String::from_utf8(vars_out.stdout).unwrap().lines() {
        cmd.env_remove(var);
    }
    cmd.env("GIT_CONFIG_GLOBAL", "/dev/null")
        .env("GIT_CONFIG_NOSYSTEM", "1")
        .env("GIT_CONFIG_COUNT", "1")
        .env("GIT_CONFIG_KEY_0", "core.excludesFile")
        .env("GIT_CONFIG_VALUE_0", "/dev/null");
}

fn git_run(dir: &Path, args: &[&str]) -> String {
    let mut cmd = Command::new("git");
    isolate_git(&mut cmd);
    let out = cmd
        .arg("-C")
        .arg(dir)
        .args(["-c", "user.name=t", "-c", "user.email=t@example.invalid"])
        .args(args)
        .output()
        .unwrap();
    assert!(out.status.success(), "git {args:?} failed:\n{}", text(&out));
    String::from_utf8(out.stdout).unwrap().trim().to_owned()
}

#[test]
fn aws_arm64_kvm_workflow_uses_oidc_spot_config_and_hardened_evidence_pipeline() {
    let wf = aws_workflow();

    // Strict YAML syntax validation when Ruby Psych is available.
    let has_ruby = Command::new("ruby")
        .args(["-ryaml", "-e", "exit 0"])
        .output()
        .is_ok_and(|o| o.status.success());
    if has_ruby {
        let out = Command::new("ruby")
            .args(["-ryaml", "-e", "YAML.load_file(ARGV[0])"])
            .arg(aws_workflow_path())
            .output()
            .unwrap();
        assert!(out.status.success(), "invalid YAML:\n{}", text(&out));
    }

    // Nightly schedule + manual dispatch only; NEVER pull_request or pull_request_target.
    let on_start = wf.find("\non:\n").unwrap();
    let on_end = wf.find("\npermissions:").unwrap();
    let trigger_block = &wf[on_start..on_end];
    assert!(trigger_block.contains("schedule:\n"), "{trigger_block}");
    assert!(trigger_block.contains("cron:"), "{trigger_block}");
    assert!(
        trigger_block.contains("workflow_dispatch:\n"),
        "{trigger_block}"
    );
    for forbidden in ["pull_request", "pull_request_target", "issue_comment"] {
        assert!(
            !trigger_block.contains(forbidden),
            "AWS OIDC workflow must never trigger on {forbidden}:\n{trigger_block}"
        );
    }
    assert!(
        trigger_block.contains("region:") && trigger_block.contains("instance_type:"),
        "workflow_dispatch must expose region and instance_type inputs:\n{trigger_block}"
    );
    assert!(
        trigger_block.contains("only_if_changed:"),
        "workflow_dispatch should expose only_if_changed option:\n{trigger_block}"
    );

    // Least-privilege top-level permissions and serialized concurrency without cancellation.
    assert!(
        wf.contains("\npermissions: {}\n"),
        "top-level permissions must be empty:\n{wf}"
    );
    assert!(
        wf.contains("cancel-in-progress: false"),
        "must not cancel an active Spot instance mid-lifecycle:\n{wf}"
    );
    assert!(
        !wf.contains("self-hosted"),
        "AWS Spot workflow must run orchestrator on GitHub-hosted runners:\n{wf}"
    );

    // No static AWS access keys anywhere in the workflow.
    for forbidden in ["aws-access-key-id", "aws-secret-access-key"] {
        assert!(
            !wf.contains(forbidden),
            "must use OIDC WIF assume-role, never {forbidden}:\n{wf}"
        );
    }

    // Gate job: read-only, no id-token: write, skips when AWS_KVM_ARM64_ROLE_ARN is absent,
    // supports vars + inputs for region and instance_type, checks main changes on schedule.
    let gate = job(&wf, "gate");
    assert!(gate.contains("runs-on: ubuntu-24.04\n"), "{gate}");
    assert!(gate.contains("contents: read"), "{gate}");
    assert!(gate.contains("actions: read"), "{gate}");
    assert!(
        !gate.contains("id-token:"),
        "gate job must not request id-token permission:\n{gate}"
    );
    assert!(gate.contains("persist-credentials: false"), "{gate}");
    assert!(gate.contains("fetch-depth: 0"), "{gate}");
    assert!(
        gate.contains("secrets.AWS_KVM_ARM64_ROLE_ARN")
            && gate.contains("vars.AWS_KVM_ARM64_ROLE_ARN"),
        "gate must check secret or variable AWS_KVM_ARM64_ROLE_ARN:\n{gate}"
    );
    assert!(gate.contains("vars.AWS_KVM_ARM64_REGION"), "{gate}");
    assert!(gate.contains("vars.AWS_KVM_ARM64_INSTANCE_TYPE"), "{gate}");
    assert!(
        gate.contains("scripts/ci/libvirt-kvm-aws-arm64.sh check-config"),
        "{gate}"
    );
    assert!(
        gate.contains("scripts/ci/libvirt-kvm-aws-arm64.sh should-run"),
        "{gate}"
    );

    // Candidate build job: native ubuntu-24.04-arm, gated on main + should_run,
    // production release build only, digest anchored via job output, no id-token.
    let build = job(&wf, "candidate");
    assert!(build.contains("needs: gate"), "{build}");
    assert!(
        build.contains("github.ref == 'refs/heads/main'")
            && build.contains("needs.gate.outputs.should_run == 'true'"),
        "{build}"
    );
    assert!(build.contains("runs-on: ubuntu-24.04-arm\n"), "{build}");
    assert!(!build.contains("id-token:"), "{build}");
    assert!(build.contains("persist-credentials: false"), "{build}");
    assert!(
        build.contains(r#"test "$(uname -m)" = "aarch64""#),
        "{build}"
    );
    assert!(
        build.contains(r#"test "$RUNNER_ARCH" = "ARM64""#),
        "{build}"
    );
    assert!(
        build.contains(r#"rustc -vV | grep -qx "host: aarch64-unknown-linux-gnu""#),
        "{build}"
    );
    assert!(
        build.contains("cargo build --release --locked --features seccomp\n"),
        "{build}"
    );
    assert!(
        build.contains("sha256: ${{ steps.digest.outputs.sha256 }}"),
        "{build}"
    );
    assert!(
        build.contains("sha256sum target/release/qeminga"),
        "{build}"
    );
    assert!(
        build.contains("scripts/ci/libvirt-kvm-smoke.sh manifest"),
        "{build}"
    );
    for forbidden in ["--all-features", "test-fakes", "seccomp-log"] {
        assert!(!build.contains(forbidden), "candidate: {forbidden}");
    }

    // KVM orchestrator job: scoped id-token: write, pinned configure-aws-credentials SHA,
    // OIDC role-to-assume + configured region, Spot launch/smoke/always teardown,
    // hardened ensure-result -> stage-evidence -> verified summary -> staged upload -> verify-pass.
    let kvm = job(&wf, "kvm");
    assert!(kvm.contains("needs: [gate, candidate]"), "{kvm}");
    assert!(
        kvm.contains("github.ref == 'refs/heads/main'")
            && kvm.contains("needs.gate.outputs.should_run == 'true'"),
        "{kvm}"
    );
    assert!(kvm.contains("runs-on: ubuntu-24.04\n"), "{kvm}");
    assert!(kvm.contains("id-token: write"), "{kvm}");
    assert!(kvm.contains("contents: read"), "{kvm}");
    let kvm_timeout_mins: u64 = kvm
        .lines()
        .find_map(|l| l.trim().strip_prefix("timeout-minutes:"))
        .map(|v| v.trim().parse().unwrap())
        .expect("kvm job must define timeout-minutes");
    assert!(
        kvm_timeout_mins >= 60,
        "kvm job timeout-minutes ({kvm_timeout_mins}) must accommodate 20+ min bare-metal boot + cloud-init + smoke + teardown"
    );
    assert!(!kvm.contains("continue-on-error"), "{kvm}");
    assert!(kvm.contains("persist-credentials: false"), "{kvm}");

    // Script default timeouts must accommodate AWS bare-metal boot (>=20m) and keep the
    // dead-man self-termination timer strictly above the job timeout so a healthy run is
    // never killed mid-flight.
    let script_src = std::fs::read_to_string(aws_script()).unwrap();
    let parse_default = |name: &str| -> u64 {
        script_src
            .lines()
            .find_map(|l| {
                let idx = l.find(&format!("{name}=\""))?;
                let rest = &l[idx + name.len() + 2..];
                let end = rest.find('"')?;
                rest[..end].parse::<u64>().ok()
            })
            .unwrap_or_else(|| panic!("missing default {name} in {}", aws_script().display()))
    };
    let ssh_timeout = parse_default("ssh_timeout");
    let ready_timeout = parse_default("ready_timeout");
    let self_term = parse_default("self_term");
    assert!(
        ssh_timeout >= 1200,
        "default ssh_timeout ({ssh_timeout}s) must allow >=20m bare-metal startup"
    );
    assert!(
        ready_timeout >= 1500 && ready_timeout > ssh_timeout,
        "default ready_timeout ({ready_timeout}s) must exceed ssh_timeout ({ssh_timeout}s) for cloud-init bootstrap"
    );
    assert!(
        self_term > kvm_timeout_mins,
        "default self_term ({self_term}m) must exceed kvm job timeout-minutes ({kvm_timeout_mins}m)"
    );

    // No runner.* context inside job-level env:.
    let kvm_header = &kvm[..kvm.find("\n    steps:\n").unwrap()];
    assert!(
        !kvm_header.contains("${{ runner."),
        "job-level env must not reference runner.*:\n{kvm_header}"
    );

    // Pinned aws-actions/configure-aws-credentials with 40-hex commit SHA and OIDC role-to-assume.
    let aws_action_pinned = kvm.lines().any(|l| {
        l.trim()
            .strip_prefix("uses: aws-actions/configure-aws-credentials@")
            .and_then(|rest| rest.split_whitespace().next())
            .is_some_and(|sha| sha.len() == 40 && sha.bytes().all(|b| b.is_ascii_hexdigit()))
    });
    assert!(
        aws_action_pinned,
        "configure-aws-credentials must be pinned to a full 40-hex commit SHA:\n{kvm}"
    );
    assert!(
        kvm.contains(
            "role-to-assume: ${{ secrets.AWS_KVM_ARM64_ROLE_ARN || vars.AWS_KVM_ARM64_ROLE_ARN }}"
        ),
        "{kvm}"
    );
    assert!(
        kvm.contains("aws-region: ${{ needs.gate.outputs.region }}"),
        "{kvm}"
    );
    assert!(kvm.contains("mask-aws-account-id: true"), "{kvm}");

    // Ensure no direct `${{ ... }}` interpolation inside `run:` shell blocks across the workflow.
    let mut in_run = false;
    let mut run_indent = 0usize;
    for (idx, line) in wf.lines().enumerate() {
        let trimmed = line.trim_start();
        let indent = line.len() - trimmed.len();
        if in_run {
            if !trimmed.is_empty() && indent <= run_indent {
                in_run = false;
            } else if !trimmed.starts_with('#') {
                assert!(
                    !line.contains("${{"),
                    "line {}: workflow run block must pass expressions through env, not inline ${{{{ }}}}:\n{line}",
                    idx + 1
                );
            }
        }
        if !in_run && (trimmed.starts_with("run: |") || trimmed.starts_with("run: >")) {
            in_run = true;
            run_indent = indent;
        } else if !in_run && trimmed.starts_with("run: ") {
            assert!(
                !trimmed.contains("${{"),
                "line {}: single-line run must pass expressions through env:\n{line}",
                idx + 1
            );
        }
    }

    // Verify lifecycle and hardened evidence pipeline order in `kvm`.
    let launch_idx = kvm
        .find("scripts/ci/libvirt-kvm-aws-arm64.sh launch")
        .unwrap();
    let smoke_idx = kvm
        .find("scripts/ci/libvirt-kvm-aws-arm64.sh run-smoke")
        .unwrap();
    let teardown_idx = kvm
        .find("scripts/ci/libvirt-kvm-aws-arm64.sh teardown")
        .unwrap();
    let ensure_idx = kvm
        .find("scripts/ci/libvirt-kvm-smoke.sh ensure-result")
        .unwrap();
    let stage_idx = kvm
        .find("scripts/ci/libvirt-kvm-smoke.sh stage-evidence")
        .unwrap();
    let summary_idx = kvm.find("- name: Result summary").unwrap();
    let upload_idx = kvm.find("uses: actions/upload-artifact").unwrap();
    let verify_idx = kvm
        .find("scripts/ci/libvirt-kvm-smoke.sh verify-pass")
        .unwrap();
    assert!(
        launch_idx < smoke_idx
            && smoke_idx < teardown_idx
            && teardown_idx < ensure_idx
            && ensure_idx < stage_idx
            && stage_idx < summary_idx
            && summary_idx < upload_idx
            && upload_idx < verify_idx,
        "kvm step ordering launch -> run-smoke -> teardown -> ensure-result -> stage-evidence -> summary -> upload -> verify-pass must hold"
    );

    let teardown_step = &kvm[kvm[..teardown_idx].rfind("- name:").unwrap()..ensure_idx];
    assert!(
        teardown_step.contains("if: always()")
            && teardown_step.contains("steps.aws_auth.outcome == 'success'")
            && teardown_step.contains("env.AWS_STATE_DIR != ''"),
        "teardown must run under if: always() whenever aws_auth succeeded:\n{teardown_step}"
    );

    let upload_step = &kvm[kvm[..upload_idx].rfind("- name:").unwrap()..verify_idx];
    assert!(
        upload_step.contains("if: always()")
            && upload_step.contains("path: ${{ steps.stage_evidence.outputs.dir }}/")
            && !upload_step.contains("${{ env.OUT }}"),
        "upload must publish only verified staged directory:\n{upload_step}"
    );

    let verify_step = &kvm[kvm[..verify_idx].rfind("- name:").unwrap()..];
    assert!(
        !verify_step.contains("if: always()"),
        "verify-pass must run only on the success path:\n{verify_step}"
    );
}

#[test]
fn aws_arm64_check_config_skips_when_unconfigured_and_validates_inputs() {
    let tmp = private_tempdir();

    // 1. Unconfigured AWS_ROLE_ARN skips cleanly with exit 0.
    let out_file = tmp.path().join("out_unconf.env");
    let out = run_aws_script(
        &[
            "check-config",
            "--ref",
            "refs/heads/main",
            "--github-output",
            out_file.to_str().unwrap(),
        ],
        &[("AWS_ROLE_ARN", "")],
        None,
    );
    assert!(out.status.success(), "{}", text(&out));
    let kv = parse_kv_file(&out_file);
    assert_eq!(kv.get("configured").map(String::as_str), Some("false"));
    assert_eq!(kv.get("should_run").map(String::as_str), Some("false"));
    assert!(
        kv.get("skip_reason")
            .is_some_and(|r| r.contains("AWS_KVM_ARM64_ROLE_ARN")),
        "{kv:?}"
    );

    // 2. Non-main ref skips cleanly even when credentials are present.
    let out_non_main = tmp.path().join("out_branch.env");
    let out = run_aws_script(
        &[
            "check-config",
            "--ref",
            "refs/heads/feature",
            "--github-output",
            out_non_main.to_str().unwrap(),
        ],
        &[("AWS_ROLE_ARN", VALID_ROLE_ARN)],
        None,
    );
    assert!(out.status.success(), "{}", text(&out));
    let kv = parse_kv_file(&out_non_main);
    assert_eq!(kv.get("configured").map(String::as_str), Some("false"));
    assert_eq!(kv.get("should_run").map(String::as_str), Some("false"));

    // 3. Malformed ARN fails closed WITHOUT echoing the secret value.
    let bogus_secret = "AKIAIOSFODNN7EXAMPLE_SECRET_NEVER_PRINT";
    let out = run_aws_script(
        &["check-config", "--ref", "refs/heads/main"],
        &[("AWS_ROLE_ARN", bogus_secret)],
        None,
    );
    assert!(!out.status.success(), "malformed ARN must fail closed");
    let msg = text(&out);
    assert!(
        !msg.contains(bogus_secret),
        "error output must never echo secret ARN value:\n{msg}"
    );

    // 4. Valid ARN uses sensible defaults (us-east-1, c6g.metal).
    let out_defaults = tmp.path().join("out_defaults.env");
    let out = run_aws_script(
        &[
            "check-config",
            "--ref",
            "refs/heads/main",
            "--github-output",
            out_defaults.to_str().unwrap(),
        ],
        &[
            ("AWS_ROLE_ARN", VALID_ROLE_ARN),
            ("AWS_REGION_INPUT", ""),
            ("AWS_REGION_VAR", ""),
            ("AWS_INSTANCE_TYPE_INPUT", ""),
            ("AWS_INSTANCE_TYPE_VAR", ""),
        ],
        None,
    );
    assert!(out.status.success(), "{}", text(&out));
    let kv = parse_kv_file(&out_defaults);
    assert_eq!(kv.get("configured").map(String::as_str), Some("true"));
    assert_eq!(kv.get("region").map(String::as_str), Some("us-east-1"));
    assert_eq!(
        kv.get("instance_type").map(String::as_str),
        Some("c6g.metal")
    );

    // 5. Variables override defaults, and workflow_dispatch inputs override variables;
    //    comma-separated fallback instance types and optional subnet/AMI/spot-max-price work.
    let out_custom = tmp.path().join("out_custom.env");
    let out = run_aws_script(
        &[
            "check-config",
            "--ref",
            "refs/heads/main",
            "--github-output",
            out_custom.to_str().unwrap(),
        ],
        &[
            ("AWS_ROLE_ARN", VALID_ROLE_ARN),
            ("AWS_REGION_VAR", "eu-west-1"),
            ("AWS_REGION_INPUT", "us-west-2"),
            ("AWS_INSTANCE_TYPE_VAR", "m6g.metal"),
            ("AWS_INSTANCE_TYPE_INPUT", "c7g.metal,c6g.metal"),
            ("AWS_SUBNET_ID_VAR", "subnet-0123456789abcdef0"),
            ("AWS_AMI_ID_VAR", "ami-0123456789abcdef0"),
            ("AWS_SPOT_MAX_PRICE_VAR", "1.25"),
        ],
        None,
    );
    assert!(out.status.success(), "{}", text(&out));
    let kv = parse_kv_file(&out_custom);
    assert_eq!(kv.get("region").map(String::as_str), Some("us-west-2"));
    assert_eq!(
        kv.get("instance_type").map(String::as_str),
        Some("c7g.metal,c6g.metal")
    );
    assert_eq!(
        kv.get("subnet_id").map(String::as_str),
        Some("subnet-0123456789abcdef0")
    );
    assert_eq!(
        kv.get("ami_id").map(String::as_str),
        Some("ami-0123456789abcdef0")
    );
    assert_eq!(kv.get("spot_max_price").map(String::as_str), Some("1.25"));

    // 6. Invalid region, instance_type, subnet_id, ami_id, or spot_max_price fail closed.
    for (k, v) in [
        ("AWS_REGION_INPUT", "us east 1"),
        ("AWS_REGION_INPUT", "../us-east-1"),
        ("AWS_INSTANCE_TYPE_INPUT", "c6g.metal;id"),
        ("AWS_INSTANCE_TYPE_INPUT", "c6g.metal,"),
        ("AWS_INSTANCE_TYPE_INPUT", "notaninstancetype"),
        ("AWS_SUBNET_ID_VAR", "subnet-NOTHEX!"),
        ("AWS_AMI_ID_VAR", "ami-xyz"),
        ("AWS_SPOT_MAX_PRICE_VAR", "0"),
        ("AWS_SPOT_MAX_PRICE_VAR", "-1.5"),
    ] {
        let out = run_aws_script(
            &["check-config", "--ref", "refs/heads/main"],
            &[("AWS_ROLE_ARN", VALID_ROLE_ARN), (k, v)],
            None,
        );
        assert!(
            !out.status.success(),
            "expected {k}={v:?} to be rejected:\n{}",
            text(&out)
        );
    }
}

#[test]
fn aws_arm64_should_run_checks_last_passing_main_run_and_docs_only() {
    require_jq();
    let tmp = private_tempdir();
    let repo = tmp.path().join("repo");
    let bin = tmp.path().join("bin");
    std::fs::create_dir(&repo).unwrap();
    std::fs::create_dir(&bin).unwrap();

    // Build a 3-commit git history: c1 (code) -> c2 (docs-only) -> c3 (code).
    git_run(&repo, &["init", "-q", "-b", "main"]);
    std::fs::write(repo.join("src_a.rs"), "fn a() {}\n").unwrap();
    git_run(&repo, &["add", "src_a.rs"]);
    git_run(&repo, &["commit", "-q", "-m", "c1 code"]);
    let c1 = git_run(&repo, &["rev-parse", "HEAD"]);

    std::fs::create_dir(repo.join("docs")).unwrap();
    std::fs::write(repo.join("docs/tasks.md"), "notes\n").unwrap();
    git_run(&repo, &["add", "docs/tasks.md"]);
    git_run(&repo, &["commit", "-q", "-m", "c2 docs-only"]);
    let c2 = git_run(&repo, &["rev-parse", "HEAD"]);

    std::fs::write(repo.join("src_a.rs"), "fn a() { let _ = 1; }\n").unwrap();
    git_run(&repo, &["add", "src_a.rs"]);
    git_run(&repo, &["commit", "-q", "-m", "c3 code"]);
    let c3 = git_run(&repo, &["rev-parse", "HEAD"]);

    // Fake `gh` serving fixture JSON files chosen by FAKE_GH_DIR.
    write_executable(
        &bin.join("gh"),
        r#"#!/usr/bin/env bash
set -euo pipefail
[ "$1" = "api" ] || exit 2
endpoint="$2"
case "$endpoint" in
    *"/actions/artifacts"*)
        cat "$FAKE_GH_DIR/artifacts.json"
        ;;
    *"/actions/runs/"*"/jobs"*)
        id="$(sed -E 's|.*/actions/runs/([0-9]+)/jobs.*|\1|' <<<"$endpoint")"
        cat "$FAKE_GH_DIR/jobs_${id}.json"
        ;;
    *"/actions/runs/"*)
        id="$(sed -E 's|.*/actions/runs/([0-9]+).*|\1|' <<<"$endpoint")"
        cat "$FAKE_GH_DIR/run_${id}.json"
        ;;
    *)
        exit 3
        ;;
esac
"#,
    );

    let run_case = |name: &str,
                    event: &str,
                    only_if_changed: &str,
                    head_sha: &str,
                    artifacts_json: &str,
                    extra_files: &[(&str, &str)]| {
        let gh_dir = tmp.path().join(format!("gh_{name}"));
        std::fs::create_dir_all(&gh_dir).unwrap();
        std::fs::write(gh_dir.join("artifacts.json"), artifacts_json).unwrap();
        for (fname, body) in extra_files {
            std::fs::write(gh_dir.join(fname), body).unwrap();
        }
        let out_file = tmp.path().join(format!("out_{name}.env"));
        let out = run_aws_script(
            &[
                "should-run",
                "--event",
                event,
                "--only-if-changed",
                only_if_changed,
                "--repo",
                "vicaya/qeminga",
                "--head-sha",
                head_sha,
                "--repo-dir",
                repo.to_str().unwrap(),
                "--github-output",
                out_file.to_str().unwrap(),
            ],
            &[("FAKE_GH_DIR", gh_dir.to_str().unwrap())],
            Some(&bin),
        );
        assert!(out.status.success(), "{name}:\n{}", text(&out));
        parse_kv_file(&out_file)
    };

    // Case 1: No prior passing run -> must run.
    let kv = run_case("empty", "schedule", "true", &c1, r#"{"artifacts":[]}"#, &[]);
    assert_eq!(kv.get("should_run").map(String::as_str), Some("true"));

    // Case 2: Prior passing run at HEAD (c1) -> skip.
    let art_c1 = format!(
        r#"{{"artifacts":[{{"id":1,"expired":false,"workflow_run":{{"id":101,"head_branch":"main","head_sha":"{c1}"}}}}]}}"#
    );
    let run_101_ok =
        r#"{"id":101,"path":".github/workflows/libvirt-kvm-aws-arm64.yml","conclusion":"success"}"#;
    let jobs_101_ok =
        r#"{"jobs":[{"name":"libvirt KVM smoke (AWS EC2 arm64 Spot)","conclusion":"success"}]}"#;
    let kv = run_case(
        "same_sha",
        "schedule",
        "true",
        &c1,
        &art_c1,
        &[("run_101.json", run_101_ok), ("jobs_101.json", jobs_101_ok)],
    );
    assert_eq!(kv.get("should_run").map(String::as_str), Some("false"));

    // Case 3: Manual workflow_dispatch (only_if_changed=false) runs even when HEAD passed.
    let kv = run_case(
        "manual_dispatch",
        "workflow_dispatch",
        "false",
        &c1,
        &art_c1,
        &[("run_101.json", run_101_ok), ("jobs_101.json", jobs_101_ok)],
    );
    assert_eq!(kv.get("should_run").map(String::as_str), Some("true"));

    // Case 4: Only docs changed between c1 (last pass) and c2 -> skip.
    let kv = run_case(
        "docs_only",
        "schedule",
        "true",
        &c2,
        &art_c1,
        &[("run_101.json", run_101_ok), ("jobs_101.json", jobs_101_ok)],
    );
    assert_eq!(kv.get("should_run").map(String::as_str), Some("false"));

    // Case 5: Code changed between c1 (last pass) and c3 -> run.
    let kv = run_case(
        "code_change",
        "schedule",
        "true",
        &c3,
        &art_c1,
        &[("run_101.json", run_101_ok), ("jobs_101.json", jobs_101_ok)],
    );
    assert_eq!(kv.get("should_run").map(String::as_str), Some("true"));

    // Case 6: Newest run FAILED at c3, older run PASSED at c1 -> ignores failed run, sees code diff c1..c3 -> run.
    let art_fail_then_pass = format!(
        r#"{{"artifacts":[
            {{"id":2,"expired":false,"workflow_run":{{"id":102,"head_branch":"main","head_sha":"{c3}"}}}},
            {{"id":1,"expired":false,"workflow_run":{{"id":101,"head_branch":"main","head_sha":"{c1}"}}}}
        ]}}"#
    );
    let run_102_fail =
        r#"{"id":102,"path":".github/workflows/libvirt-kvm-aws-arm64.yml","conclusion":"failure"}"#;
    let jobs_102_fail =
        r#"{"jobs":[{"name":"libvirt KVM smoke (AWS EC2 arm64 Spot)","conclusion":"failure"}]}"#;
    let kv = run_case(
        "failed_latest_retries",
        "schedule",
        "true",
        &c3,
        &art_fail_then_pass,
        &[
            ("run_102.json", run_102_fail),
            ("jobs_102.json", jobs_102_fail),
            ("run_101.json", run_101_ok),
            ("jobs_101.json", jobs_101_ok),
        ],
    );
    assert_eq!(kv.get("should_run").map(String::as_str), Some("true"));
    assert_eq!(
        kv.get("last_tested_sha").map(String::as_str),
        Some(c1.as_str())
    );

    // Case 7: Unrelated workflow uploading the same artifact name is ignored -> must run.
    let run_103_other_wf =
        r#"{"id":103,"path":".github/workflows/other.yml","conclusion":"success"}"#;
    let jobs_103_ok =
        r#"{"jobs":[{"name":"libvirt KVM smoke (AWS EC2 arm64 Spot)","conclusion":"success"}]}"#;
    let art_other_wf = format!(
        r#"{{"artifacts":[{{"id":3,"expired":false,"workflow_run":{{"id":103,"head_branch":"main","head_sha":"{c3}"}}}}]}}"#
    );
    let kv = run_case(
        "foreign_workflow_ignored",
        "schedule",
        "true",
        &c3,
        &art_other_wf,
        &[
            ("run_103.json", run_103_other_wf),
            ("jobs_103.json", jobs_103_ok),
        ],
    );
    assert_eq!(kv.get("should_run").map(String::as_str), Some("true"));

    // Case 8: Run where kvm job was skipped (not success) does NOT count as tested.
    let jobs_101_skipped =
        r#"{"jobs":[{"name":"libvirt KVM smoke (AWS EC2 arm64 Spot)","conclusion":"skipped"}]}"#;
    let kv = run_case(
        "skipped_kvm_ignored",
        "schedule",
        "true",
        &c1,
        &art_c1,
        &[
            ("run_101.json", run_101_ok),
            ("jobs_101.json", jobs_101_skipped),
        ],
    );
    assert_eq!(kv.get("should_run").map(String::as_str), Some("true"));
}

#[test]
fn aws_arm64_render_userdata_hardens_ssh_unprivileged_user_and_self_termination() {
    let tmp = private_tempdir();
    let host_priv = tmp.path().join("host_ed25519");
    let host_pub = tmp.path().join("host_ed25519.pub");
    let client_pub = tmp.path().join("id_ed25519.pub");
    let out_yaml = tmp.path().join("user-data.yaml");

    std::fs::write(
        &host_priv,
        "-----BEGIN OPENSSH PRIVATE KEY-----\nFAKEHOSTKEY\n-----END OPENSSH PRIVATE KEY-----\n",
    )
    .unwrap();
    std::fs::write(
        &host_pub,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeHost host\n",
    )
    .unwrap();
    std::fs::write(
        &client_pub,
        "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeClient client\n",
    )
    .unwrap();

    let out = run_aws_script(
        &[
            "render-userdata",
            "--host-priv-file",
            host_priv.to_str().unwrap(),
            "--host-pub-file",
            host_pub.to_str().unwrap(),
            "--client-pub-file",
            client_pub.to_str().unwrap(),
            "--self-terminate-minutes",
            "50",
            "--out",
            out_yaml.to_str().unwrap(),
        ],
        &[],
        None,
    );
    assert!(out.status.success(), "{}", text(&out));
    assert_eq!(
        std::fs::metadata(&out_yaml).unwrap().mode() & 0o777,
        0o600,
        "user-data carries ephemeral host key and must be mode 0600"
    );

    let yaml = std::fs::read_to_string(&out_yaml).unwrap();
    assert!(yaml.starts_with("#cloud-config\n"), "{yaml}");
    assert!(yaml.contains("ssh_deletekeys: true"), "{yaml}");
    assert!(yaml.contains("ssh_pwauth: false"), "{yaml}");
    assert!(yaml.contains("ed25519_private:"), "{yaml}");
    assert!(yaml.contains("ed25519_public:"), "{yaml}");
    assert!(yaml.contains("name: qeminga-ci"), "{yaml}");
    assert!(yaml.contains("PermitRootLogin no"), "{yaml}");
    assert!(yaml.contains("AllowUsers qeminga-ci"), "{yaml}");
    assert!(yaml.contains("PasswordAuthentication no"), "{yaml}");
    assert!(yaml.contains("qemu-system-arm"), "{yaml}");
    assert!(yaml.contains("qemu-efi-aarch64"), "{yaml}");
    assert!(yaml.contains("libvirt-daemon"), "{yaml}");
    assert!(yaml.contains("libvirt-daemon-driver-qemu"), "{yaml}");
    assert!(yaml.contains("50m"), "{yaml}");
    assert!(yaml.contains("/sbin/poweroff"), "{yaml}");
    assert!(yaml.contains("/run/qeminga-ci-ready"), "{yaml}");
    for forbidden in ["NOPASSWD", "libvirt-daemon-system", "ALL=(ALL)"] {
        assert!(
            !yaml.contains(forbidden),
            "user-data must not include {forbidden:?}:\n{yaml}"
        );
    }

    // Valid YAML when Ruby Psych is installed.
    let has_ruby = Command::new("ruby")
        .args(["-ryaml", "-e", "exit 0"])
        .output()
        .is_ok_and(|o| o.status.success());
    if has_ruby {
        let check = Command::new("ruby")
            .args(["-ryaml", "-e", "YAML.load_file(ARGV[0])"])
            .arg(&out_yaml)
            .output()
            .unwrap();
        assert!(
            check.status.success(),
            "invalid cloud-init YAML:\n{}",
            text(&check)
        );
    }

    // Extract /usr/local/sbin/qeminga-ci-bootstrap.sh from write_files and verify that
    // failing BOTH systemd-run and shutdown fails closed BEFORE installing packages or
    // allowing /run/qeminga-ci-ready to be published.
    let bootstrap_path = tmp.path().join("qeminga-ci-bootstrap.sh");
    let extract_py = r#"
import sys
lines = open(sys.argv[1], "r", encoding="utf-8").read().splitlines()
in_file = False
in_content = False
buf = []
for line in lines:
    if line.strip() == "- path: /usr/local/sbin/qeminga-ci-bootstrap.sh":
        in_file = True
        continue
    if in_file and not in_content:
        if line.strip() == "content: |":
            in_content = True
        continue
    if in_content:
        if line.startswith("      "):
            buf.append(line[6:])
        elif line == "":
            buf.append("")
        else:
            break
assert buf, "failed to extract qeminga-ci-bootstrap.sh from user-data"
open(sys.argv[2], "w", encoding="utf-8").write("\n".join(buf) + "\n")
"#;
    let ext = Command::new("python3")
        .args([
            "-IB",
            "-c",
            extract_py,
            out_yaml.to_str().unwrap(),
            bootstrap_path.to_str().unwrap(),
        ])
        .output()
        .unwrap();
    assert!(ext.status.success(), "{}", text(&ext));
    std::fs::set_permissions(&bootstrap_path, std::fs::Permissions::from_mode(0o755)).unwrap();

    // Case 1: Both systemd-run and shutdown fail -> bootstrap MUST exit non-zero before apt-get.
    // All host-mutating commands (apt-get, groupadd, usermod, chmod) are stubbed to exit non-zero
    // and record a canary so even a regression run as root can never mutate the host machine.
    let bin_both_fail = tmp.path().join("bin_timer_fail");
    std::fs::create_dir(&bin_both_fail).unwrap();
    let apt_canary = tmp.path().join("apt_reached_fail");
    let host_mut_canary = tmp.path().join("host_mut_reached_fail");
    write_executable(
        &bin_both_fail.join("systemd-run"),
        "#!/usr/bin/env bash\nexit 1\n",
    );
    write_executable(
        &bin_both_fail.join("shutdown"),
        "#!/usr/bin/env bash\nexit 1\n",
    );
    write_executable(
        &bin_both_fail.join("systemctl"),
        "#!/usr/bin/env bash\nexit 0\n",
    );
    write_executable(
        &bin_both_fail.join("sleep"),
        "#!/usr/bin/env bash\nexit 0\n",
    );
    write_executable(
        &bin_both_fail.join("apt-get"),
        &format!(
            "#!/usr/bin/env bash\ntouch '{}'\nexit 42\n",
            apt_canary.display()
        ),
    );
    for cmd_name in ["groupadd", "usermod", "chmod"] {
        write_executable(
            &bin_both_fail.join(cmd_name),
            &format!(
                "#!/usr/bin/env bash\necho '{cmd_name}' >> '{}'\nexit 43\n",
                host_mut_canary.display()
            ),
        );
    }
    let mut cmd = Command::new("bash");
    cmd.arg(&bootstrap_path).env(
        "PATH",
        format!(
            "{}:{}",
            bin_both_fail.display(),
            std::env::var("PATH").unwrap_or_default()
        ),
    );
    let fail_out = cmd.output().unwrap();
    assert!(
        !fail_out.status.success(),
        "bootstrap must fail closed when both systemd-run and shutdown fail:\n{}",
        text(&fail_out)
    );
    assert!(
        !apt_canary.exists(),
        "bootstrap must abort before apt-get when self-termination timer cannot be armed"
    );
    assert!(
        !host_mut_canary.exists(),
        "bootstrap must never invoke host account/permission commands after timer failure"
    );

    // Case 2: systemd-run fails, shutdown succeeds -> bootstrap proceeds past the timer check.
    let bin_fallback = tmp.path().join("bin_timer_fallback");
    std::fs::create_dir(&bin_fallback).unwrap();
    let shutdown_log = tmp.path().join("shutdown.log");
    let apt_reached_fallback = tmp.path().join("apt_reached_fallback");
    let host_mut_fallback = tmp.path().join("host_mut_reached_fallback");
    write_executable(
        &bin_fallback.join("systemd-run"),
        "#!/usr/bin/env bash\nexit 1\n",
    );
    write_executable(
        &bin_fallback.join("shutdown"),
        &format!(
            "#!/usr/bin/env bash\necho \"$*\" > '{}'\nexit 0\n",
            shutdown_log.display()
        ),
    );
    write_executable(
        &bin_fallback.join("systemctl"),
        "#!/usr/bin/env bash\nexit 0\n",
    );
    write_executable(&bin_fallback.join("sleep"), "#!/usr/bin/env bash\nexit 0\n");
    write_executable(
        &bin_fallback.join("apt-get"),
        &format!(
            "#!/usr/bin/env bash\ntouch '{}'\nexit 42\n",
            apt_reached_fallback.display()
        ),
    );
    for cmd_name in ["groupadd", "usermod", "chmod"] {
        write_executable(
            &bin_fallback.join(cmd_name),
            &format!(
                "#!/usr/bin/env bash\necho '{cmd_name}' >> '{}'\nexit 43\n",
                host_mut_fallback.display()
            ),
        );
    }
    let mut cmd2 = Command::new("bash");
    cmd2.arg(&bootstrap_path).env(
        "PATH",
        format!(
            "{}:{}",
            bin_fallback.display(),
            std::env::var("PATH").unwrap_or_default()
        ),
    );
    let _ = cmd2.output().unwrap();
    assert!(
        apt_reached_fallback.exists(),
        "bootstrap should proceed past timer setup when shutdown fallback succeeds"
    );
    assert!(
        !host_mut_fallback.exists(),
        "stubbed apt-get failure must stop before account/permission commands"
    );
    assert_eq!(
        std::fs::read_to_string(&shutdown_log).unwrap().trim(),
        "-P +50"
    );
}

#[test]
fn aws_arm64_launch_spot_fallback_and_idempotent_teardown() {
    require_jq();
    let tmp = private_tempdir();
    let bin = tmp.path().join("bin");
    std::fs::create_dir(&bin).unwrap();
    let log_file = tmp.path().join("calls.log");

    // Fake curl returning a deterministic runner IPv4.
    write_executable(
        &bin.join("curl"),
        "#!/usr/bin/env bash\necho '198.51.100.42'\n",
    );

    // Fake ssh verifying StrictHostKeyChecking=yes + pinned UserKnownHostsFile + qeminga-ci.
    write_executable(
        &bin.join("ssh"),
        r#"#!/usr/bin/env bash
set -euo pipefail
printf 'SSH:%s\n' "$*" >> "$FAKE_CALL_LOG"
case "$*" in
    *"StrictHostKeyChecking=yes"* ) ;;
    * ) echo "missing StrictHostKeyChecking=yes" >&2; exit 9 ;;
esac
case "$*" in
    *"UserKnownHostsFile="* ) ;;
    * ) echo "missing UserKnownHostsFile" >&2; exit 9 ;;
esac
case "$*" in
    *"qeminga-ci@203.0.113.77"* ) ;;
    * ) echo "unexpected ssh target: $*" >&2; exit 9 ;;
esac
echo "ready"
"#,
    );

    // Fake aws CLI:
    // - Rejects non-arm64 instance type (c6i.metal)
    // - Resolves Canonical Ubuntu 24.04 arm64 AMI + /dev/sda1
    // - Fails first Spot launch (c6g.metal) with InsufficientInstanceCapacity,
    //   succeeds on fallback instance type (c7g.metal)
    // - Returns DependencyViolation once on delete-security-group, then succeeds
    write_executable(
        &bin.join("aws"),
        r#"#!/usr/bin/env bash
set -euo pipefail
printf 'AWS:%s\n' "$*" >> "$FAKE_CALL_LOG"
args="$*"
case "$args" in
    *"ec2 describe-instance-types"*)
        if [[ "$args" == *"c6i.metal"* ]]; then
            echo '[{"Type":"c6i.metal","Arches":["x86_64"]}]'
        else
            echo '[{"Type":"c6g.metal","Arches":["arm64"]},{"Type":"c7g.metal","Arches":["arm64"]}]'
        fi
        ;;
    *"ec2 describe-images"*)
        if [[ "$args" != *"099720109477"* ]]; then
            echo "missing Canonical owner 099720109477" >&2
            exit 1
        fi
        printf 'ami-0abcdef1234567890\t/dev/sda1\n'
        ;;
    *"ec2 describe-vpcs"*)
        echo 'vpc-0123456789abcdef0'
        ;;
    *"ec2 describe-subnets"*)
        printf 'subnet-aaaa1111\tus-east-1a\tvpc-0123456789abcdef0\n'
        printf 'subnet-bbbb2222\tus-east-1b\tvpc-0123456789abcdef0\n'
        ;;
    *"ec2 describe-instance-type-offerings"*)
        if [[ "$args" == *"c6g.metal"* ]]; then
            echo 'us-east-1a'
        else
            echo 'us-east-1b'
        fi
        ;;
    *"ec2 create-security-group"*)
        echo 'sg-0deadbeef12345678'
        ;;
    *"ec2 authorize-security-group-ingress"*)
        [[ "$args" == *"198.51.100.42/32"* ]] || { echo "missing /32 cidr" >&2; exit 1; }
        ;;
    *"ec2 run-instances"*)
        [[ "$args" == *'"MarketType":"spot"'* ]] || { echo "not spot" >&2; exit 1; }
        [[ "$args" == *'"SpotInstanceType":"one-time"'* ]] || { echo "not one-time spot" >&2; exit 1; }
        [[ "$args" == *'HttpTokens=required'* ]] || { echo "missing IMDSv2" >&2; exit 1; }
        [[ "$args" == *'HttpPutResponseHopLimit=1'* ]] || { echo "missing hop limit 1" >&2; exit 1; }
        [[ "$args" == *'terminate'* ]] || { echo "missing terminate shutdown behavior" >&2; exit 1; }
        [[ "$args" == *'"DeleteOnTermination":true'* ]] || { echo "missing DeleteOnTermination" >&2; exit 1; }
        if [[ "$args" == *"c6g.metal"* ]]; then
            echo 'An error occurred (InsufficientInstanceCapacity) when calling the RunInstances operation' >&2
            exit 254
        fi
        echo 'i-0123456789abcdef0'
        ;;
    *"ec2 wait instance-running"*)
        ;;
    *"ec2 describe-instances"*)
        echo '203.0.113.77'
        ;;
    *"ec2 terminate-instances"*)
        ;;
    *"ec2 wait instance-terminated"*)
        ;;
    *"ec2 delete-security-group"*)
        count_file="$FAKE_SG_COUNT_FILE"
        n=0
        [ -f "$count_file" ] && n="$(cat "$count_file")"
        n=$((n + 1))
        echo "$n" >"$count_file"
        if [ "$n" -eq 1 ]; then
            echo 'An error occurred (DependencyViolation) when calling the DeleteSecurityGroup operation' >&2
            exit 254
        fi
        ;;
    *)
        echo "unexpected aws command: $args" >&2
        exit 99
        ;;
esac
"#,
    );

    let sg_count = tmp.path().join("sg_count");

    // 1. Non-arm64 instance type fails fast BEFORE creating any SG or instance.
    let bad_state = tmp.path().join("state_bad");
    let bad = run_aws_script(
        &[
            "launch",
            "--state-dir",
            bad_state.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6i.metal",
            "--run-id",
            "99",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_CALL_LOG", log_file.to_str().unwrap()),
            ("FAKE_SG_COUNT_FILE", sg_count.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(
        !bad.status.success(),
        "x86_64 instance type must be rejected"
    );
    let bad_log = std::fs::read_to_string(&log_file).unwrap_or_default();
    assert!(
        !bad_log.contains("create-security-group") && !bad_log.contains("run-instances"),
        "must not allocate AWS resources for non-arm64 instance type:\n{bad_log}"
    );

    // 2. Launch with fallback list c6g.metal,c7g.metal: c6g.metal gets InsufficientInstanceCapacity,
    //    automatically falls back to c7g.metal in us-east-1b and waits for pinned-host-key SSH ready.
    std::fs::write(&log_file, "").unwrap();
    let state_dir = tmp.path().join("state_ok");
    let launched = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal,c7g.metal",
            "--run-id",
            "100",
            "--run-attempt",
            "2",
            "--ssh-timeout",
            "10",
            "--ready-timeout",
            "10",
        ],
        &[
            ("FAKE_CALL_LOG", log_file.to_str().unwrap()),
            ("FAKE_SG_COUNT_FILE", sg_count.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(launched.status.success(), "{}", text(&launched));

    let state = parse_kv_file(&state_dir.join("state.env"));
    assert_eq!(state.get("REGION").map(String::as_str), Some("us-east-1"));
    assert_eq!(
        state.get("SG_ID").map(String::as_str),
        Some("sg-0deadbeef12345678")
    );
    assert_eq!(
        state.get("INSTANCE_ID").map(String::as_str),
        Some("i-0123456789abcdef0")
    );
    assert_eq!(
        state.get("INSTANCE_TYPE").map(String::as_str),
        Some("c7g.metal")
    );
    assert_eq!(
        state.get("PUBLIC_IP").map(String::as_str),
        Some("203.0.113.77")
    );
    assert!(
        std::fs::read_to_string(state_dir.join("known_hosts"))
            .unwrap()
            .starts_with("203.0.113.77 ssh-ed25519 "),
        "known_hosts must pin the ephemeral Ed25519 host key"
    );

    // 3. Teardown terminates instance, waits, retries SG delete on DependencyViolation,
    //    and scrubs ephemeral private keys.
    let td = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_CALL_LOG", log_file.to_str().unwrap()),
            ("FAKE_SG_COUNT_FILE", sg_count.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(td.status.success(), "{}", text(&td));
    assert!(!state_dir.join("id_ed25519").exists());
    assert!(!state_dir.join("host_ed25519").exists());
    assert!(!state_dir.join("user-data.yaml").exists());

    let calls = std::fs::read_to_string(&log_file).unwrap();
    let term_idx = calls.find("ec2 terminate-instances").unwrap();
    let wait_term_idx = calls.find("ec2 wait instance-terminated").unwrap();
    let del_sg_idx = calls.find("ec2 delete-security-group").unwrap();
    assert!(
        term_idx < wait_term_idx && wait_term_idx < del_sg_idx,
        "teardown must terminate -> wait terminated -> delete SG:\n{calls}"
    );
    assert_eq!(
        std::fs::read_to_string(&sg_count).unwrap().trim(),
        "2",
        "delete-security-group must retry after DependencyViolation"
    );

    // 4. Teardown on an empty/non-existent state directory is a clean no-op (exit 0).
    let empty_state = tmp.path().join("state_empty");
    let td_empty = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            empty_state.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[],
        Some(&bin),
    );
    assert!(td_empty.status.success(), "{}", text(&td_empty));
}

#[test]
fn aws_arm64_extract_evidence_rejects_symlinks_traversal_and_unlisted_files() {
    let tmp = private_tempdir();

    // Build tar streams in Python to test allowlist + adversarial entries deterministically.
    let build_tar = |py_body: &str| -> Vec<u8> {
        let out = Command::new("python3")
            .args(["-IB", "-c", py_body])
            .output()
            .unwrap();
        assert!(out.status.success(), "{}", text(&out));
        out.stdout
    };

    let run_extract = |out_dir: &Path, tar_bytes: &[u8]| -> Output {
        let mut child = Command::new("bash")
            .arg(aws_script())
            .args(["extract-evidence", "--out", out_dir.to_str().unwrap()])
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped())
            .spawn()
            .unwrap();
        child.stdin.take().unwrap().write_all(tar_bytes).unwrap();
        child.wait_with_output().unwrap()
    };

    // 1. Valid allowlisted regular files + tests/* markers succeed with mode 0600.
    let good_tar = build_tar(
        r#"
import io, sys, tarfile
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w") as tf:
    for name, data in [
        ("result.json", b'{"result":"pass"}\n'),
        ("e2e-libvirt.log", b'RESULT: PASS (AC16)\n'),
        ("tests/accelerator_kvm", b'pass\n'),
    ]:
        ti = tarfile.TarInfo(name)
        ti.size = len(data)
        ti.mode = 0o644
        tf.addfile(ti, io.BytesIO(data))
sys.stdout.buffer.write(buf.getvalue())
"#,
    );
    let good_out = tmp.path().join("good_out");
    std::fs::create_dir(&good_out).unwrap();
    std::fs::set_permissions(&good_out, std::fs::Permissions::from_mode(0o700)).unwrap();
    let res = run_extract(&good_out, &good_tar);
    assert!(res.status.success(), "{}", text(&res));
    assert_eq!(
        std::fs::read_to_string(good_out.join("result.json")).unwrap(),
        "{\"result\":\"pass\"}\n"
    );
    assert_eq!(
        std::fs::metadata(good_out.join("result.json"))
            .unwrap()
            .mode()
            & 0o777,
        0o600
    );
    assert_eq!(
        std::fs::read_to_string(good_out.join("tests/accelerator_kvm")).unwrap(),
        "pass\n"
    );

    // 2. Adversarial tarballs must ALL be rejected without writing escaped or partial targets.
    let bad_cases: [(&str, &str); 7] = [
        (
            "empty_archive",
            r#"
import io, sys, tarfile
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w"):
    pass
sys.stdout.buffer.write(buf.getvalue())
"#,
        ),
        (
            "partial_rollback",
            r#"
import io, sys, tarfile
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w") as tf:
    data = b'{"result":"pass"}\n'
    ti = tarfile.TarInfo("result.json")
    ti.size = len(data)
    tf.addfile(ti, io.BytesIO(data))
    bad = tarfile.TarInfo("evil.txt")
    bad.size = 4
    tf.addfile(bad, io.BytesIO(b"nope"))
sys.stdout.buffer.write(buf.getvalue())
"#,
        ),
        (
            "symlink",
            r#"
import io, sys, tarfile
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w") as tf:
    ti = tarfile.TarInfo("result.json")
    ti.type = tarfile.SYMTYPE
    ti.linkname = "/etc/passwd"
    tf.addfile(ti)
sys.stdout.buffer.write(buf.getvalue())
"#,
        ),
        (
            "hardlink",
            r#"
import io, sys, tarfile
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w") as tf:
    ti = tarfile.TarInfo("result.json")
    ti.type = tarfile.LNKTYPE
    ti.linkname = "/etc/passwd"
    tf.addfile(ti)
sys.stdout.buffer.write(buf.getvalue())
"#,
        ),
        (
            "traversal",
            r#"
import io, sys, tarfile
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w") as tf:
    data = b"pwn\n"
    ti = tarfile.TarInfo("../escaped.txt")
    ti.size = len(data)
    tf.addfile(ti, io.BytesIO(data))
sys.stdout.buffer.write(buf.getvalue())
"#,
        ),
        (
            "unlisted_file",
            r#"
import io, sys, tarfile
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w") as tf:
    data = b"nope\n"
    ti = tarfile.TarInfo(".run-token")
    ti.size = len(data)
    tf.addfile(ti, io.BytesIO(data))
sys.stdout.buffer.write(buf.getvalue())
"#,
        ),
        (
            "unlisted_test_marker",
            r#"
import io, sys, tarfile
buf = io.BytesIO()
with tarfile.open(fileobj=buf, mode="w") as tf:
    data = b"nope\n"
    ti = tarfile.TarInfo("tests/evil_marker")
    ti.size = len(data)
    tf.addfile(ti, io.BytesIO(data))
sys.stdout.buffer.write(buf.getvalue())
"#,
        ),
    ];

    for (label, py) in bad_cases {
        let tar_bytes = build_tar(py);
        let dir = tmp.path().join(format!("bad_{label}"));
        std::fs::create_dir(&dir).unwrap();
        std::fs::set_permissions(&dir, std::fs::Permissions::from_mode(0o700)).unwrap();
        let res = run_extract(&dir, &tar_bytes);
        assert!(
            !res.status.success(),
            "adversarial tar ({label}) must be rejected:\n{}",
            text(&res)
        );
        assert!(
            std::fs::read_dir(&dir).unwrap().next().is_none(),
            "failed extract ({label}) must leave destination directory clean"
        );
    }
    assert!(!tmp.path().join("escaped.txt").exists());
}

#[test]
fn aws_arm64_run_smoke_transfers_candidate_runs_unprivileged_and_retrieves_evidence() {
    require_jq();
    let tmp = private_tempdir();
    let bin = tmp.path().join("bin");
    std::fs::create_dir(&bin).unwrap();

    // Build a valid aarch64 candidate directory via the real libvirt-kvm-smoke.sh manifest subcommand.
    let fake_binary = tmp.path().join("qeminga");
    std::fs::write(&fake_binary, b"ELF-fake-aarch64-qeminga").unwrap();
    let bin_sha = {
        let out = Command::new("sha256sum")
            .arg(&fake_binary)
            .output()
            .unwrap();
        assert!(out.status.success());
        String::from_utf8(out.stdout)
            .unwrap()
            .split_whitespace()
            .next()
            .unwrap()
            .to_owned()
    };
    let cand_dir = tmp.path().join("candidate");
    let mk = Command::new("bash")
        .arg(root().join("scripts/ci/libvirt-kvm-smoke.sh"))
        .args([
            "manifest",
            "--out",
            cand_dir.to_str().unwrap(),
            "--binary",
            fake_binary.to_str().unwrap(),
            "--arch",
            "aarch64",
            "--source-sha",
            SHA_A,
            "--version",
            "0.1.0",
            "--run-id",
            "500",
            "--run-attempt",
            "1",
            "--runner",
            "ubuntu-24.04-arm",
        ])
        .output()
        .unwrap();
    assert!(mk.status.success(), "{}", text(&mk));

    let state_dir = tmp.path().join("state");
    std::fs::create_dir(&state_dir).unwrap();
    std::fs::set_permissions(&state_dir, std::fs::Permissions::from_mode(0o700)).unwrap();
    std::fs::write(
        state_dir.join("state.env"),
        "REGION=us-east-1\nINSTANCE_TYPE=c6g.metal\nPUBLIC_IP=203.0.113.88\n",
    )
    .unwrap();
    std::fs::write(state_dir.join("id_ed25519"), "FAKE\n").unwrap();
    std::fs::set_permissions(
        state_dir.join("id_ed25519"),
        std::fs::Permissions::from_mode(0o600),
    )
    .unwrap();
    std::fs::write(
        state_dir.join("known_hosts"),
        "203.0.113.88 ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFakeHost\n",
    )
    .unwrap();

    let out_dir = tmp.path().join("out");
    std::fs::create_dir(&out_dir).unwrap();
    std::fs::set_permissions(&out_dir, std::fs::Permissions::from_mode(0o700)).unwrap();

    let remote_root = tmp.path().join("remote_home");
    std::fs::create_dir(&remote_root).unwrap();
    std::fs::set_permissions(&remote_root, std::fs::Permissions::from_mode(0o700)).unwrap();

    // Fake ssh extracting the uploaded bundle, executing the shared libvirt-kvm-smoke.sh
    // result writer on the uploaded scripts, and streaming back staged evidence.
    let ssh_log = tmp.path().join("ssh_smoke.log");
    write_executable(
        &bin.join("ssh"),
        &format!(
            r#"#!/usr/bin/env bash
set -euo pipefail
printf 'SSH:%s\n' "$*" >> "$FAKE_SSH_LOG"
case "$*" in
    *"StrictHostKeyChecking=yes"* ) ;;
    * ) echo "missing StrictHostKeyChecking=yes" >&2; exit 9 ;;
esac
if [[ "$*" == *"tar -C"* && "$*" == *"-xf -"* ]]; then
    # Extract the uploaded bundle and verify it contains candidate/qeminga and libvirt-kvm-smoke.sh.
    tar -C "$FAKE_REMOTE_HOME" -xf -
    test -f "$FAKE_REMOTE_HOME/candidate/qeminga"
    test -f "$FAKE_REMOTE_HOME/scripts/ci/libvirt-kvm-smoke.sh"
    exit 0
fi
if [[ "$*" == *"QEMINGA_E2E_CONNECT=qemu:///session"* ]]; then
    # Verify remote smoke command never invokes sudo, then produce authentic evidence using
    # the uploaded shared writer (`libvirt-kvm-smoke.sh result`).
    [[ "$*" != *"sudo"* ]] || {{ echo "remote smoke must not use sudo" >&2; exit 9; }}
    stage="$FAKE_REMOTE_HOME/stage"
    (umask 0077 && mkdir -p "$stage/tests")
    chmod 0700 "$stage" "$stage/tests"
    for t in production_install accelerator_kvm libvirt_interop agent_shutdown; do
        printf 'pass\n' > "$stage/tests/$t"
        chmod 0600 "$stage/tests/$t"
    done
    printf 'RESULT: PASS (AC16)\n' > "$stage/e2e-libvirt.log"
    chmod 0600 "$stage/e2e-libvirt.log"
    QEMINGA_E2E_CONNECT=qemu:///session bash "$FAKE_REMOTE_HOME/scripts/ci/libvirt-kvm-smoke.sh" result \
        --out "$stage" \
        --arch aarch64 \
        --source-sha "{SHA_A}" \
        --binary-sha256 "{bin_sha}" \
        --accelerator kvm
    exit 0
fi
if [[ "$*" == *"tar -C"* && "$*" == *"-cf -"* ]]; then
    tar -C "$FAKE_REMOTE_HOME/stage" -cf - .
    exit 0
fi
exit 0
"#
        ),
    );

    // Digest mismatch must fail closed BEFORE making any SSH call.
    let bad_digest = run_aws_script(
        &[
            "run-smoke",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--candidate",
            cand_dir.to_str().unwrap(),
            "--source-sha",
            SHA_A,
            "--expect-sha256",
            DIGEST,
            "--run-id",
            "500",
            "--run-attempt",
            "1",
            "--out",
            out_dir.to_str().unwrap(),
        ],
        &[
            ("FAKE_SSH_LOG", ssh_log.to_str().unwrap()),
            ("FAKE_REMOTE_HOME", remote_root.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(
        !bad_digest.status.success(),
        "mismatched --expect-sha256 must fail before SSH"
    );
    assert!(!ssh_log.exists(), "no SSH calls allowed on digest mismatch");

    // Matching digest uploads candidate, runs unprivileged remote smoke, and extracts evidence safely.
    let ok = run_aws_script(
        &[
            "run-smoke",
            "--state-dir",
            state_dir.to_str().unwrap(),
            "--candidate",
            cand_dir.to_str().unwrap(),
            "--source-sha",
            SHA_A,
            "--expect-sha256",
            &bin_sha,
            "--run-id",
            "500",
            "--run-attempt",
            "1",
            "--out",
            out_dir.to_str().unwrap(),
        ],
        &[
            ("FAKE_SSH_LOG", ssh_log.to_str().unwrap()),
            ("FAKE_REMOTE_HOME", remote_root.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(ok.status.success(), "{}", text(&ok));
    assert!(out_dir.join("result.json").is_file());
    assert!(out_dir.join("e2e-libvirt.log").is_file());
    assert_eq!(
        std::fs::read_to_string(out_dir.join("tests/accelerator_kvm")).unwrap(),
        "pass\n"
    );

    // Run the exact workflow post-extraction evidence gate on the retrieved directory:
    // ensure-result -> stage-evidence -> read-session-evidence-stdout -> verify-pass.
    let kvm_script = root().join("scripts/ci/libvirt-kvm-smoke.sh");
    let ensure = Command::new("bash")
        .arg(&kvm_script)
        .args([
            "ensure-result",
            "--out",
            out_dir.to_str().unwrap(),
            "--arch",
            "aarch64",
            "--source-sha",
            SHA_A,
            "--run-id",
            "500",
            "--run-attempt",
            "1",
            "--expect-sha256",
            &bin_sha,
        ])
        .env("QEMINGA_E2E_CONNECT", "qemu:///session")
        .output()
        .unwrap();
    assert!(ensure.status.success(), "ensure-result:\n{}", text(&ensure));

    let stage_dir = tmp.path().join("stage");
    let stage = Command::new("bash")
        .arg(&kvm_script)
        .args([
            "stage-evidence",
            "--out",
            out_dir.to_str().unwrap(),
            "--stage",
            stage_dir.to_str().unwrap(),
            "--arch",
            "aarch64",
            "--source-sha",
            SHA_A,
            "--run-id",
            "500",
            "--run-attempt",
            "1",
            "--expect-sha256",
            &bin_sha,
        ])
        .env("QEMINGA_E2E_CONNECT", "qemu:///session")
        .output()
        .unwrap();
    assert!(stage.status.success(), "stage-evidence:\n{}", text(&stage));

    let read_res = Command::new("python3")
        .args([
            "-IB",
            root()
                .join("scripts/ci/libvirt_kvm_sysfs.py")
                .to_str()
                .unwrap(),
            "read-session-evidence-stdout",
            stage_dir.to_str().unwrap(),
            "result.json",
        ])
        .output()
        .unwrap();
    assert!(
        read_res.status.success(),
        "read-session-evidence-stdout:\n{}",
        text(&read_res)
    );
    let parsed: serde_json::Value = serde_json::from_slice(&read_res.stdout).unwrap();
    assert_eq!(parsed["result"], "pass", "{parsed}");
    assert_eq!(parsed["source_sha"], SHA_A, "{parsed}");
    assert_eq!(parsed["candidate_binary_sha256"], bin_sha, "{parsed}");
    assert_eq!(parsed["architecture"], "aarch64", "{parsed}");

    let verify = Command::new("bash")
        .arg(&kvm_script)
        .args([
            "verify-pass",
            "--out",
            stage_dir.to_str().unwrap(),
            "--arch",
            "aarch64",
            "--source-sha",
            SHA_A,
            "--expect-sha256",
            &bin_sha,
        ])
        .env("QEMINGA_E2E_CONNECT", "qemu:///session")
        .output()
        .unwrap();
    assert!(verify.status.success(), "verify-pass:\n{}", text(&verify));
    let _ = SHA_B;
}

#[test]
fn aws_arm64_docs_oidc_trust_and_iam_policies_match_workflow() {
    let wf = aws_workflow();
    let wf_name = wf
        .lines()
        .find_map(|l| l.strip_prefix("name:"))
        .map(str::trim)
        .expect("workflow must define top-level name:");

    let doc_path = root().join("docs/testing.md");
    let doc = std::fs::read_to_string(&doc_path).unwrap();
    let start = doc
        .find("### AWS EC2 arm64 Spot KVM smoke lane")
        .expect("docs/testing.md must document AWS EC2 arm64 Spot KVM lane");
    let rest = &doc[start..];
    let end = rest[1..].find("\n### ").map_or(rest.len(), |idx| idx + 1);
    let section = &rest[..end];

    // Document how operators inspect their repository's OIDC subject prefix and the one-time
    // AWS Spot service-linked role prerequisite.
    assert!(
        section.contains("gh api repos/OWNER/REPO/actions/oidc/customization/sub"),
        "docs must show how to inspect repository OIDC subject format"
    );
    assert!(
        section.contains("AWSServiceRoleForEC2Spot") && section.contains("spot.amazonaws.com"),
        "docs must document the one-time AWSServiceRoleForEC2Spot prerequisite"
    );

    // Extract the JSON fenced blocks (trust policy + permissions policy) from the section.
    let mut json_blocks = Vec::new();
    let mut cursor = section;
    while let Some(open) = cursor.find("```json\n") {
        let after = &cursor[open + "```json\n".len()..];
        let close = after.find("\n```").expect("unclosed ```json block");
        let block = &after[..close];
        let val: serde_json::Value = serde_json::from_str(block)
            .unwrap_or_else(|e| panic!("invalid JSON in docs/testing.md: {e}\n{block}"));
        json_blocks.push((block.to_owned(), val));
        cursor = &after[close + 4..];
    }
    assert_eq!(
        json_blocks.len(),
        2,
        "expected trust policy + permissions policy JSON blocks"
    );

    // 1. Trust policy checks: immutable repo subject, direct-workflow claims only (NO job_workflow_ref).
    let (trust_raw, trust) = &json_blocks[0];
    assert!(
        !trust_raw.contains("job_workflow_ref"),
        "direct workflow must not require reusable-workflow-only job_workflow_ref:\n{trust_raw}"
    );
    let cond = &trust["Statement"][0]["Condition"]["StringEquals"];
    assert_eq!(
        cond["token.actions.githubusercontent.com:aud"],
        "sts.amazonaws.com"
    );
    assert_eq!(
        cond["token.actions.githubusercontent.com:sub"],
        "repo:vicaya@11239/qeminga@1336322369:ref:refs/heads/main"
    );
    assert_eq!(
        cond["token.actions.githubusercontent.com:repository_id"],
        "1336322369"
    );
    assert_eq!(
        cond["token.actions.githubusercontent.com:ref"],
        "refs/heads/main"
    );
    assert_eq!(
        cond["token.actions.githubusercontent.com:workflow"],
        wf_name
    );

    // 2. Permissions policy checks: includes ec2:DescribeSecurityGroups for lost-reply teardown,
    //    and keeps the CI role EC2-only (zero iam:* actions).
    let (perm_raw, perm) = &json_blocks[1];
    assert!(
        !perm_raw.contains("iam:"),
        "CI role must remain EC2-only with no iam:* permissions:\n{perm_raw}"
    );
    let statements = perm["Statement"].as_array().unwrap();
    let has_action = |wanted: &str| -> bool {
        statements.iter().any(|st| match &st["Action"] {
            serde_json::Value::String(s) => s == wanted,
            serde_json::Value::Array(arr) => arr.iter().any(|a| a.as_str() == Some(wanted)),
            _ => false,
        })
    };
    assert!(
        has_action("ec2:DescribeSecurityGroups"),
        "IAM permissions must include ec2:DescribeSecurityGroups for lost CreateSecurityGroup reconciliation"
    );
    assert!(has_action("ec2:DescribeInstances"));
    assert!(has_action("ec2:TerminateInstances"));
    assert!(has_action("ec2:DeleteSecurityGroup"));
}

#[test]
fn aws_arm64_launch_and_teardown_reconcile_lost_create_responses() {
    require_jq();
    let tmp = private_tempdir();
    let bin = tmp.path().join("bin");
    std::fs::create_dir(&bin).unwrap();

    write_executable(
        &bin.join("curl"),
        "#!/usr/bin/env bash\necho '198.51.100.42'\n",
    );
    write_executable(&bin.join("ssh"), "#!/usr/bin/env bash\nexit 1\n");

    // Stateful fake aws CLI that can drop CreateSecurityGroup or RunInstances responses
    // AFTER recording the created resource server-side, enforcing DependencyViolation if
    // teardown tries to delete an SG before terminating the orphaned instance.
    write_executable(
        &bin.join("aws"),
        r#"#!/usr/bin/env bash
set -euo pipefail
printf 'AWS:%s\n' "$*" >> "$FAKE_CALL_LOG"
args="$*"
case "$args" in
    *"ec2 describe-instance-types"*)
        echo '[{"Type":"c6g.metal","Arches":["arm64"]}]'
        ;;
    *"ec2 describe-images"*)
        printf 'ami-0abcdef1234567890\t/dev/sda1\n'
        ;;
    *"ec2 describe-vpcs"*)
        echo 'vpc-0123456789abcdef0'
        ;;
    *"ec2 describe-subnets"*)
        printf 'subnet-aaaa1111\tus-east-1a\tvpc-0123456789abcdef0\n'
        ;;
    *"ec2 describe-instance-type-offerings"*)
        echo 'us-east-1a'
        ;;
    *"ec2 create-security-group"*)
        if [ "${FAKE_MODE:-}" = "lost_sg_reply" ]; then
            echo 'sg-02222222222222222' > "$FAKE_SERVER_DIR/sg_id"
            echo 'Read timeout on endpoint URL' >&2
            exit 255
        fi
        if [ "${FAKE_MODE:-}" = "sg_hard_fail" ]; then
            echo 'An error occurred (SecurityGroupLimitExceeded)' >&2
            exit 254
        fi
        if [ "${FAKE_MODE:-}" = "fresh_sg_not_found" ]; then
            echo 'sg-03333333333333333' > "$FAKE_SERVER_DIR/sg_id"
            echo 'sg-03333333333333333'
            exit 0
        fi
        echo 'sg-01111111111111111' > "$FAKE_SERVER_DIR/sg_id"
        echo 'sg-01111111111111111'
        ;;
    *"ec2 authorize-security-group-ingress"*)
        if [ "${FAKE_MODE:-}" = "fresh_sg_not_found" ]; then
            echo 'An error occurred (InvalidGroup.NotFound) when calling the AuthorizeSecurityGroupIngress operation' >&2
            exit 254
        fi
        ;;
    *"ec2 run-instances"*)
        if [ "${FAKE_MODE:-}" = "lost_run_reply" ]; then
            tok="$(printf '%s\n' "$@" | awk '$0 == "--client-token" { getline; print; exit }')"
            printf '%s\ti-09999999999999999\n' "$tok" > "$FAKE_SERVER_DIR/instance"
            echo 'Connection was closed before we received a valid response' >&2
            exit 255
        fi
        echo 'i-0000000000000000'
        ;;
    *"ec2 describe-instances"*)
        if [ "${FAKE_DESCRIBE_FAIL:-}" = "instances" ]; then
            echo 'An error occurred (RequestExpired)' >&2
            exit 254
        fi
        if [ -f "$FAKE_SERVER_DIR/instance" ] && [ ! -f "$FAKE_SERVER_DIR/instance_terminated" ]; then
            [[ "$args" == *"Name=tag:qeminga-managed,Values=true"* ]] || { echo "missing managed tag filter" >&2; exit 1; }
            [[ "$args" == *"Name=tag:qeminga-workflow,Values=libvirt-kvm-aws-arm64"* ]] || { echo "missing workflow tag filter" >&2; exit 1; }
            n=0
            [ -f "$FAKE_SERVER_DIR/inst_desc_calls" ] && n="$(cat "$FAKE_SERVER_DIR/inst_desc_calls")"
            n=$((n + 1))
            echo "$n" > "$FAKE_SERVER_DIR/inst_desc_calls"
            delay="${FAKE_INST_DELAY:-0}"
            if [ "$n" -le "$delay" ]; then
                echo ""
                exit 0
            fi
            IFS=$'\t' read -r stored_tok stored_id < "$FAKE_SERVER_DIR/instance"
            if [[ "$args" == *"Name=client-token,Values="*"${stored_tok}"* ]]; then
                echo "$stored_id"
                exit 0
            fi
        fi
        echo ""
        ;;
    *"ec2 describe-security-groups"*)
        printf '%s\n' "${AWS_MAX_ATTEMPTS:-unset}" > "$FAKE_SERVER_DIR/sg_desc_max_attempts"
        if [ "${FAKE_DESCRIBE_FAIL:-}" = "sgs" ]; then
            echo 'An error occurred (RequestExpired)' >&2
            exit 254
        fi
        if [ "${FAKE_DESCRIBE_AFTER_DEL_FAIL:-0}" = "1" ] && [ -f "$FAKE_SERVER_DIR/sg_del_calls" ]; then
            echo 'Read timeout on endpoint URL' >&2
            exit 255
        fi
        if [[ "$args" == *"Name=group-id,Values=sg-"* ]]; then
            if [ -f "$FAKE_SERVER_DIR/sg_id" ] && [ ! -f "$FAKE_SERVER_DIR/sg_deleted" ]; then
                idn=0
                [ -f "$FAKE_SERVER_DIR/sg_id_desc_calls" ] && idn="$(cat "$FAKE_SERVER_DIR/sg_id_desc_calls")"
                idn=$((idn + 1))
                echo "$idn" > "$FAKE_SERVER_DIR/sg_id_desc_calls"
                id_delay="${FAKE_SG_ID_DELAY:-0}"
                if [ "$idn" -le "$id_delay" ]; then
                    echo "None"
                    exit 0
                fi
                stored_sg="$(cat "$FAKE_SERVER_DIR/sg_id")"
                if [[ "$args" == *"Name=group-id,Values=${stored_sg}"* ]]; then
                    echo "$stored_sg"
                    exit 0
                fi
            fi
            echo "None"
            exit 0
        fi
        [[ "$args" == *"Name=vpc-id,Values=vpc-0123456789abcdef0"* ]] || { echo "missing vpc-id filter" >&2; exit 1; }
        [[ "$args" == *"Name=group-name,Values=qeminga-kvm-arm64-"* ]] || { echo "missing group-name filter" >&2; exit 1; }
        [[ "$args" == *"Name=tag:qeminga-managed,Values=true"* ]] || { echo "missing managed tag filter" >&2; exit 1; }
        [[ "$args" == *"Name=tag:qeminga-workflow,Values=libvirt-kvm-aws-arm64"* ]] || { echo "missing workflow tag filter" >&2; exit 1; }
        if [ -f "$FAKE_SERVER_DIR/sg_id" ] && [ ! -f "$FAKE_SERVER_DIR/sg_deleted" ]; then
            n=0
            [ -f "$FAKE_SERVER_DIR/sg_desc_calls" ] && n="$(cat "$FAKE_SERVER_DIR/sg_desc_calls")"
            n=$((n + 1))
            echo "$n" > "$FAKE_SERVER_DIR/sg_desc_calls"
            delay="${FAKE_SG_DELAY:-0}"
            if [ "$n" -le "$delay" ]; then
                echo "None"
                exit 0
            fi
            cat "$FAKE_SERVER_DIR/sg_id"
            exit 0
        fi
        echo "None"
        ;;
    *"ec2 terminate-instances"*)
        touch "$FAKE_SERVER_DIR/instance_terminated"
        ;;
    *"ec2 wait instance-terminated"*)
        ;;
    *"ec2 delete-security-group"*)
        max_attempts="${AWS_MAX_ATTEMPTS:-3}"
        for cli_try in $(seq 1 "$max_attempts"); do
            if [ -f "$FAKE_SERVER_DIR/instance" ] && [ ! -f "$FAKE_SERVER_DIR/instance_terminated" ]; then
                echo 'An error occurred (DependencyViolation) when calling the DeleteSecurityGroup operation' >&2
                exit 254
            fi
            dn=0
            [ -f "$FAKE_SERVER_DIR/sg_del_calls" ] && dn="$(cat "$FAKE_SERVER_DIR/sg_del_calls")"
            dn=$((dn + 1))
            echo "$dn" > "$FAKE_SERVER_DIR/sg_del_calls"
            if [ "${FAKE_DEL_DENIED:-0}" = "1" ]; then
                echo 'An error occurred (UnauthorizedOperation) when calling the DeleteSecurityGroup operation: You are not authorized to perform this operation.' >&2
                exit 254
            fi
            if [ "${FAKE_DEL_RETRY_DENIED:-0}" = "1" ] && [ "$dn" -ge 2 ]; then
                echo 'An error occurred (UnauthorizedOperation) when calling the DeleteSecurityGroup operation: You are not authorized to perform this operation.' >&2
                exit 254
            fi
            th_delay="${FAKE_DEL_THROTTLE:-0}"
            if [ "$dn" -le "$th_delay" ]; then
                if [ "$cli_try" -lt "$max_attempts" ]; then
                    continue
                fi
                echo 'An error occurred (RequestLimitExceeded) when calling the DeleteSecurityGroup operation: Request limit exceeded.' >&2
                exit 254
            fi
            if [ -f "$FAKE_SERVER_DIR/sg_deleted" ]; then
                echo 'An error occurred (InvalidGroup.NotFound) when calling the DeleteSecurityGroup operation' >&2
                exit 254
            fi
            if [ "${FAKE_DEL_LOST_REPLY:-0}" = "1" ] && [ "$dn" -eq 1 ]; then
                touch "$FAKE_SERVER_DIR/sg_deleted"
                if [ "$cli_try" -lt "$max_attempts" ]; then
                    continue
                fi
                echo 'Connection was closed before we received a valid response' >&2
                exit 255
            fi
            if [ "${FAKE_DEL_FAIL_ONCE:-0}" = "1" ] && [ "$dn" -eq 1 ]; then
                if [ "$cli_try" -lt "$max_attempts" ]; then
                    continue
                fi
                echo 'An error occurred (InternalError) when calling the DeleteSecurityGroup operation' >&2
                exit 254
            fi
            nf_delay="${FAKE_DEL_NOT_FOUND:-0}"
            if [ "$dn" -le "$nf_delay" ]; then
                echo 'An error occurred (InvalidGroup.NotFound) when calling the DeleteSecurityGroup operation' >&2
                exit 254
            fi
            touch "$FAKE_SERVER_DIR/sg_deleted"
            exit 0
        done
        ;;
    *)
        echo "unexpected aws command: $args" >&2
        exit 99
        ;;
esac
"#,
    );

    // Subcase A: RunInstances accepts instance server-side then drops the CLI reply.
    let srv_a = tmp.path().join("srv_a");
    let state_a = tmp.path().join("state_a");
    let log_a = tmp.path().join("log_a");
    std::fs::create_dir(&srv_a).unwrap();
    let launch_a = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_a.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "701",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_a.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_a.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(
        !launch_a.status.success(),
        "lost RunInstances reply must fail launch"
    );
    let kv_a = parse_kv_file(&state_a.join("state.env"));
    assert_eq!(kv_a.get("REGION").map(String::as_str), Some("us-east-1"));
    assert_eq!(
        kv_a.get("SG_ID").map(String::as_str),
        Some("sg-01111111111111111")
    );
    assert_eq!(
        kv_a.get("CLIENT_TOKENS").map(String::as_str),
        Some("qeminga-701-1-1")
    );

    let td_a = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_a.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_a.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_a.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_a.status.success(),
        "teardown must reconcile and terminate orphaned instance before deleting SG:\n{}",
        text(&td_a)
    );
    assert!(srv_a.join("instance_terminated").exists());
    assert!(srv_a.join("sg_deleted").exists());
    let calls_a = std::fs::read_to_string(&log_a).unwrap();
    assert!(
        calls_a.contains(
            "ec2 terminate-instances --region us-east-1 --instance-ids i-09999999999999999"
        ),
        "{calls_a}"
    );
    assert!(
        calls_a.contains(
            "ec2 delete-security-group --region us-east-1 --group-id sg-01111111111111111"
        ),
        "{calls_a}"
    );

    // Subcase B: CreateSecurityGroup succeeds server-side then drops the CLI reply.
    let srv_b = tmp.path().join("srv_b");
    let state_b = tmp.path().join("state_b");
    let log_b = tmp.path().join("log_b");
    std::fs::create_dir(&srv_b).unwrap();
    let launch_b = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_b.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "702",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_sg_reply"),
            ("FAKE_SERVER_DIR", srv_b.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_b.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(
        !launch_b.status.success(),
        "lost CreateSecurityGroup reply must fail launch"
    );
    let kv_b = parse_kv_file(&state_b.join("state.env"));
    assert_eq!(kv_b.get("REGION").map(String::as_str), Some("us-east-1"));
    assert_eq!(
        kv_b.get("VPC_ID").map(String::as_str),
        Some("vpc-0123456789abcdef0")
    );
    assert_eq!(
        kv_b.get("SG_NAME").map(String::as_str),
        Some("qeminga-kvm-arm64-702-1")
    );

    let td_b = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_b.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_b.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_b.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_b.status.success(),
        "teardown must reconcile and delete SG created before lost reply:\n{}",
        text(&td_b)
    );
    assert!(srv_b.join("sg_deleted").exists());
    let calls_b = std::fs::read_to_string(&log_b).unwrap();
    assert!(
        calls_b.contains("ec2 describe-security-groups"),
        "{calls_b}"
    );
    assert!(
        calls_b.contains(
            "ec2 delete-security-group --region us-east-1 --group-id sg-02222222222222222"
        ),
        "{calls_b}"
    );

    // Subcase C: Genuine CreateSecurityGroup rejection (nothing created server-side) -> teardown exits 0 cleanly.
    let srv_c = tmp.path().join("srv_c");
    let state_c = tmp.path().join("state_c");
    let log_c = tmp.path().join("log_c");
    std::fs::create_dir(&srv_c).unwrap();
    let launch_c = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_c.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "703",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "sg_hard_fail"),
            ("FAKE_SERVER_DIR", srv_c.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_c.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_c.status.success());
    let td_c = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_c.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_c.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_c.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(td_c.status.success(), "{}", text(&td_c));
    let calls_c = std::fs::read_to_string(&log_c).unwrap();
    assert!(
        calls_c.contains("ec2 describe-security-groups"),
        "{calls_c}"
    );
    assert!(!calls_c.contains("ec2 delete-security-group"), "{calls_c}");

    // Subcase D: Describe API error during reconciliation must fail teardown non-zero.
    let srv_d = tmp.path().join("srv_d");
    let state_d = tmp.path().join("state_d");
    let log_d = tmp.path().join("log_d");
    std::fs::create_dir(&srv_d).unwrap();
    let launch_d = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_d.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "709",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_d.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_d.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_d.status.success());
    let td_err = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_d.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_d.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_d.to_str().unwrap()),
            ("FAKE_DESCRIBE_FAIL", "instances"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        !td_err.status.success(),
        "teardown must fail non-zero when instance reconciliation describe fails"
    );

    // Subcase E: Eventual consistency on lost CreateSecurityGroup reply — first
    // describe-security-groups returns empty ("None"), second returns sg-02222222222222222.
    let srv_e = tmp.path().join("srv_e");
    let state_e = tmp.path().join("state_e");
    let log_e = tmp.path().join("log_e");
    std::fs::create_dir(&srv_e).unwrap();
    let launch_e = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_e.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "704",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_sg_reply"),
            ("FAKE_SERVER_DIR", srv_e.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_e.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_e.status.success());
    let td_e = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_e.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_e.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_e.to_str().unwrap()),
            ("FAKE_SG_DELAY", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_e.status.success(),
        "teardown must retry SG discovery after initial empty describe:\n{}",
        text(&td_e)
    );
    assert!(
        srv_e.join("sg_deleted").exists(),
        "delayed SG must be discovered and deleted in a single teardown"
    );
    assert_eq!(
        std::fs::read_to_string(srv_e.join("sg_desc_calls"))
            .unwrap()
            .trim(),
        "2"
    );

    // Subcase F: Eventual consistency on lost RunInstances reply — first describe-instances
    // returns empty, second returns i-09999999999999999.
    let srv_f = tmp.path().join("srv_f");
    let state_f = tmp.path().join("state_f");
    let log_f = tmp.path().join("log_f");
    std::fs::create_dir(&srv_f).unwrap();
    let launch_f = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_f.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "705",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_f.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_f.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_f.status.success());
    let td_f = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_f.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_f.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_f.to_str().unwrap()),
            ("FAKE_INST_DELAY", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_f.status.success(),
        "teardown must retry instance discovery after initial empty describe:\n{}",
        text(&td_f)
    );
    assert!(srv_f.join("instance_terminated").exists());
    assert!(srv_f.join("sg_deleted").exists());
    assert_eq!(
        std::fs::read_to_string(srv_f.join("inst_desc_calls"))
            .unwrap()
            .trim(),
        "2"
    );

    // Subcase G: Extreme propagation lag — instance stays hidden for all 4 initial
    // describe-instances attempts, then becomes visible once delete-security-group hits
    // DependencyViolation; teardown must refresh instance discovery, terminate it, and delete SG.
    let srv_g = tmp.path().join("srv_g");
    let state_g = tmp.path().join("state_g");
    let log_g = tmp.path().join("log_g");
    std::fs::create_dir(&srv_g).unwrap();
    let launch_g = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_g.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "706",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_g.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_g.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_g.status.success());
    let td_g = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_g.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_g.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_g.to_str().unwrap()),
            ("FAKE_INST_DELAY", "4"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_g.status.success(),
        "teardown must re-discover and terminate attached instance on DependencyViolation:\n{}",
        text(&td_g)
    );
    assert!(srv_g.join("instance_terminated").exists());
    assert!(srv_g.join("sg_deleted").exists());
    let inst_calls: u32 = std::fs::read_to_string(srv_g.join("inst_desc_calls"))
        .unwrap()
        .trim()
        .parse()
        .unwrap();
    assert!(
        inst_calls >= 5,
        "expected refresh describe-instances after initial 4 attempts on DependencyViolation, got {inst_calls}"
    );

    // Subcase H: Ambiguous CreateSecurityGroup where lookup exhausts all 4 attempts
    // (FAKE_SG_DELAY=4) MUST fail closed (non-zero) and report the region + group name
    // so an operator knows cleanup is incomplete (unlike definitive rejection in Subcase C).
    let srv_h = tmp.path().join("srv_h");
    let state_h = tmp.path().join("state_h");
    let log_h = tmp.path().join("log_h");
    std::fs::create_dir(&srv_h).unwrap();
    let launch_h = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_h.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "707",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_sg_reply"),
            ("FAKE_SERVER_DIR", srv_h.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_h.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_h.status.success());
    let td_h1 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_h.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_h.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_h.to_str().unwrap()),
            ("FAKE_SG_DELAY", "4"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    let td_h1_out = text(&td_h1);
    assert!(
        !td_h1.status.success(),
        "exhausting SG discovery after an unconfirmed CreateSecurityGroup must fail non-zero:\n{td_h1_out}"
    );
    assert!(
        td_h1_out.contains("us-east-1") && td_h1_out.contains("qeminga-kvm-arm64-707-1"),
        "incomplete SG cleanup diagnostic must include region and group name:\n{td_h1_out}"
    );
    assert!(!srv_h.join("sg_deleted").exists());
    // A second teardown once propagated discovers and deletes the group cleanly.
    let td_h2 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_h.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_h.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_h.to_str().unwrap()),
            ("FAKE_SG_DELAY", "4"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(td_h2.status.success(), "{}", text(&td_h2));
    assert!(srv_h.join("sg_deleted").exists());

    // Subcase I: Instance becomes visible on the 12th DependencyViolation attempt
    // (4 initial + 11 failed refreshes + 12th refresh = 16th describe-instances call).
    // Teardown must terminate the instance AND run one final delete-security-group attempt
    // so the group is deleted in the same invocation.
    let srv_i = tmp.path().join("srv_i");
    let state_i = tmp.path().join("state_i");
    let log_i = tmp.path().join("log_i");
    std::fs::create_dir(&srv_i).unwrap();
    let launch_i = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_i.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "708",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_i.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_i.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_i.status.success());
    let td_i = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_i.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_i.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_i.to_str().unwrap()),
            ("FAKE_INST_DELAY", "15"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_i.status.success(),
        "teardown must perform one final SG delete after 12th-attempt instance recovery:\n{}",
        text(&td_i)
    );
    assert!(srv_i.join("instance_terminated").exists());
    assert!(srv_i.join("sg_deleted").exists());

    // Subcase J: Freshly created SG returns temporary InvalidGroup.NotFound on ingress
    // and on the first delete-security-group call; teardown must retry and confirm deletion.
    let srv_j = tmp.path().join("srv_j");
    let state_j = tmp.path().join("state_j");
    let log_j = tmp.path().join("log_j");
    std::fs::create_dir(&srv_j).unwrap();
    let launch_j = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_j.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "710",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "fresh_sg_not_found"),
            ("FAKE_SERVER_DIR", srv_j.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_j.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_j.status.success());
    let td_j = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_j.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_j.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_j.to_str().unwrap()),
            ("FAKE_DEL_NOT_FOUND", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_j.status.success(),
        "teardown must retry temporary InvalidGroup.NotFound on a freshly created SG:\n{}",
        text(&td_j)
    );
    assert!(
        srv_j.join("sg_deleted").exists(),
        "fresh SG must actually be deleted after retrying temporary InvalidGroup.NotFound"
    );
    assert_eq!(
        std::fs::read_to_string(srv_j.join("sg_del_calls"))
            .unwrap()
            .trim(),
        "2"
    );

    // Subcase K: Freshly created SG returns InvalidGroup.NotFound across all 4 delete
    // attempts (still propagating); teardown MUST report uncertainty (non-zero) rather
    // than silently succeeding while the group still exists, and a later retry deletes it.
    let srv_k = tmp.path().join("srv_k");
    let state_k = tmp.path().join("state_k");
    let log_k = tmp.path().join("log_k");
    std::fs::create_dir(&srv_k).unwrap();
    let launch_k = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_k.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "711",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "fresh_sg_not_found"),
            ("FAKE_SERVER_DIR", srv_k.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_k.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_k.status.success());
    let td_k1 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_k.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_k.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_k.to_str().unwrap()),
            ("FAKE_DEL_NOT_FOUND", "4"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        !td_k1.status.success(),
        "persistent InvalidGroup.NotFound on an acknowledged SG must fail closed:\n{}",
        text(&td_k1)
    );
    assert!(!srv_k.join("sg_deleted").exists());
    let td_k2 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_k.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_k.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_k.to_str().unwrap()),
            ("FAKE_DEL_NOT_FOUND", "4"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(td_k2.status.success(), "{}", text(&td_k2));
    assert!(srv_k.join("sg_deleted").exists());

    // Subcase L: Persistent per-resource cleanup across retries — lost RunInstances reply,
    // first teardown terminates instance (persisting RUN_STATE=terminated) then SG delete
    // fails once; second teardown deletes SG and exits 0; third replay exits 0 with no new calls.
    let srv_l = tmp.path().join("srv_l");
    let state_l = tmp.path().join("state_l");
    let log_l = tmp.path().join("log_l");
    std::fs::create_dir(&srv_l).unwrap();
    let launch_l = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_l.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "712",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_l.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_l.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_l.status.success());
    let td_l1 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_l.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_l.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_l.to_str().unwrap()),
            ("FAKE_DEL_FAIL_ONCE", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        !td_l1.status.success(),
        "first teardown must fail when delete-security-group returns InternalError"
    );
    assert!(srv_l.join("instance_terminated").exists());
    assert!(!srv_l.join("sg_deleted").exists());
    let kv_l1 = parse_kv_file(&state_l.join("state.env"));
    assert_eq!(
        kv_l1.get("RUN_STATE").map(String::as_str),
        Some("terminated")
    );

    let td_l2 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_l.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_l.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_l.to_str().unwrap()),
            ("FAKE_DEL_FAIL_ONCE", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_l2.status.success(),
        "retry teardown must delete remaining SG and succeed without flagging already-terminated instance:\n{}",
        text(&td_l2)
    );
    assert!(srv_l.join("sg_deleted").exists());
    let kv_l2 = parse_kv_file(&state_l.join("state.env"));
    assert_eq!(
        kv_l2.get("SG_CREATE_STATE").map(String::as_str),
        Some("deleted")
    );

    // Replay after full cleanup (both lost-run state_l and lost-sg state_b) must succeed cleanly
    // with zero additional AWS API calls.
    std::fs::write(&log_l, "").unwrap();
    let td_l3 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_l.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_l.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_l.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(td_l3.status.success(), "{}", text(&td_l3));
    assert!(
        std::fs::read_to_string(&log_l).unwrap().is_empty(),
        "idempotent replay after retired cleanup should make no AWS calls"
    );

    // Subcase M: Replay teardown on state_b (after lost CreateSecurityGroup was recovered & deleted)
    // must also succeed cleanly with zero AWS calls instead of re-probing and failing.
    std::fs::write(&log_b, "").unwrap();
    let td_b2 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_b.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_b.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_b.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_b2.status.success(),
        "replay after recovered SG deletion must exit 0:\n{}",
        text(&td_b2)
    );
    assert!(std::fs::read_to_string(&log_b).unwrap().is_empty());

    // Subcase N: Lost DeleteSecurityGroup acknowledgement for a previously observed group.
    // First delete commits server-side and drops the reply (with describe temporarily
    // unreachable so teardown #1 fails). Teardown #2 sees InvalidGroup.NotFound on the
    // observed+submitted group, confirms absence by ID via describe-security-groups,
    // retires SG_CREATE_STATE=deleted, and exits 0; teardown #3 replays with zero AWS calls.
    let srv_n = tmp.path().join("srv_n");
    let state_n = tmp.path().join("state_n");
    let log_n = tmp.path().join("log_n");
    std::fs::create_dir(&srv_n).unwrap();
    let launch_n = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_n.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "713",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_sg_reply"),
            ("FAKE_SERVER_DIR", srv_n.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_n.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_n.status.success());
    let td_n1 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_n.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_n.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_n.to_str().unwrap()),
            ("FAKE_DEL_LOST_REPLY", "1"),
            ("FAKE_DESCRIBE_AFTER_DEL_FAIL", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        !td_n1.status.success(),
        "teardown #1 must fail when delete reply is lost and immediate describe fails"
    );
    assert!(srv_n.join("sg_deleted").exists());
    let kv_n1 = parse_kv_file(&state_n.join("state.env"));
    assert_eq!(kv_n1.get("SG_OBSERVED").map(String::as_str), Some("1"));
    assert_eq!(
        kv_n1.get("SG_DELETE_SUBMITTED").map(String::as_str),
        Some("1")
    );

    let td_n2 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_n.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_n.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_n.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_n2.status.success(),
        "teardown #2 must confirm absence by ID after lost delete reply on observed group:\n{}",
        text(&td_n2)
    );
    let calls_n = std::fs::read_to_string(&log_n).unwrap();
    assert!(
        calls_n.contains("Name=group-id,Values=sg-02222222222222222"),
        "expected absence confirmation by group-id:\n{calls_n}"
    );
    let kv_n2 = parse_kv_file(&state_n.join("state.env"));
    assert_eq!(
        kv_n2.get("SG_CREATE_STATE").map(String::as_str),
        Some("deleted")
    );

    std::fs::write(&log_n, "").unwrap();
    let td_n3 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_n.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_n.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_n.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(td_n3.status.success(), "{}", text(&td_n3));
    assert!(std::fs::read_to_string(&log_n).unwrap().is_empty());

    // Subcase N2: Same lost delete reply when describe IS reachable during teardown #1 —
    // teardown #1 immediately reconciles absence by ID and exits 0 in one invocation.
    let srv_n2 = tmp.path().join("srv_n2");
    let state_n2 = tmp.path().join("state_n2");
    let log_n2 = tmp.path().join("log_n2");
    std::fs::create_dir(&srv_n2).unwrap();
    let launch_n2 = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_n2.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "714",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_sg_reply"),
            ("FAKE_SERVER_DIR", srv_n2.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_n2.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_n2.status.success());
    let td_n2_single = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_n2.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_n2.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_n2.to_str().unwrap()),
            ("FAKE_DEL_LOST_REPLY", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_n2_single.status.success(),
        "teardown should reconcile lost delete reply in one invocation when describe confirms absence:\n{}",
        text(&td_n2_single)
    );
    assert!(srv_n2.join("sg_deleted").exists());

    // Subcase N3: A group observed via authorize-security-group-ingress during launch
    // (SG_OBSERVED=1 persisted by cmd_launch, unlike Subcase K where ingress failed)
    // also reconciles a lost DeleteSecurityGroup reply across teardown retries.
    let kv_k = parse_kv_file(&state_k.join("state.env"));
    assert_eq!(
        kv_k.get("SG_OBSERVED"),
        None,
        "fresh SG whose ingress authorization failed must never be marked SG_OBSERVED"
    );
    let srv_n3 = tmp.path().join("srv_n3");
    let state_n3 = tmp.path().join("state_n3");
    let log_n3 = tmp.path().join("log_n3");
    std::fs::create_dir(&srv_n3).unwrap();
    let launch_n3 = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_n3.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "715",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_n3.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_n3.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_n3.status.success());
    let kv_n3_launch = parse_kv_file(&state_n3.join("state.env"));
    assert_eq!(
        kv_n3_launch.get("SG_OBSERVED").map(String::as_str),
        Some("1")
    );
    let td_n3_1 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_n3.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_n3.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_n3.to_str().unwrap()),
            ("FAKE_DEL_LOST_REPLY", "1"),
            ("FAKE_DESCRIBE_AFTER_DEL_FAIL", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(!td_n3_1.status.success());
    let td_n3_2 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_n3.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_n3.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_n3.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_n3_2.status.success(),
        "teardown #2 must reconcile lost delete reply for launch-observed SG:\n{}",
        text(&td_n3_2)
    );
    let kv_n3_done = parse_kv_file(&state_n3.join("state.env"));
    assert_eq!(
        kv_n3_done.get("SG_CREATE_STATE").map(String::as_str),
        Some("deleted")
    );

    // Subcase O1: Explicitly denied DeleteSecurityGroup (UnauthorizedOperation) on an
    // observed group while ID lookups temporarily return empty during EC2 propagation.
    // Teardown MUST NOT probe absence or mark SG_CREATE_STATE=deleted; once permissions
    // are restored, a retry teardown must delete the group.
    let srv_o1 = tmp.path().join("srv_o1");
    let state_o1 = tmp.path().join("state_o1");
    let log_o1 = tmp.path().join("log_o1");
    std::fs::create_dir(&srv_o1).unwrap();
    let launch_o1 = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_o1.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "716",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_o1.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_o1.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_o1.status.success());
    let td_o1_denied = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_o1.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_o1.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_o1.to_str().unwrap()),
            ("FAKE_DEL_DENIED", "1"),
            ("FAKE_SG_ID_DELAY", "2"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        !td_o1_denied.status.success(),
        "explicitly denied delete must fail closed even if ID lookups return empty:\n{}",
        text(&td_o1_denied)
    );
    assert!(!srv_o1.join("sg_deleted").exists());
    let kv_o1_denied = parse_kv_file(&state_o1.join("state.env"));
    assert_eq!(
        kv_o1_denied.get("SG_CREATE_STATE").map(String::as_str),
        Some("created")
    );
    assert_eq!(kv_o1_denied.get("SG_DELETE_SUBMITTED"), None);
    let calls_o1 = std::fs::read_to_string(&log_o1).unwrap();
    assert!(
        !calls_o1.contains("Name=group-id,Values="),
        "definitive delete rejection must not run absence-by-ID reconciliation:\n{calls_o1}"
    );
    let td_o1_retry = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_o1.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_o1.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_o1.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_o1_retry.status.success(),
        "retry after delete permission restored must delete SG:\n{}",
        text(&td_o1_retry)
    );
    assert!(srv_o1.join("sg_deleted").exists());

    // Subcase O2: Same definitive UnauthorizedOperation on the post-loop final delete
    // after late instance recovery on the 12th DependencyViolation attempt.
    let srv_o2 = tmp.path().join("srv_o2");
    let state_o2 = tmp.path().join("state_o2");
    let log_o2 = tmp.path().join("log_o2");
    std::fs::create_dir(&srv_o2).unwrap();
    let launch_o2 = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_o2.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "717",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_o2.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_o2.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_o2.status.success());
    let td_o2_denied = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_o2.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_o2.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_o2.to_str().unwrap()),
            ("FAKE_INST_DELAY", "15"),
            ("FAKE_DEL_DENIED", "1"),
            ("FAKE_SG_ID_DELAY", "2"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        !td_o2_denied.status.success(),
        "post-loop denied delete must fail closed even if ID lookups return empty:\n{}",
        text(&td_o2_denied)
    );
    assert!(srv_o2.join("instance_terminated").exists());
    assert!(!srv_o2.join("sg_deleted").exists());
    let kv_o2_denied = parse_kv_file(&state_o2.join("state.env"));
    assert_eq!(
        kv_o2_denied.get("SG_CREATE_STATE").map(String::as_str),
        Some("created")
    );
    assert_eq!(kv_o2_denied.get("SG_DELETE_SUBMITTED"), None);
    let td_o2_retry = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_o2.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_o2.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_o2.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_o2_retry.status.success(),
        "retry after post-loop denied delete must delete SG:\n{}",
        text(&td_o2_retry)
    );
    assert!(srv_o2.join("sg_deleted").exists());

    // Subcase O3: Prior unconfirmed delete already persisted SG_DELETE_SUBMITTED=1,
    // then teardown #2 is rejected with UnauthorizedOperation (e.g., temporary cred error).
    // Teardown #2 must fail closed AND keep SG_DELETE_SUBMITTED=1 so teardown #3 still
    // reconciles the earlier lost-reply delete once permissions are restored.
    let srv_o3 = tmp.path().join("srv_o3");
    let state_o3 = tmp.path().join("state_o3");
    let log_o3 = tmp.path().join("log_o3");
    std::fs::create_dir(&srv_o3).unwrap();
    let launch_o3 = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_o3.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "718",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_sg_reply"),
            ("FAKE_SERVER_DIR", srv_o3.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_o3.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_o3.status.success());
    let td_o3_1 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_o3.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_o3.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_o3.to_str().unwrap()),
            ("FAKE_DEL_LOST_REPLY", "1"),
            ("FAKE_DESCRIBE_AFTER_DEL_FAIL", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(!td_o3_1.status.success());
    let td_o3_2 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_o3.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_o3.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_o3.to_str().unwrap()),
            ("FAKE_DEL_DENIED", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(!td_o3_2.status.success());
    let kv_o3_2 = parse_kv_file(&state_o3.join("state.env"));
    assert_eq!(
        kv_o3_2.get("SG_DELETE_SUBMITTED").map(String::as_str),
        Some("1")
    );
    let td_o3_3 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_o3.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_o3.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_o3.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_o3_3.status.success(),
        "teardown #3 must still reconcile earlier lost-reply delete after transient denial:\n{}",
        text(&td_o3_3)
    );

    // Subcase P: Below-CLI HTTP attempt budget. Even when the caller inherits
    // AWS_MAX_ATTEMPTS=5, delete-security-group must scope AWS_MAX_ATTEMPTS=1 so a
    // dropped reply returns the transport error directly to the shell instead of retrying
    // internally into InvalidGroup.NotFound or UnauthorizedOperation, while keeping
    // describe-security-groups at the inherited retry budget.
    let srv_p = tmp.path().join("srv_p");
    let state_p = tmp.path().join("state_p");
    let log_p = tmp.path().join("log_p");
    std::fs::create_dir(&srv_p).unwrap();
    let launch_p = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_p.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "719",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_sg_reply"),
            ("FAKE_SERVER_DIR", srv_p.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_p.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_p.status.success());
    let td_p1 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_p.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("AWS_MAX_ATTEMPTS", "5"),
            ("FAKE_SERVER_DIR", srv_p.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_p.to_str().unwrap()),
            ("FAKE_DEL_LOST_REPLY", "1"),
            ("FAKE_DEL_RETRY_DENIED", "1"),
            ("FAKE_DESCRIBE_AFTER_DEL_FAIL", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(!td_p1.status.success());
    assert_eq!(
        std::fs::read_to_string(srv_p.join("sg_del_calls"))
            .unwrap()
            .trim(),
        "1",
        "delete-security-group must issue strictly one HTTP attempt per CLI call"
    );
    assert_eq!(
        std::fs::read_to_string(srv_p.join("sg_desc_max_attempts"))
            .unwrap()
            .trim(),
        "5",
        "AWS_MAX_ATTEMPTS=1 must remain scoped to delete-security-group"
    );
    let kv_p1 = parse_kv_file(&state_p.join("state.env"));
    assert_eq!(
        kv_p1.get("SG_DELETE_SUBMITTED").map(String::as_str),
        Some("1"),
        "internal CLI retry must not turn a dropped delete reply into UnauthorizedOperation"
    );
    let td_p2 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_p.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("AWS_MAX_ATTEMPTS", "5"),
            ("FAKE_SERVER_DIR", srv_p.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_p.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_p2.status.success(),
        "teardown #2 must confirm absence by ID and succeed:\n{}",
        text(&td_p2)
    );
    assert_eq!(
        std::fs::read_to_string(srv_p.join("sg_del_calls"))
            .unwrap()
            .trim(),
        "2",
        "teardown #2 should send only one HTTP delete request before confirming absence"
    );
    assert_eq!(
        std::fs::read_to_string(srv_p.join("sg_desc_max_attempts"))
            .unwrap()
            .trim(),
        "5"
    );
    std::fs::write(&log_p, "").unwrap();
    let td_p3 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_p.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("AWS_MAX_ATTEMPTS", "5"),
            ("FAKE_SERVER_DIR", srv_p.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_p.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(td_p3.status.success(), "{}", text(&td_p3));
    assert!(std::fs::read_to_string(&log_p).unwrap().is_empty());

    // Subcase Q1: First DeleteSecurityGroup is throttled (RequestLimitExceeded),
    // second succeeds. Even with AWS_MAX_ATTEMPTS=1 scoped on the CLI call, the
    // shell must retry with backoff within one teardown invocation and clean up.
    let srv_q1 = tmp.path().join("srv_q1");
    let state_q1 = tmp.path().join("state_q1");
    let log_q1 = tmp.path().join("log_q1");
    std::fs::create_dir(&srv_q1).unwrap();
    let launch_q1 = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_q1.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "720",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_q1.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_q1.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_q1.status.success());
    let td_q1 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_q1.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_q1.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_q1.to_str().unwrap()),
            ("FAKE_DEL_THROTTLE", "1"),
            ("FAKE_SG_ID_DELAY", "2"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_q1.status.success(),
        "throttled SG delete must retry within teardown and succeed on attempt 2:\n{}",
        text(&td_q1)
    );
    assert!(srv_q1.join("sg_deleted").exists());
    assert_eq!(
        std::fs::read_to_string(srv_q1.join("sg_del_calls"))
            .unwrap()
            .trim(),
        "2"
    );
    let kv_q1 = parse_kv_file(&state_q1.join("state.env"));
    assert_eq!(
        kv_q1.get("SG_CREATE_STATE").map(String::as_str),
        Some("deleted")
    );
    assert_eq!(kv_q1.get("SG_DELETE_SUBMITTED"), None);

    // Subcase Q2: Persistent throttling across all 4 bounded shell retries while ID
    // lookups temporarily return empty must fail closed (never probe absence or mark
    // deleted), leaving the group eligible for cleanup on a subsequent teardown.
    let srv_q2 = tmp.path().join("srv_q2");
    let state_q2 = tmp.path().join("state_q2");
    let log_q2 = tmp.path().join("log_q2");
    std::fs::create_dir(&srv_q2).unwrap();
    let launch_q2 = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_q2.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "721",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_q2.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_q2.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_q2.status.success());
    let td_q2_1 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_q2.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_q2.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_q2.to_str().unwrap()),
            ("FAKE_DEL_THROTTLE", "4"),
            ("FAKE_SG_ID_DELAY", "2"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        !td_q2_1.status.success(),
        "exhausted throttle retries must fail closed:\n{}",
        text(&td_q2_1)
    );
    assert!(!srv_q2.join("sg_deleted").exists());
    assert_eq!(
        std::fs::read_to_string(srv_q2.join("sg_del_calls"))
            .unwrap()
            .trim(),
        "4"
    );
    let kv_q2_1 = parse_kv_file(&state_q2.join("state.env"));
    assert_eq!(
        kv_q2_1.get("SG_CREATE_STATE").map(String::as_str),
        Some("created")
    );
    assert_eq!(kv_q2_1.get("SG_DELETE_SUBMITTED"), None);
    let calls_q2 = std::fs::read_to_string(&log_q2).unwrap();
    assert!(
        !calls_q2.contains("Name=group-id,Values="),
        "throttled delete must not run absence-by-ID reconciliation:\n{calls_q2}"
    );
    let td_q2_2 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_q2.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_q2.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_q2.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(td_q2_2.status.success(), "{}", text(&td_q2_2));
    assert!(srv_q2.join("sg_deleted").exists());

    // Subcase Q3: Post-loop final delete after 12th-attempt instance recovery also
    // retries explicit RequestLimitExceeded throttling and succeeds in one teardown.
    let srv_q3 = tmp.path().join("srv_q3");
    let state_q3 = tmp.path().join("state_q3");
    let log_q3 = tmp.path().join("log_q3");
    std::fs::create_dir(&srv_q3).unwrap();
    let launch_q3 = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_q3.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "722",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_q3.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_q3.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_q3.status.success());
    let td_q3 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_q3.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_q3.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_q3.to_str().unwrap()),
            ("FAKE_INST_DELAY", "15"),
            ("FAKE_DEL_THROTTLE", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_q3.status.success(),
        "throttled post-loop final delete must retry and succeed:\n{}",
        text(&td_q3)
    );
    assert!(srv_q3.join("instance_terminated").exists());
    assert!(srv_q3.join("sg_deleted").exists());
    assert_eq!(
        std::fs::read_to_string(srv_q3.join("sg_del_calls"))
            .unwrap()
            .trim(),
        "2"
    );

    // Subcase R: State-file write failure inside attempt_delete_sg_retrying_throttles
    // (invoked in an `if` condition where bash disables `errexit`). Limit file size to
    // 24 bytes with SIGXFSZ ignored so the first line (`REGION=us-east-1`) succeeds and
    // subsequent lines fail with EFBIG. The original state.env bytes must survive intact,
    // no temporary file may remain, no EC2 delete may be sent, and lifting the limit must
    // allow the next teardown to delete the group.
    let srv_r = tmp.path().join("srv_r");
    let state_r = tmp.path().join("state_r");
    let log_r = tmp.path().join("log_r");
    std::fs::create_dir(&srv_r).unwrap();
    let launch_r = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_r.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "723",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_r.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_r.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_r.status.success());
    let td_r_prep = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_r.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_r.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_r.to_str().unwrap()),
            ("FAKE_DEL_DENIED", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(!td_r_prep.status.success());
    assert!(srv_r.join("instance_terminated").exists());
    assert!(!srv_r.join("sg_deleted").exists());

    let orig_state_bytes = std::fs::read(state_r.join("state.env")).unwrap();
    std::fs::write(&log_r, "").unwrap();
    let _ = std::fs::remove_file(srv_r.join("sg_del_calls"));

    let path_with_fake = format!(
        "{}:{}",
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );
    let td_r_limited = Command::new("python3")
        .args([
            "-c",
            "import os, resource, signal, sys; \
             signal.signal(signal.SIGXFSZ, signal.SIG_IGN); \
             resource.setrlimit(resource.RLIMIT_FSIZE, (24, 24)); \
             os.execvp(sys.argv[1], sys.argv[1:])",
            "bash",
            aws_script().to_str().unwrap(),
            "teardown",
            "--state-dir",
            state_r.to_str().unwrap(),
            "--region",
            "us-east-1",
        ])
        .env("PATH", &path_with_fake)
        .env("FAKE_SERVER_DIR", srv_r.to_str().unwrap())
        .env("FAKE_CALL_LOG", log_r.to_str().unwrap())
        .env("FAKE_DEL_DENIED", "1")
        .env("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0")
        .env("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0")
        .output()
        .expect("spawn python3 RLIMIT_FSIZE wrapper");
    assert!(
        !td_r_limited.status.success(),
        "teardown must fail when state.env persistence fails:\n{}",
        text(&td_r_limited)
    );
    assert_eq!(
        std::fs::read(state_r.join("state.env")).unwrap(),
        orig_state_bytes,
        "partial state.env write must preserve the previous complete state.env byte-for-byte"
    );
    assert!(
        std::fs::read_to_string(&log_r).unwrap().is_empty(),
        "failed state persistence must abort before calling EC2:\n{}",
        std::fs::read_to_string(&log_r).unwrap()
    );
    assert!(
        !srv_r.join("sg_del_calls").exists(),
        "no delete-security-group call may be sent after state persistence failure"
    );
    for entry in std::fs::read_dir(&state_r).unwrap() {
        let name = entry.unwrap().file_name();
        let name_str = name.to_string_lossy();
        assert!(
            !name_str.starts_with(".state.env.") && !name_str.starts_with(".sg-del.err."),
            "temporary file should be cleaned up on write failure: {name:?}"
        );
    }

    let td_r_recover = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_r.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_r.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_r.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        td_r_recover.status.success(),
        "after lifting write limit and denial, teardown must still delete the SG:\n{}",
        text(&td_r_recover)
    );
    assert!(srv_r.join("sg_deleted").exists());

    // Subcase S: Targeted failure creating the temporary stderr file (`.sg-del.err.*`).
    // Preparing the stderr file BEFORE persisting SG_DELETE_SUBMITTED=1 ensures:
    //   S1: A failed mktemp sends zero EC2 requests and introduces no SG_DELETE_SUBMITTED
    //       marker, so a later teardown hitting transient InvalidGroup.NotFound + empty ID
    //       lookups still fails closed instead of falsely marking the group deleted.
    //   S2: When a genuinely uncertain earlier delete already persisted SG_DELETE_SUBMITTED=1,
    //       a subsequent mktemp failure fails closed while preserving SG_DELETE_SUBMITTED=1.
    let bin_fail_err_mktemp = tmp.path().join("bin_fail_err_mktemp");
    std::fs::create_dir(&bin_fail_err_mktemp).unwrap();
    let real_mktemp = String::from_utf8(
        Command::new("sh")
            .args(["-c", "command -v mktemp"])
            .output()
            .expect("locate mktemp")
            .stdout,
    )
    .unwrap();
    let real_mktemp = real_mktemp.trim();
    assert!(!real_mktemp.is_empty());
    write_executable(
        &bin_fail_err_mktemp.join("mktemp"),
        &format!(
            r#"#!/usr/bin/env bash
for arg in "$@"; do
    case "$arg" in
        *.sg-del.err.*)
            echo "mktemp: simulated failure for $arg" >&2
            exit 1
            ;;
    esac
done
exec '{real_mktemp}' "$@"
"#
        ),
    );
    let path_fail_mktemp = format!(
        "{}:{}:{}",
        bin_fail_err_mktemp.display(),
        bin.display(),
        std::env::var("PATH").unwrap_or_default()
    );

    // S1: No prior delete submission -> mktemp failure must introduce no SG_DELETE_SUBMITTED.
    let srv_s1 = tmp.path().join("srv_s1");
    let state_s1 = tmp.path().join("state_s1");
    let log_s1 = tmp.path().join("log_s1");
    std::fs::create_dir(&srv_s1).unwrap();
    let launch_s1 = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_s1.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "724",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_run_reply"),
            ("FAKE_SERVER_DIR", srv_s1.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_s1.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_s1.status.success());
    let td_s1_prep = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_s1.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_s1.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_s1.to_str().unwrap()),
            ("FAKE_DEL_DENIED", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(!td_s1_prep.status.success());
    let orig_s1_bytes = std::fs::read(state_s1.join("state.env")).unwrap();
    std::fs::write(&log_s1, "").unwrap();
    let _ = std::fs::remove_file(srv_s1.join("sg_del_calls"));

    let td_s1_mktemp_fail = Command::new("bash")
        .arg(aws_script())
        .args([
            "teardown",
            "--state-dir",
            state_s1.to_str().unwrap(),
            "--region",
            "us-east-1",
        ])
        .env("PATH", &path_fail_mktemp)
        .env("FAKE_SERVER_DIR", srv_s1.to_str().unwrap())
        .env("FAKE_CALL_LOG", log_s1.to_str().unwrap())
        .env("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0")
        .env("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0")
        .output()
        .expect("run teardown with failing .sg-del.err.* mktemp");
    assert!(
        !td_s1_mktemp_fail.status.success(),
        "teardown must fail when stderr temp file creation fails:\n{}",
        text(&td_s1_mktemp_fail)
    );
    assert!(
        std::fs::read_to_string(&log_s1).unwrap().is_empty(),
        "failed mktemp must send zero EC2 requests:\n{}",
        std::fs::read_to_string(&log_s1).unwrap()
    );
    assert!(!srv_s1.join("sg_del_calls").exists());
    let kv_s1_after = parse_kv_file(&state_s1.join("state.env"));
    assert_eq!(
        kv_s1_after.get("SG_DELETE_SUBMITTED"),
        None,
        "failed mktemp before calling EC2 must not persist SG_DELETE_SUBMITTED=1"
    );
    assert_eq!(
        std::fs::read(state_s1.join("state.env")).unwrap(),
        orig_s1_bytes
    );

    let td_s1_nf = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_s1.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_s1.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_s1.to_str().unwrap()),
            ("FAKE_DEL_NOT_FOUND", "4"),
            ("FAKE_SG_ID_DELAY", "2"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(
        !td_s1_nf.status.success(),
        "without a real prior delete submission, InvalidGroup.NotFound + empty ID lookups must fail closed:\n{}",
        text(&td_s1_nf)
    );
    assert!(!srv_s1.join("sg_deleted").exists());
    let td_s1_final = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_s1.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_s1.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_s1.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(td_s1_final.status.success(), "{}", text(&td_s1_final));
    assert!(srv_s1.join("sg_deleted").exists());

    // S2: Prior genuinely uncertain delete -> mktemp failure must preserve SG_DELETE_SUBMITTED=1.
    let srv_s2 = tmp.path().join("srv_s2");
    let state_s2 = tmp.path().join("state_s2");
    let log_s2 = tmp.path().join("log_s2");
    std::fs::create_dir(&srv_s2).unwrap();
    let launch_s2 = run_aws_script(
        &[
            "launch",
            "--state-dir",
            state_s2.to_str().unwrap(),
            "--region",
            "us-east-1",
            "--instance-type",
            "c6g.metal",
            "--run-id",
            "725",
            "--run-attempt",
            "1",
        ],
        &[
            ("FAKE_MODE", "lost_sg_reply"),
            ("FAKE_SERVER_DIR", srv_s2.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_s2.to_str().unwrap()),
        ],
        Some(&bin),
    );
    assert!(!launch_s2.status.success());
    let td_s2_1 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_s2.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_s2.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_s2.to_str().unwrap()),
            ("FAKE_DEL_LOST_REPLY", "1"),
            ("FAKE_DESCRIBE_AFTER_DEL_FAIL", "1"),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(!td_s2_1.status.success());
    std::fs::write(&log_s2, "").unwrap();
    let td_s2_mktemp_fail = Command::new("bash")
        .arg(aws_script())
        .args([
            "teardown",
            "--state-dir",
            state_s2.to_str().unwrap(),
            "--region",
            "us-east-1",
        ])
        .env("PATH", &path_fail_mktemp)
        .env("FAKE_SERVER_DIR", srv_s2.to_str().unwrap())
        .env("FAKE_CALL_LOG", log_s2.to_str().unwrap())
        .env("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0")
        .env("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0")
        .output()
        .expect("run teardown S2 with failing mktemp");
    assert!(!td_s2_mktemp_fail.status.success());
    assert!(std::fs::read_to_string(&log_s2).unwrap().is_empty());
    let kv_s2_after = parse_kv_file(&state_s2.join("state.env"));
    assert_eq!(
        kv_s2_after.get("SG_DELETE_SUBMITTED").map(String::as_str),
        Some("1")
    );
    let td_s2_3 = run_aws_script(
        &[
            "teardown",
            "--state-dir",
            state_s2.to_str().unwrap(),
            "--region",
            "us-east-1",
        ],
        &[
            ("FAKE_SERVER_DIR", srv_s2.to_str().unwrap()),
            ("FAKE_CALL_LOG", log_s2.to_str().unwrap()),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ],
        Some(&bin),
    );
    assert!(td_s2_3.status.success(), "{}", text(&td_s2_3));
}
