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

const RECONCILE_FAKE_AWS: &str = r#"#!/usr/bin/env bash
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
"#;

/// Isolated stateful fake-AWS fixture shared across the reconciliation and
/// teardown-recovery scenarios below. Each test receives its own fake CLI bin,
/// server-state directory, script state directory, and call log so tests run
/// independently and in parallel.
struct ReconcileFixture {
    tmp: tempfile::TempDir,
    bin: PathBuf,
    server: PathBuf,
    state: PathBuf,
    log: PathBuf,
}

impl ReconcileFixture {
    fn new() -> Self {
        require_jq();
        let tmp = private_tempdir();
        let bin = tmp.path().join("bin");
        let server = tmp.path().join("server");
        let state = tmp.path().join("state");
        let log = tmp.path().join("calls.log");
        std::fs::create_dir(&bin).unwrap();
        std::fs::create_dir(&server).unwrap();
        std::fs::write(&log, "").unwrap();

        write_executable(
            &bin.join("curl"),
            "#!/usr/bin/env bash\necho '198.51.100.42'\n",
        );
        write_executable(&bin.join("ssh"), "#!/usr/bin/env bash\nexit 1\n");
        write_executable(&bin.join("aws"), RECONCILE_FAKE_AWS);

        Self {
            tmp,
            bin,
            server,
            state,
            log,
        }
    }

    fn launch(&self, run_id: &str, mode: &str) -> Output {
        run_aws_script(
            &[
                "launch",
                "--state-dir",
                self.state.to_str().unwrap(),
                "--region",
                "us-east-1",
                "--instance-type",
                "c6g.metal",
                "--run-id",
                run_id,
                "--run-attempt",
                "1",
            ],
            &[
                ("FAKE_MODE", mode),
                ("FAKE_SERVER_DIR", self.server.to_str().unwrap()),
                ("FAKE_CALL_LOG", self.log.to_str().unwrap()),
            ],
            Some(&self.bin),
        )
    }

    fn teardown(&self, extra_env: &[(&str, &str)]) -> Output {
        let srv = self.server.to_str().unwrap();
        let log = self.log.to_str().unwrap();
        let mut env = vec![
            ("FAKE_SERVER_DIR", srv),
            ("FAKE_CALL_LOG", log),
            ("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0"),
            ("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0"),
        ];
        env.extend_from_slice(extra_env);
        run_aws_script(
            &[
                "teardown",
                "--state-dir",
                self.state.to_str().unwrap(),
                "--region",
                "us-east-1",
            ],
            &env,
            Some(&self.bin),
        )
    }

    fn teardown_with_extra_bin(&self, extra_bin: &Path, extra_env: &[(&str, &str)]) -> Output {
        let path = format!(
            "{}:{}:{}",
            extra_bin.display(),
            self.bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let mut cmd = Command::new("bash");
        cmd.arg(aws_script())
            .args([
                "teardown",
                "--state-dir",
                self.state.to_str().unwrap(),
                "--region",
                "us-east-1",
            ])
            .env("PATH", path)
            .env("FAKE_SERVER_DIR", &self.server)
            .env("FAKE_CALL_LOG", &self.log)
            .env("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0")
            .env("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0");
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("run teardown with extra bin dir")
    }

    fn teardown_with_fsize_limit(&self, limit_bytes: u64, extra_env: &[(&str, &str)]) -> Output {
        let path = format!(
            "{}:{}",
            self.bin.display(),
            std::env::var("PATH").unwrap_or_default()
        );
        let wrapper = format!(
            "import os, resource, signal, sys; \
             signal.signal(signal.SIGXFSZ, signal.SIG_IGN); \
             resource.setrlimit(resource.RLIMIT_FSIZE, ({limit_bytes}, {limit_bytes})); \
             os.execvp(sys.argv[1], sys.argv[1:])"
        );
        let mut cmd = Command::new("python3");
        cmd.args([
            "-c",
            &wrapper,
            "bash",
            aws_script().to_str().unwrap(),
            "teardown",
            "--state-dir",
            self.state.to_str().unwrap(),
            "--region",
            "us-east-1",
        ])
        .env("PATH", path)
        .env("FAKE_SERVER_DIR", &self.server)
        .env("FAKE_CALL_LOG", &self.log)
        .env("QEMINGA_AWS_SG_DELETE_SLEEP_SECS", "0")
        .env("QEMINGA_AWS_RECONCILE_SLEEP_SECS", "0");
        for (k, v) in extra_env {
            cmd.env(k, v);
        }
        cmd.output().expect("spawn python3 RLIMIT_FSIZE wrapper")
    }

    fn install_failing_sg_err_mktemp(&self) -> PathBuf {
        let extra_bin = self.tmp.path().join("bin_fail_err_mktemp");
        std::fs::create_dir(&extra_bin).unwrap();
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
            &extra_bin.join("mktemp"),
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
        extra_bin
    }

    fn state_kv(&self) -> std::collections::BTreeMap<String, String> {
        parse_kv_file(&self.state.join("state.env"))
    }

    fn state_bytes(&self) -> Vec<u8> {
        std::fs::read(self.state.join("state.env")).unwrap()
    }

    fn calls(&self) -> String {
        std::fs::read_to_string(&self.log).unwrap()
    }

    fn clear_calls(&self) {
        std::fs::write(&self.log, "").unwrap();
    }

    fn server_flag(&self, name: &str) -> bool {
        self.server.join(name).exists()
    }

    fn server_count(&self, name: &str) -> String {
        std::fs::read_to_string(self.server.join(name))
            .unwrap()
            .trim()
            .to_owned()
    }

    fn remove_server_file(&self, name: &str) {
        let _ = std::fs::remove_file(self.server.join(name));
    }
}

#[test]
fn aws_arm64_reconcile_lost_run_instances_reply() {
    // RunInstances accepts the instance server-side then drops the CLI reply;
    // teardown must reconcile and terminate the orphaned instance before deleting the SG.
    let fx = ReconcileFixture::new();
    let launch = fx.launch("701", "lost_run_reply");
    assert!(
        !launch.status.success(),
        "lost RunInstances reply must fail launch"
    );
    let kv = fx.state_kv();
    assert_eq!(kv.get("REGION").map(String::as_str), Some("us-east-1"));
    assert_eq!(
        kv.get("SG_ID").map(String::as_str),
        Some("sg-01111111111111111")
    );
    assert_eq!(
        kv.get("CLIENT_TOKENS").map(String::as_str),
        Some("qeminga-701-1-1")
    );

    let td = fx.teardown(&[]);
    assert!(
        td.status.success(),
        "teardown must reconcile and terminate orphaned instance before deleting SG:\n{}",
        text(&td)
    );
    assert!(fx.server_flag("instance_terminated"));
    assert!(fx.server_flag("sg_deleted"));
    let calls = fx.calls();
    assert!(
        calls.contains(
            "ec2 terminate-instances --region us-east-1 --instance-ids i-09999999999999999"
        ),
        "{calls}"
    );
    assert!(
        calls.contains(
            "ec2 delete-security-group --region us-east-1 --group-id sg-01111111111111111"
        ),
        "{calls}"
    );
}

#[test]
fn aws_arm64_reconcile_lost_create_sg_reply_and_idempotent_replay() {
    // CreateSecurityGroup succeeds server-side then drops the CLI reply; teardown
    // reconciles and deletes the group, and a subsequent replay makes zero AWS calls.
    let fx = ReconcileFixture::new();
    let launch = fx.launch("702", "lost_sg_reply");
    assert!(
        !launch.status.success(),
        "lost CreateSecurityGroup reply must fail launch"
    );
    let kv = fx.state_kv();
    assert_eq!(kv.get("REGION").map(String::as_str), Some("us-east-1"));
    assert_eq!(
        kv.get("VPC_ID").map(String::as_str),
        Some("vpc-0123456789abcdef0")
    );
    assert_eq!(
        kv.get("SG_NAME").map(String::as_str),
        Some("qeminga-kvm-arm64-702-1")
    );

    let td1 = fx.teardown(&[]);
    assert!(
        td1.status.success(),
        "teardown must reconcile and delete SG created before lost reply:\n{}",
        text(&td1)
    );
    assert!(fx.server_flag("sg_deleted"));
    let calls = fx.calls();
    assert!(calls.contains("ec2 describe-security-groups"), "{calls}");
    assert!(
        calls.contains(
            "ec2 delete-security-group --region us-east-1 --group-id sg-02222222222222222"
        ),
        "{calls}"
    );

    fx.clear_calls();
    let td2 = fx.teardown(&[]);
    assert!(
        td2.status.success(),
        "replay after recovered SG deletion must exit 0:\n{}",
        text(&td2)
    );
    assert!(fx.calls().is_empty());
}

#[test]
fn aws_arm64_reconcile_hard_rejected_create_sg_exits_cleanly() {
    // Genuine CreateSecurityGroup rejection (nothing created server-side) -> teardown exits 0 cleanly.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("703", "sg_hard_fail").status.success());

    let td = fx.teardown(&[]);
    assert!(td.status.success(), "{}", text(&td));
    let calls = fx.calls();
    assert!(calls.contains("ec2 describe-security-groups"), "{calls}");
    assert!(!calls.contains("ec2 delete-security-group"), "{calls}");
}

#[test]
fn aws_arm64_reconcile_describe_error_fails_teardown_nonzero() {
    // Describe API error during reconciliation must fail teardown non-zero.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("709", "lost_run_reply").status.success());

    let td = fx.teardown(&[("FAKE_DESCRIBE_FAIL", "instances")]);
    assert!(
        !td.status.success(),
        "teardown must fail non-zero when instance reconciliation describe fails"
    );
}

#[test]
fn aws_arm64_reconcile_delayed_sg_discovery_retries_until_visible() {
    // Eventual consistency on lost CreateSecurityGroup reply: first describe returns
    // empty ("None"), second returns sg-02222222222222222.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("704", "lost_sg_reply").status.success());

    let td = fx.teardown(&[("FAKE_SG_DELAY", "1")]);
    assert!(
        td.status.success(),
        "teardown must retry SG discovery after initial empty describe:\n{}",
        text(&td)
    );
    assert!(
        fx.server_flag("sg_deleted"),
        "delayed SG must be discovered and deleted in a single teardown"
    );
    assert_eq!(fx.server_count("sg_desc_calls"), "2");
}

#[test]
fn aws_arm64_reconcile_delayed_instance_discovery_retries_until_visible() {
    // Eventual consistency on lost RunInstances reply: first describe-instances
    // returns empty, second returns i-09999999999999999.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("705", "lost_run_reply").status.success());

    let td = fx.teardown(&[("FAKE_INST_DELAY", "1")]);
    assert!(
        td.status.success(),
        "teardown must retry instance discovery after initial empty describe:\n{}",
        text(&td)
    );
    assert!(fx.server_flag("instance_terminated"));
    assert!(fx.server_flag("sg_deleted"));
    assert_eq!(fx.server_count("inst_desc_calls"), "2");
}

#[test]
fn aws_arm64_reconcile_dependency_violation_refreshes_hidden_instance() {
    // Extreme propagation lag: instance stays hidden for all 4 initial describe-instances
    // attempts, then becomes visible once delete-security-group hits DependencyViolation;
    // teardown must refresh instance discovery, terminate it, and delete the SG.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("706", "lost_run_reply").status.success());

    let td = fx.teardown(&[("FAKE_INST_DELAY", "4")]);
    assert!(
        td.status.success(),
        "teardown must re-discover and terminate attached instance on DependencyViolation:\n{}",
        text(&td)
    );
    assert!(fx.server_flag("instance_terminated"));
    assert!(fx.server_flag("sg_deleted"));
    let inst_calls: u32 = fx.server_count("inst_desc_calls").parse().unwrap();
    assert!(
        inst_calls >= 5,
        "expected refresh describe-instances after initial 4 attempts on DependencyViolation, got {inst_calls}"
    );
}

#[test]
fn aws_arm64_reconcile_exhausted_ambiguous_sg_discovery_fails_closed_then_recovers() {
    // Ambiguous CreateSecurityGroup where lookup exhausts all 4 attempts must fail
    // closed and report region + group name; a later retry deletes the group cleanly.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("707", "lost_sg_reply").status.success());

    let td1 = fx.teardown(&[("FAKE_SG_DELAY", "4")]);
    let td1_out = text(&td1);
    assert!(
        !td1.status.success(),
        "exhausting SG discovery after an unconfirmed CreateSecurityGroup must fail non-zero:\n{td1_out}"
    );
    assert!(
        td1_out.contains("us-east-1") && td1_out.contains("qeminga-kvm-arm64-707-1"),
        "incomplete SG cleanup diagnostic must include region and group name:\n{td1_out}"
    );
    assert!(!fx.server_flag("sg_deleted"));

    let td2 = fx.teardown(&[("FAKE_SG_DELAY", "4")]);
    assert!(td2.status.success(), "{}", text(&td2));
    assert!(fx.server_flag("sg_deleted"));
}

#[test]
fn aws_arm64_reconcile_twelfth_attempt_instance_recovery_runs_final_sg_delete() {
    // Instance becomes visible on the 12th DependencyViolation attempt (4 initial +
    // 11 failed refreshes + 12th refresh = 16th describe-instances call). Teardown
    // must terminate the instance and run one final SG delete in the same invocation.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("708", "lost_run_reply").status.success());

    let td = fx.teardown(&[("FAKE_INST_DELAY", "15")]);
    assert!(
        td.status.success(),
        "teardown must perform one final SG delete after 12th-attempt instance recovery:\n{}",
        text(&td)
    );
    assert!(fx.server_flag("instance_terminated"));
    assert!(fx.server_flag("sg_deleted"));
}

#[test]
fn aws_arm64_reconcile_fresh_sg_temporary_not_found_retries_and_deletes() {
    // Freshly created SG returns temporary InvalidGroup.NotFound on ingress and on
    // the first delete-security-group call; teardown must retry and confirm deletion.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("710", "fresh_sg_not_found").status.success());

    let td = fx.teardown(&[("FAKE_DEL_NOT_FOUND", "1")]);
    assert!(
        td.status.success(),
        "teardown must retry temporary InvalidGroup.NotFound on a freshly created SG:\n{}",
        text(&td)
    );
    assert!(
        fx.server_flag("sg_deleted"),
        "fresh SG must actually be deleted after retrying temporary InvalidGroup.NotFound"
    );
    assert_eq!(fx.server_count("sg_del_calls"), "2");
}

#[test]
fn aws_arm64_reconcile_fresh_sg_persistent_not_found_fails_closed_then_deletes() {
    // Freshly created SG whose ingress authorization failed must never be marked
    // SG_OBSERVED; persistent InvalidGroup.NotFound across all 4 delete attempts
    // must fail closed rather than silently succeeding, and a later retry deletes it.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("711", "fresh_sg_not_found").status.success());
    assert_eq!(
        fx.state_kv().get("SG_OBSERVED"),
        None,
        "fresh SG whose ingress authorization failed must never be marked SG_OBSERVED"
    );

    let td1 = fx.teardown(&[("FAKE_DEL_NOT_FOUND", "4")]);
    assert!(
        !td1.status.success(),
        "persistent InvalidGroup.NotFound on an acknowledged SG must fail closed:\n{}",
        text(&td1)
    );
    assert!(!fx.server_flag("sg_deleted"));
    assert_eq!(fx.state_kv().get("SG_OBSERVED"), None);

    let td2 = fx.teardown(&[("FAKE_DEL_NOT_FOUND", "4")]);
    assert!(td2.status.success(), "{}", text(&td2));
    assert!(fx.server_flag("sg_deleted"));
}

#[test]
fn aws_arm64_reconcile_persists_per_resource_milestones_across_retries_and_replay() {
    // Lost RunInstances reply: first teardown terminates instance (persisting
    // RUN_STATE=terminated) then SG delete fails once with InternalError; second
    // teardown deletes the SG; third replay exits 0 with zero AWS calls.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("712", "lost_run_reply").status.success());

    let td1 = fx.teardown(&[("FAKE_DEL_FAIL_ONCE", "1")]);
    assert!(
        !td1.status.success(),
        "first teardown must fail when delete-security-group returns InternalError"
    );
    assert!(fx.server_flag("instance_terminated"));
    assert!(!fx.server_flag("sg_deleted"));
    assert_eq!(
        fx.state_kv().get("RUN_STATE").map(String::as_str),
        Some("terminated")
    );

    let td2 = fx.teardown(&[("FAKE_DEL_FAIL_ONCE", "1")]);
    assert!(
        td2.status.success(),
        "retry teardown must delete remaining SG and succeed without flagging already-terminated instance:\n{}",
        text(&td2)
    );
    assert!(fx.server_flag("sg_deleted"));
    assert_eq!(
        fx.state_kv().get("SG_CREATE_STATE").map(String::as_str),
        Some("deleted")
    );

    fx.clear_calls();
    let td3 = fx.teardown(&[]);
    assert!(td3.status.success(), "{}", text(&td3));
    assert!(
        fx.calls().is_empty(),
        "idempotent replay after retired cleanup should make no AWS calls"
    );
}

#[test]
fn aws_arm64_reconcile_lost_delete_reply_for_observed_sg_across_retries() {
    // Lost DeleteSecurityGroup reply for a previously observed group while describe
    // is temporarily unreachable: teardown #1 fails with SG_OBSERVED=1 and
    // SG_DELETE_SUBMITTED=1 persisted; teardown #2 sees InvalidGroup.NotFound,
    // confirms absence by ID, and retires SG_CREATE_STATE=deleted; teardown #3
    // replays with zero AWS calls.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("713", "lost_sg_reply").status.success());

    let td1 = fx.teardown(&[
        ("FAKE_DEL_LOST_REPLY", "1"),
        ("FAKE_DESCRIBE_AFTER_DEL_FAIL", "1"),
    ]);
    assert!(
        !td1.status.success(),
        "teardown #1 must fail when delete reply is lost and immediate describe fails"
    );
    assert!(fx.server_flag("sg_deleted"));
    let kv1 = fx.state_kv();
    assert_eq!(kv1.get("SG_OBSERVED").map(String::as_str), Some("1"));
    assert_eq!(
        kv1.get("SG_DELETE_SUBMITTED").map(String::as_str),
        Some("1")
    );

    let td2 = fx.teardown(&[]);
    assert!(
        td2.status.success(),
        "teardown #2 must confirm absence by ID after lost delete reply on observed group:\n{}",
        text(&td2)
    );
    let calls = fx.calls();
    assert!(
        calls.contains("Name=group-id,Values=sg-02222222222222222"),
        "expected absence confirmation by group-id:\n{calls}"
    );
    assert_eq!(
        fx.state_kv().get("SG_CREATE_STATE").map(String::as_str),
        Some("deleted")
    );

    fx.clear_calls();
    let td3 = fx.teardown(&[]);
    assert!(td3.status.success(), "{}", text(&td3));
    assert!(fx.calls().is_empty());
}

#[test]
fn aws_arm64_reconcile_lost_delete_reply_in_single_teardown_when_describe_reachable() {
    // Lost DeleteSecurityGroup reply when describe IS reachable during teardown #1:
    // teardown immediately reconciles absence by ID and exits 0 in one invocation.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("714", "lost_sg_reply").status.success());

    let td = fx.teardown(&[("FAKE_DEL_LOST_REPLY", "1")]);
    assert!(
        td.status.success(),
        "teardown should reconcile lost delete reply in one invocation when describe confirms absence:\n{}",
        text(&td)
    );
    assert!(fx.server_flag("sg_deleted"));
}

#[test]
fn aws_arm64_reconcile_lost_delete_reply_for_launch_observed_sg() {
    // A group observed via authorize-security-group-ingress during launch
    // (SG_OBSERVED=1 persisted by cmd_launch) also reconciles a lost delete reply.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("715", "lost_run_reply").status.success());
    assert_eq!(
        fx.state_kv().get("SG_OBSERVED").map(String::as_str),
        Some("1")
    );

    let td1 = fx.teardown(&[
        ("FAKE_DEL_LOST_REPLY", "1"),
        ("FAKE_DESCRIBE_AFTER_DEL_FAIL", "1"),
    ]);
    assert!(!td1.status.success());

    let td2 = fx.teardown(&[]);
    assert!(
        td2.status.success(),
        "teardown #2 must reconcile lost delete reply for launch-observed SG:\n{}",
        text(&td2)
    );
    assert_eq!(
        fx.state_kv().get("SG_CREATE_STATE").map(String::as_str),
        Some("deleted")
    );
}

#[test]
fn aws_arm64_reconcile_denied_delete_stays_retryable_despite_empty_id_lookups() {
    // Explicitly denied DeleteSecurityGroup (UnauthorizedOperation) on an observed
    // group while ID lookups temporarily return empty during propagation must fail
    // closed without probing absence or marking deleted, staying retryable once
    // permissions are restored.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("716", "lost_run_reply").status.success());

    let td_denied = fx.teardown(&[("FAKE_DEL_DENIED", "1"), ("FAKE_SG_ID_DELAY", "2")]);
    assert!(
        !td_denied.status.success(),
        "explicitly denied delete must fail closed even if ID lookups return empty:\n{}",
        text(&td_denied)
    );
    assert!(!fx.server_flag("sg_deleted"));
    let kv = fx.state_kv();
    assert_eq!(
        kv.get("SG_CREATE_STATE").map(String::as_str),
        Some("created")
    );
    assert_eq!(kv.get("SG_DELETE_SUBMITTED"), None);
    let calls = fx.calls();
    assert!(
        !calls.contains("Name=group-id,Values="),
        "definitive delete rejection must not run absence-by-ID reconciliation:\n{calls}"
    );

    let td_retry = fx.teardown(&[]);
    assert!(
        td_retry.status.success(),
        "retry after delete permission restored must delete SG:\n{}",
        text(&td_retry)
    );
    assert!(fx.server_flag("sg_deleted"));
}

#[test]
fn aws_arm64_reconcile_post_loop_denied_delete_stays_retryable_despite_empty_id_lookups() {
    // Same definitive UnauthorizedOperation on the post-loop final delete after
    // late instance recovery on the 12th DependencyViolation attempt.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("717", "lost_run_reply").status.success());

    let td_denied = fx.teardown(&[
        ("FAKE_INST_DELAY", "15"),
        ("FAKE_DEL_DENIED", "1"),
        ("FAKE_SG_ID_DELAY", "2"),
    ]);
    assert!(
        !td_denied.status.success(),
        "post-loop denied delete must fail closed even if ID lookups return empty:\n{}",
        text(&td_denied)
    );
    assert!(fx.server_flag("instance_terminated"));
    assert!(!fx.server_flag("sg_deleted"));
    let kv = fx.state_kv();
    assert_eq!(
        kv.get("SG_CREATE_STATE").map(String::as_str),
        Some("created")
    );
    assert_eq!(kv.get("SG_DELETE_SUBMITTED"), None);

    let td_retry = fx.teardown(&[]);
    assert!(
        td_retry.status.success(),
        "retry after post-loop denied delete must delete SG:\n{}",
        text(&td_retry)
    );
    assert!(fx.server_flag("sg_deleted"));
}

#[test]
fn aws_arm64_reconcile_transient_denial_preserves_prior_delete_submission() {
    // When a prior unconfirmed delete already persisted SG_DELETE_SUBMITTED=1,
    // a subsequent UnauthorizedOperation must fail closed AND keep the marker so
    // teardown #3 still reconciles the earlier lost-reply delete once restored.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("718", "lost_sg_reply").status.success());

    let td1 = fx.teardown(&[
        ("FAKE_DEL_LOST_REPLY", "1"),
        ("FAKE_DESCRIBE_AFTER_DEL_FAIL", "1"),
    ]);
    assert!(!td1.status.success());

    let td2 = fx.teardown(&[("FAKE_DEL_DENIED", "1")]);
    assert!(!td2.status.success());
    assert_eq!(
        fx.state_kv().get("SG_DELETE_SUBMITTED").map(String::as_str),
        Some("1")
    );

    let td3 = fx.teardown(&[]);
    assert!(
        td3.status.success(),
        "teardown #3 must still reconcile earlier lost-reply delete after transient denial:\n{}",
        text(&td3)
    );
}

#[test]
fn aws_arm64_reconcile_sg_delete_scopes_single_http_attempt_below_cli_retries() {
    // Even with inherited AWS_MAX_ATTEMPTS=5, delete-security-group must scope
    // AWS_MAX_ATTEMPTS=1 so a dropped reply surfaces directly to the shell instead
    // of retrying internally into InvalidGroup.NotFound or UnauthorizedOperation,
    // while keeping describe-security-groups at the inherited retry budget.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("719", "lost_sg_reply").status.success());

    let td1 = fx.teardown(&[
        ("AWS_MAX_ATTEMPTS", "5"),
        ("FAKE_DEL_LOST_REPLY", "1"),
        ("FAKE_DEL_RETRY_DENIED", "1"),
        ("FAKE_DESCRIBE_AFTER_DEL_FAIL", "1"),
    ]);
    assert!(!td1.status.success());
    assert_eq!(
        fx.server_count("sg_del_calls"),
        "1",
        "delete-security-group must issue strictly one HTTP attempt per CLI call"
    );
    assert_eq!(
        fx.server_count("sg_desc_max_attempts"),
        "5",
        "AWS_MAX_ATTEMPTS=1 must remain scoped to delete-security-group"
    );
    assert_eq!(
        fx.state_kv().get("SG_DELETE_SUBMITTED").map(String::as_str),
        Some("1"),
        "internal CLI retry must not turn a dropped delete reply into UnauthorizedOperation"
    );

    let td2 = fx.teardown(&[("AWS_MAX_ATTEMPTS", "5")]);
    assert!(
        td2.status.success(),
        "teardown #2 must confirm absence by ID and succeed:\n{}",
        text(&td2)
    );
    assert_eq!(
        fx.server_count("sg_del_calls"),
        "2",
        "teardown #2 should send only one HTTP delete request before confirming absence"
    );
    assert_eq!(fx.server_count("sg_desc_max_attempts"), "5");

    fx.clear_calls();
    let td3 = fx.teardown(&[("AWS_MAX_ATTEMPTS", "5")]);
    assert!(td3.status.success(), "{}", text(&td3));
    assert!(fx.calls().is_empty());
}

#[test]
fn aws_arm64_reconcile_throttled_sg_delete_retries_within_teardown() {
    // First DeleteSecurityGroup is throttled (RequestLimitExceeded), second succeeds.
    // Even with AWS_MAX_ATTEMPTS=1 on the CLI call, the shell retries with backoff
    // within one teardown invocation and cleans up.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("720", "lost_run_reply").status.success());

    let td = fx.teardown(&[("FAKE_DEL_THROTTLE", "1"), ("FAKE_SG_ID_DELAY", "2")]);
    assert!(
        td.status.success(),
        "throttled SG delete must retry within teardown and succeed on attempt 2:\n{}",
        text(&td)
    );
    assert!(fx.server_flag("sg_deleted"));
    assert_eq!(fx.server_count("sg_del_calls"), "2");
    let kv = fx.state_kv();
    assert_eq!(
        kv.get("SG_CREATE_STATE").map(String::as_str),
        Some("deleted")
    );
    assert_eq!(kv.get("SG_DELETE_SUBMITTED"), None);
}

#[test]
fn aws_arm64_reconcile_exhausted_throttled_sg_delete_fails_closed_then_recovers() {
    // Persistent throttling across all 4 bounded shell retries while ID lookups
    // temporarily return empty must fail closed (never probe absence or mark
    // deleted), leaving the group eligible for cleanup on a subsequent teardown.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("721", "lost_run_reply").status.success());

    let td1 = fx.teardown(&[("FAKE_DEL_THROTTLE", "4"), ("FAKE_SG_ID_DELAY", "2")]);
    assert!(
        !td1.status.success(),
        "exhausted throttle retries must fail closed:\n{}",
        text(&td1)
    );
    assert!(!fx.server_flag("sg_deleted"));
    assert_eq!(fx.server_count("sg_del_calls"), "4");
    let kv = fx.state_kv();
    assert_eq!(
        kv.get("SG_CREATE_STATE").map(String::as_str),
        Some("created")
    );
    assert_eq!(kv.get("SG_DELETE_SUBMITTED"), None);
    let calls = fx.calls();
    assert!(
        !calls.contains("Name=group-id,Values="),
        "throttled delete must not run absence-by-ID reconciliation:\n{calls}"
    );

    let td2 = fx.teardown(&[]);
    assert!(td2.status.success(), "{}", text(&td2));
    assert!(fx.server_flag("sg_deleted"));
}

#[test]
fn aws_arm64_reconcile_post_loop_throttled_sg_delete_retries_and_succeeds() {
    // Post-loop final delete after 12th-attempt instance recovery also retries
    // explicit RequestLimitExceeded throttling and succeeds in one teardown.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("722", "lost_run_reply").status.success());

    let td = fx.teardown(&[("FAKE_INST_DELAY", "15"), ("FAKE_DEL_THROTTLE", "1")]);
    assert!(
        td.status.success(),
        "throttled post-loop final delete must retry and succeed:\n{}",
        text(&td)
    );
    assert!(fx.server_flag("instance_terminated"));
    assert!(fx.server_flag("sg_deleted"));
    assert_eq!(fx.server_count("sg_del_calls"), "2");
}

#[test]
fn aws_arm64_reconcile_partial_state_write_failure_preserves_state_and_skips_ec2() {
    // State-file write failure inside attempt_delete_sg_retrying_throttles (invoked
    // in an `if` condition where bash disables `errexit`): limit file size to 24 bytes
    // with SIGXFSZ ignored so `REGION=us-east-1` succeeds and later lines fail with
    // EFBIG. The original state.env bytes must survive intact, no temp files may
    // remain, no EC2 delete may be sent, and lifting the limit must delete the group.
    let fx = ReconcileFixture::new();
    assert!(!fx.launch("723", "lost_run_reply").status.success());
    let prep = fx.teardown(&[("FAKE_DEL_DENIED", "1")]);
    assert!(!prep.status.success());
    assert!(fx.server_flag("instance_terminated"));
    assert!(!fx.server_flag("sg_deleted"));

    let orig_state_bytes = fx.state_bytes();
    fx.clear_calls();
    fx.remove_server_file("sg_del_calls");

    let limited = fx.teardown_with_fsize_limit(24, &[("FAKE_DEL_DENIED", "1")]);
    assert!(
        !limited.status.success(),
        "teardown must fail when state.env persistence fails:\n{}",
        text(&limited)
    );
    assert_eq!(
        fx.state_bytes(),
        orig_state_bytes,
        "partial state.env write must preserve the previous complete state.env byte-for-byte"
    );
    assert!(
        fx.calls().is_empty(),
        "failed state persistence must abort before calling EC2:\n{}",
        fx.calls()
    );
    assert!(
        !fx.server_flag("sg_del_calls"),
        "no delete-security-group call may be sent after state persistence failure"
    );
    for entry in std::fs::read_dir(&fx.state).unwrap() {
        let name = entry.unwrap().file_name();
        let name_str = name.to_string_lossy();
        assert!(
            !name_str.starts_with(".state.env.") && !name_str.starts_with(".sg-del.err."),
            "temporary file should be cleaned up on write failure: {name:?}"
        );
    }

    let recover = fx.teardown(&[]);
    assert!(
        recover.status.success(),
        "after lifting write limit and denial, teardown must still delete the SG:\n{}",
        text(&recover)
    );
    assert!(fx.server_flag("sg_deleted"));
}

#[test]
fn aws_arm64_reconcile_stderr_mktemp_failure_skips_ec2_and_avoids_spurious_marker() {
    // Targeted failure creating `.sg-del.err.*` before any prior delete submission
    // must send zero EC2 requests and introduce no SG_DELETE_SUBMITTED marker, so a
    // later teardown hitting transient InvalidGroup.NotFound + empty ID lookups
    // still fails closed instead of falsely marking the group deleted.
    let fx = ReconcileFixture::new();
    let extra_bin = fx.install_failing_sg_err_mktemp();
    assert!(!fx.launch("724", "lost_run_reply").status.success());
    assert!(!fx.teardown(&[("FAKE_DEL_DENIED", "1")]).status.success());

    let orig_bytes = fx.state_bytes();
    fx.clear_calls();
    fx.remove_server_file("sg_del_calls");

    let mktemp_fail = fx.teardown_with_extra_bin(&extra_bin, &[]);
    assert!(
        !mktemp_fail.status.success(),
        "teardown must fail when stderr temp file creation fails:\n{}",
        text(&mktemp_fail)
    );
    assert!(
        fx.calls().is_empty(),
        "failed mktemp must send zero EC2 requests:\n{}",
        fx.calls()
    );
    assert!(!fx.server_flag("sg_del_calls"));
    assert_eq!(
        fx.state_kv().get("SG_DELETE_SUBMITTED"),
        None,
        "failed mktemp before calling EC2 must not persist SG_DELETE_SUBMITTED=1"
    );
    assert_eq!(fx.state_bytes(), orig_bytes);

    let td_nf = fx.teardown(&[("FAKE_DEL_NOT_FOUND", "4"), ("FAKE_SG_ID_DELAY", "2")]);
    assert!(
        !td_nf.status.success(),
        "without a real prior delete submission, InvalidGroup.NotFound + empty ID lookups must fail closed:\n{}",
        text(&td_nf)
    );
    assert!(!fx.server_flag("sg_deleted"));

    let td_final = fx.teardown(&[]);
    assert!(td_final.status.success(), "{}", text(&td_final));
    assert!(fx.server_flag("sg_deleted"));
}

#[test]
fn aws_arm64_reconcile_stderr_mktemp_failure_preserves_prior_delete_submission() {
    // When a genuinely uncertain earlier delete already persisted SG_DELETE_SUBMITTED=1,
    // a subsequent `.sg-del.err.*` mktemp failure must fail closed while preserving the
    // marker so recovery still reconciles absence by ID.
    let fx = ReconcileFixture::new();
    let extra_bin = fx.install_failing_sg_err_mktemp();
    assert!(!fx.launch("725", "lost_sg_reply").status.success());

    let td1 = fx.teardown(&[
        ("FAKE_DEL_LOST_REPLY", "1"),
        ("FAKE_DESCRIBE_AFTER_DEL_FAIL", "1"),
    ]);
    assert!(!td1.status.success());

    fx.clear_calls();
    let mktemp_fail = fx.teardown_with_extra_bin(&extra_bin, &[]);
    assert!(!mktemp_fail.status.success());
    assert!(fx.calls().is_empty());
    assert_eq!(
        fx.state_kv().get("SG_DELETE_SUBMITTED").map(String::as_str),
        Some("1")
    );

    let td3 = fx.teardown(&[]);
    assert!(td3.status.success(), "{}", text(&td3));
}
