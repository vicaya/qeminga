#!/usr/bin/env bash
# Nightly AWS EC2 arm64 Spot KVM smoke orchestrator (#53, AC16) for
# `.github/workflows/libvirt-kvm-aws-arm64.yml`.
#
# Drives an ephemeral bare-metal (or nested-virt) AWS EC2 arm64 Spot instance
# authenticated via GitHub Actions OIDC workload identity federation (no static
# AWS keys, no IAM instance profile attached to the Spot host). Runs
# `scripts/ci/libvirt-kvm-smoke.sh` completely unprivileged under
# `qemu:///session` over ephemeral Ed25519 host+client SSH keys restricted to
# the runner's egress `/32`, pulls only verified allowlisted evidence files
# back to the GitHub-hosted runner, and unconditionally terminates the instance
# and deletes the ephemeral Security Group.
#
#   libvirt-kvm-aws-arm64.sh check-config [--ref REF] [--github-output PATH]
#   libvirt-kvm-aws-arm64.sh should-run --event EVENT --repo OWNER/REPO
#       --head-sha SHA [--only-if-changed BOOL] [--workflow-path PATH]
#       [--artifact-name NAME] [--job-name NAME] [--repo-dir DIR]
#       [--github-output PATH]
#   libvirt-kvm-aws-arm64.sh render-userdata --host-priv-file PATH
#       --host-pub-file PATH --client-pub-file PATH --out PATH
#       [--self-terminate-minutes N]
#   libvirt-kvm-aws-arm64.sh launch --state-dir DIR --region REGION
#       --instance-type TYPES --run-id N --run-attempt N
#       [--subnet-id ID] [--ami-id ID] [--spot-max-price PRICE]
#       [--ssh-timeout SECS] [--ready-timeout SECS]
#       [--self-terminate-minutes N]
#   libvirt-kvm-aws-arm64.sh run-smoke --state-dir DIR --candidate DIR
#       --source-sha SHA --expect-sha256 HEX --run-id N --run-attempt N
#       --out DIR
#   libvirt-kvm-aws-arm64.sh extract-evidence --out DIR   # reads tar on stdin
#   libvirt-kvm-aws-arm64.sh teardown --state-dir DIR [--region REGION]
#
# tests/libvirt_kvm_aws_arm64.rs covers all subcommands offline.
set -euo pipefail

export LC_ALL=C LANG=C

HERE="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
REPO="$(cd "$HERE/../.." && pwd)"

DEFAULT_REGION="us-east-1"
DEFAULT_INSTANCE_TYPE="c6g.metal"
DEFAULT_WORKFLOW_PATH=".github/workflows/libvirt-kvm-aws-arm64.yml"
DEFAULT_ARTIFACT_NAME="libvirt-kvm-aws-arm64"
DEFAULT_JOB_NAME="libvirt KVM smoke (AWS EC2 arm64 Spot)"
CANONICAL_AWS_OWNER="099720109477"

die() { echo "libvirt-kvm-aws-arm64: $*" >&2; exit 1; }
say() { echo "== $*"; }

# ---- validation helpers ---------------------------------------------------

check_no_dot_segments() {
    local flag="$1" p="$2"
    [ -n "$p" ] || die "$flag must not be empty"
    case "$p" in
        . | .. | ./* | ../* | */. | */.. | */./* | */../*)
            die "$flag must not contain '.' or '..' segments: '$p'"
            ;;
    esac
}

check_number() {
    local name="$1" val="$2"
    [[ "$val" =~ ^[0-9]+$ ]] || die "$name must be a non-negative integer: '$val'"
}

check_positive_int() {
    local name="$1" val="$2"
    [[ "$val" =~ ^[1-9][0-9]*$ ]] || die "$name must be a positive integer: '$val'"
}

check_sha() {
    [[ "$1" =~ ^[0-9a-f]{40}$ ]] || die "expected 40-hex commit SHA, got '$1'"
}

check_digest() {
    [[ "$1" =~ ^[0-9a-f]{64}$ ]] || die "expected 64-hex SHA-256 digest, got '$1'"
}

check_region() {
    [[ "$1" =~ ^[a-z]{2}(-[a-z]+)+-[0-9]+$ ]] || die "invalid AWS region: '$1'"
}

check_instance_types() {
    local raw="$1"
    [ -n "$raw" ] || die "instance_type must not be empty"
    case "$raw" in
        ,* | *, | *,,*) die "invalid instance_type list (empty entry): '$raw'" ;;
    esac
    local -a items=()
    IFS=',' read -r -a items <<<"$raw"
    [ "${#items[@]}" -ge 1 ] && [ "${#items[@]}" -le 8 ] \
        || die "instance_type list must have between 1 and 8 entries: '$raw'"
    local itype
    for itype in "${items[@]}"; do
        [[ "$itype" =~ ^[a-z][a-z0-9-]*\.[a-z0-9-]+$ ]] \
            || die "invalid EC2 instance type: '$itype'"
    done
}

check_subnet_id() {
    [[ "$1" =~ ^subnet-[0-9a-f]{8,17}$ ]] || die "invalid EC2 subnet ID: '$1'"
}

check_vpc_id() {
    [[ "$1" =~ ^vpc-[0-9a-f]{8,17}$ ]] || die "invalid EC2 VPC ID: '$1'"
}

check_sg_name() {
    [[ "$1" =~ ^qeminga-kvm-arm64-[0-9]+-[0-9]+$ ]] || die "invalid ephemeral SG name: '$1'"
}

check_client_tokens() {
    [[ "$1" =~ ^qeminga-[0-9]+-[0-9]+-[0-9]+(,qeminga-[0-9]+-[0-9]+-[0-9]+)*$ ]] \
        || die "invalid EC2 client token list: '$1'"
}

check_ami_id() {
    [[ "$1" =~ ^ami-[0-9a-f]{8,17}$ ]] || die "invalid EC2 AMI ID: '$1'"
}

check_spot_max_price() {
    local val="$1"
    [[ "$val" =~ ^[0-9]+(\.[0-9]{1,6})?$ ]] || die "invalid spot_max_price: '$val'"
    awk -v p="$val" 'BEGIN { exit !((p + 0) > 0) }' || die "spot_max_price must be positive: '$val'"
}

check_ipv4() {
    local ip="$1"
    [[ "$ip" =~ ^([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})\.([0-9]{1,3})$ ]] || return 1
    local i o
    for i in 1 2 3 4; do
        o="${BASH_REMATCH[$i]}"
        [ "${#o}" -eq 1 ] || [[ "$o" != 0* ]] || return 1
        [ "$o" -le 255 ] || return 1
    done
}

check_role_arn_quiet() {
    # Validate IAM role ARN syntax without ever echoing the secret value.
    local arn="$1"
    case "$arn" in
        *$'\n'* | *$'\r'* | *..*) return 1 ;;
    esac
    [[ "$arn" =~ ^arn:aws(-cn|-us-gov)?:iam::[0-9]{12}:role/([A-Za-z0-9+=,.@_-]+/)*[A-Za-z0-9+=,.@_-]+$ ]]
}

emit_kv() {
    local out_file="$1" key="$2" val="$3"
    case "$val" in
        *$'\n'* | *$'\r'*) die "refusing multiline output value for $key" ;;
    esac
    if [ -n "$out_file" ]; then
        printf '%s=%s\n' "$key" "$val" >>"$out_file"
    else
        printf '%s=%s\n' "$key" "$val"
    fi
}

# ---- state file helpers (strict key=value, never `source`) ----------------

write_state_env() {
    local state_dir="$1"
    shift
    local tmp=""
    tmp="$(
        umask 0077
        mktemp "$state_dir/.state.env.XXXXXX"
    )" || return 1
    local pair
    for pair in "$@"; do
        if ! printf '%s\n' "$pair" >>"$tmp"; then
            rm -f "$tmp"
            return 1
        fi
    done
    if ! chmod 0600 "$tmp" || ! mv -f "$tmp" "$state_dir/state.env"; then
        rm -f "$tmp"
        return 1
    fi
}

read_state_key() {
    local state_file="$1" wanted="$2" line key val
    [ -f "$state_file" ] || return 0
    while IFS= read -r line || [ -n "$line" ]; do
        case "$line" in
            *=*)
                key="${line%%=*}"
                val="${line#*=}"
                if [ "$key" = "$wanted" ]; then
                    printf '%s\n' "$val"
                    return 0
                fi
                ;;
        esac
    done <"$state_file"
}

# ---- check-config ---------------------------------------------------------

cmd_check_config() {
    local ref="" github_output=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --ref) ref="${2:-}"; shift 2 ;;
            --github-output) github_output="${2:-}"; shift 2 ;;
            *) die "check-config: unknown option '$1'" ;;
        esac
    done

    local role_arn="${AWS_ROLE_ARN:-}"
    if [ -z "$role_arn" ]; then
        local reason="AWS OIDC role ARN is not configured (set secret or variable AWS_KVM_ARM64_ROLE_ARN)"
        say "skip: $reason"
        emit_kv "$github_output" "configured" "false"
        emit_kv "$github_output" "should_run" "false"
        emit_kv "$github_output" "skip_reason" "$reason"
        return 0
    fi

    if ! check_role_arn_quiet "$role_arn"; then
        die "AWS_KVM_ARM64_ROLE_ARN is not a valid AWS IAM role ARN"
    fi

    if [ -n "$ref" ] && [ "$ref" != "refs/heads/main" ]; then
        local reason="ref '$ref' is not refs/heads/main (AWS OIDC trust policy is scoped to main)"
        say "skip: $reason"
        emit_kv "$github_output" "configured" "false"
        emit_kv "$github_output" "should_run" "false"
        emit_kv "$github_output" "skip_reason" "$reason"
        return 0
    fi

    local region="${AWS_REGION_INPUT:-${AWS_REGION_VAR:-$DEFAULT_REGION}}"
    [ -n "$region" ] || region="$DEFAULT_REGION"
    check_region "$region"

    local instance_type="${AWS_INSTANCE_TYPE_INPUT:-${AWS_INSTANCE_TYPE_VAR:-$DEFAULT_INSTANCE_TYPE}}"
    [ -n "$instance_type" ] || instance_type="$DEFAULT_INSTANCE_TYPE"
    check_instance_types "$instance_type"

    local subnet_id="${AWS_SUBNET_ID_VAR:-}"
    if [ -n "$subnet_id" ]; then
        check_subnet_id "$subnet_id"
    fi

    local ami_id="${AWS_AMI_ID_VAR:-}"
    if [ -n "$ami_id" ]; then
        check_ami_id "$ami_id"
    fi

    local spot_max_price="${AWS_SPOT_MAX_PRICE_VAR:-}"
    if [ -n "$spot_max_price" ]; then
        check_spot_max_price "$spot_max_price"
    fi

    say "configured: region=$region instance_type=$instance_type"
    emit_kv "$github_output" "configured" "true"
    emit_kv "$github_output" "region" "$region"
    emit_kv "$github_output" "instance_type" "$instance_type"
    emit_kv "$github_output" "subnet_id" "$subnet_id"
    emit_kv "$github_output" "ami_id" "$ami_id"
    emit_kv "$github_output" "spot_max_price" "$spot_max_price"
    emit_kv "$github_output" "skip_reason" ""
}

# ---- should-run -----------------------------------------------------------

cmd_should_run() {
    local event="" only_if_changed="false" repo="" head_sha=""
    local workflow_path="$DEFAULT_WORKFLOW_PATH"
    local artifact_name="$DEFAULT_ARTIFACT_NAME"
    local job_name="$DEFAULT_JOB_NAME"
    local repo_dir="." github_output=""

    while [ $# -gt 0 ]; do
        case "$1" in
            --event) event="${2:-}"; shift 2 ;;
            --only-if-changed) only_if_changed="${2:-}"; shift 2 ;;
            --repo) repo="${2:-}"; shift 2 ;;
            --head-sha) head_sha="${2:-}"; shift 2 ;;
            --workflow-path) workflow_path="${2:-}"; shift 2 ;;
            --artifact-name) artifact_name="${2:-}"; shift 2 ;;
            --job-name) job_name="${2:-}"; shift 2 ;;
            --repo-dir) repo_dir="${2:-}"; shift 2 ;;
            --github-output) github_output="${2:-}"; shift 2 ;;
            *) die "should-run: unknown option '$1'" ;;
        esac
    done

    [ -n "$event" ] || die "should-run: --event is required"
    [[ "$repo" =~ ^[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+$ ]] || die "should-run: invalid --repo '$repo'"
    check_sha "$head_sha"

    if [ "$event" = "workflow_dispatch" ] && [ "$only_if_changed" != "true" ]; then
        local reason="manual workflow_dispatch"
        say "run: $reason"
        emit_kv "$github_output" "should_run" "true"
        emit_kv "$github_output" "reason" "$reason"
        emit_kv "$github_output" "last_tested_sha" ""
        return 0
    fi

    command -v gh >/dev/null || die "missing tool: gh"
    command -v jq >/dev/null || die "missing tool: jq"
    command -v git >/dev/null || die "missing tool: git"

    local artifacts_json=""
    if ! artifacts_json="$(gh api "repos/${repo}/actions/artifacts?name=${artifact_name}&per_page=30" 2>/dev/null)"; then
        local reason="unable to query prior workflow artifacts; running fail-safe"
        echo "libvirt-kvm-aws-arm64: warning: $reason" >&2
        emit_kv "$github_output" "should_run" "true"
        emit_kv "$github_output" "reason" "$reason"
        emit_kv "$github_output" "last_tested_sha" ""
        return 0
    fi

    local candidates=""
    candidates="$(jq -r '
        reduce (
            .artifacts[]?
            | select(.expired == false and .workflow_run != null and .workflow_run.head_branch == "main")
            | select((.workflow_run.head_sha // "") | test("^[0-9a-f]{40}$"))
        ) as $a (
            {seen: {}, items: []};
            if .seen[($a.workflow_run.id | tostring)] then .
            else
                .seen[($a.workflow_run.id | tostring)] = true
                | .items += [{id: $a.workflow_run.id, sha: $a.workflow_run.head_sha}]
            end
        )
        | .items[:15][]
        | "\(.id)\t\(.sha)"
    ' <<<"$artifacts_json" 2>/dev/null || true)"

    local last_tested_sha="" run_id="" run_sha="" run_json="" jobs_json=""
    if [ -n "$candidates" ]; then
        while IFS=$'\t' read -r run_id run_sha; do
            [ -n "$run_id" ] && [ -n "$run_sha" ] || continue
            [[ "$run_id" =~ ^[0-9]+$ ]] || continue
            run_json="$(gh api "repos/${repo}/actions/runs/${run_id}" 2>/dev/null || true)"
            [ -n "$run_json" ] || continue
            if ! jq -e --arg wf "$workflow_path" \
                '.path == $wf and .conclusion == "success"' <<<"$run_json" >/dev/null 2>&1; then
                continue
            fi
            jobs_json="$(gh api "repos/${repo}/actions/runs/${run_id}/jobs?per_page=100" 2>/dev/null || true)"
            [ -n "$jobs_json" ] || continue
            if jq -e --arg jn "$job_name" \
                'any(.jobs[]?; .name == $jn and .conclusion == "success")' <<<"$jobs_json" >/dev/null 2>&1; then
                last_tested_sha="$run_sha"
                break
            fi
        done <<<"$candidates"
    fi

    if [ -z "$last_tested_sha" ]; then
        local reason="no prior passing arm64 KVM run on main"
        say "run: $reason"
        emit_kv "$github_output" "should_run" "true"
        emit_kv "$github_output" "reason" "$reason"
        emit_kv "$github_output" "last_tested_sha" ""
        return 0
    fi

    if [ "$last_tested_sha" = "$head_sha" ]; then
        local reason="main (${head_sha:0:12}) already passed arm64 KVM smoke"
        say "skip: $reason"
        emit_kv "$github_output" "should_run" "false"
        emit_kv "$github_output" "reason" "$reason"
        emit_kv "$github_output" "last_tested_sha" "$last_tested_sha"
        return 0
    fi

    if git -C "$repo_dir" cat-file -e "${last_tested_sha}^{commit}" 2>/dev/null \
        && git -C "$repo_dir" merge-base --is-ancestor "$last_tested_sha" "$head_sha" 2>/dev/null; then
        local changed=""
        changed="$(git -C "$repo_dir" diff --name-only "$last_tested_sha" "$head_sha")"
        if "$HERE/docs-only.sh" <<<"$changed" >/dev/null 2>&1; then
            local reason="only docs changes on main since ${last_tested_sha:0:12}"
            say "skip: $reason"
            emit_kv "$github_output" "should_run" "false"
            emit_kv "$github_output" "reason" "$reason"
            emit_kv "$github_output" "last_tested_sha" "$last_tested_sha"
            return 0
        fi
        local reason="main has code changes since ${last_tested_sha:0:12}"
        say "run: $reason"
        emit_kv "$github_output" "should_run" "true"
        emit_kv "$github_output" "reason" "$reason"
        emit_kv "$github_output" "last_tested_sha" "$last_tested_sha"
        return 0
    fi

    local reason="cannot establish diff from ${last_tested_sha:0:12} to ${head_sha:0:12}; running"
    say "run: $reason"
    emit_kv "$github_output" "should_run" "true"
    emit_kv "$github_output" "reason" "$reason"
    emit_kv "$github_output" "last_tested_sha" "$last_tested_sha"
}

# ---- render-userdata ------------------------------------------------------

cmd_render_userdata() {
    local host_priv="" host_pub="" client_pub="" out_path="" self_term="70"
    while [ $# -gt 0 ]; do
        case "$1" in
            --host-priv-file) host_priv="${2:-}"; shift 2 ;;
            --host-pub-file) host_pub="${2:-}"; shift 2 ;;
            --client-pub-file) client_pub="${2:-}"; shift 2 ;;
            --self-terminate-minutes) self_term="${2:-}"; shift 2 ;;
            --out) out_path="${2:-}"; shift 2 ;;
            *) die "render-userdata: unknown option '$1'" ;;
        esac
    done

    [ -f "$host_priv" ] || die "missing --host-priv-file: '$host_priv'"
    [ -f "$host_pub" ] || die "missing --host-pub-file: '$host_pub'"
    [ -f "$client_pub" ] || die "missing --client-pub-file: '$client_pub'"
    check_no_dot_segments --out "$out_path"
    check_positive_int --self-terminate-minutes "$self_term"
    [ "$self_term" -ge 10 ] && [ "$self_term" -le 180 ] \
        || die "--self-terminate-minutes must be between 10 and 180"
    command -v python3 >/dev/null || die "missing tool: python3"

    python3 -IB - "$host_priv" "$host_pub" "$client_pub" "$self_term" "$out_path" <<'PY'
import json, os, sys

host_priv_path, host_pub_path, client_pub_path, self_term, out_path = sys.argv[1:6]
host_priv = open(host_priv_path, "r", encoding="utf-8").read().strip("\r\n")
host_pub = open(host_pub_path, "r", encoding="utf-8").read().strip()
client_pub = open(client_pub_path, "r", encoding="utf-8").read().strip()

if not host_priv or not host_pub or not client_pub:
    sys.stderr.write("render-userdata: key files must not be empty\n")
    sys.exit(1)
if "\n" in host_pub or "\n" in client_pub:
    sys.stderr.write("render-userdata: public keys must be single-line\n")
    sys.exit(1)

host_pub_yaml = json.dumps(host_pub)
client_pub_yaml = json.dumps(client_pub)

def indent_block(text: str, spaces: int) -> str:
    pad = " " * spaces
    return "\n".join(pad + line for line in text.splitlines())

sshd_dropin = "\n".join([
    "PasswordAuthentication no",
    "KbdInteractiveAuthentication no",
    "PermitRootLogin no",
    "AllowUsers qeminga-ci",
    "HostKey /etc/ssh/ssh_host_ed25519_key",
])

bootstrap = f"""#!/usr/bin/env bash
set -euo pipefail
export DEBIAN_FRONTEND=noninteractive

# Arm a dead-man poweroff timer immediately so even a lost GitHub runner
# cannot leave an EC2 Spot bare-metal host billing beyond {self_term} minutes.
# Require at least one scheduler to succeed before marking the host ready.
if ! systemd-run --on-active={self_term}m --unit=qeminga-self-terminate /sbin/poweroff; then
    if ! shutdown -P +{self_term}; then
        echo "bootstrap: failed to arm {self_term}m self-termination timer" >&2
        exit 1
    fi
fi

systemctl reload ssh || systemctl reload sshd || true

for attempt in 1 2 3; do
    if apt-get update -qq && apt-get install -y -qq --no-install-recommends \\
        libvirt-daemon libvirt-daemon-driver-qemu libvirt-clients \\
        qemu-system-arm qemu-efi-aarch64 qemu-utils genisoimage \\
        jq curl ca-certificates python3; then
        break
    fi
    if [ "$attempt" -eq 3 ]; then
        echo "bootstrap: apt-get install failed after 3 attempts" >&2
        exit 1
    fi
    sleep 10
done

groupadd -f kvm
usermod -aG kvm qeminga-ci
chmod 0700 /home/qeminga-ci
if [ -c /dev/kvm ]; then
    ls -la /dev/kvm
else
    echo "bootstrap: warning: /dev/kvm is absent on $(uname -m)"
fi
"""

yaml_doc = f"""#cloud-config
ssh_deletekeys: true
ssh_pwauth: false
ssh_keys:
  ed25519_private: |
{indent_block(host_priv, 4)}
  ed25519_public: {host_pub_yaml}
users:
  - name: qeminga-ci
    shell: /bin/bash
    groups: [kvm]
    lock_passwd: true
    ssh_authorized_keys:
      - {client_pub_yaml}
write_files:
  - path: /etc/ssh/sshd_config.d/99-qeminga-ci.conf
    permissions: "0644"
    owner: root:root
    content: |
{indent_block(sshd_dropin, 6)}
  - path: /usr/local/sbin/qeminga-ci-bootstrap.sh
    permissions: "0755"
    owner: root:root
    content: |
{indent_block(bootstrap, 6)}
runcmd:
  - [bash, -c, "/usr/local/sbin/qeminga-ci-bootstrap.sh >/run/qeminga-ci-init.log 2>&1 && chmod 0644 /run/qeminga-ci-init.log && touch /run/qeminga-ci-ready || (rc=$?; chmod 0644 /run/qeminga-ci-init.log 2>/dev/null || true; echo $rc >/run/qeminga-ci-failed; exit $rc)"]
"""

flags = os.O_WRONLY | os.O_CREAT | os.O_TRUNC | os.O_NOFOLLOW
fd = os.open(out_path, flags, 0o600)
try:
    os.fchmod(fd, 0o600)
    os.write(fd, yaml_doc.encode("utf-8"))
finally:
    os.close(fd)
PY
}

# ---- launch ---------------------------------------------------------------

cmd_launch() {
    local state_dir="" region="" instance_types_raw="" run_id="" attempt=""
    local subnet_id="" ami_id="" spot_max_price=""
    # AWS documents that bare-metal instances can take 20+ minutes after entering
    # `running` before becoming network-accessible; allow 25m for SSH + 30m total
    # for cloud-init bootstrap, paired with a 70m dead-man poweroff timer above
    # the 60m workflow job timeout.
    local ssh_timeout="1500" ready_timeout="1800" self_term="70"

    while [ $# -gt 0 ]; do
        case "$1" in
            --state-dir) state_dir="${2:-}"; shift 2 ;;
            --region) region="${2:-}"; shift 2 ;;
            --instance-type) instance_types_raw="${2:-}"; shift 2 ;;
            --run-id) run_id="${2:-}"; shift 2 ;;
            --run-attempt) attempt="${2:-}"; shift 2 ;;
            --subnet-id) subnet_id="${2:-}"; shift 2 ;;
            --ami-id) ami_id="${2:-}"; shift 2 ;;
            --spot-max-price) spot_max_price="${2:-}"; shift 2 ;;
            --ssh-timeout) ssh_timeout="${2:-}"; shift 2 ;;
            --ready-timeout) ready_timeout="${2:-}"; shift 2 ;;
            --self-terminate-minutes) self_term="${2:-}"; shift 2 ;;
            *) die "launch: unknown option '$1'" ;;
        esac
    done

    check_no_dot_segments --state-dir "$state_dir"
    check_region "$region"
    check_instance_types "$instance_types_raw"
    check_number --run-id "$run_id"
    check_number --run-attempt "$attempt"
    check_positive_int --ssh-timeout "$ssh_timeout"
    check_positive_int --ready-timeout "$ready_timeout"
    check_positive_int --self-terminate-minutes "$self_term"
    [ -z "$subnet_id" ] || check_subnet_id "$subnet_id"
    [ -z "$ami_id" ] || check_ami_id "$ami_id"
    [ -z "$spot_max_price" ] || check_spot_max_price "$spot_max_price"

    local tool
    for tool in aws jq curl ssh ssh-keygen python3; do
        command -v "$tool" >/dev/null || die "missing tool: $tool"
    done

    (umask 0077 && mkdir -p "$state_dir")
    chmod 0700 "$state_dir"

    local -a types=()
    IFS=',' read -r -a types <<<"$instance_types_raw"

    say "verifying requested instance type(s) support arm64 in $region"
    local types_json=""
    types_json="$(aws ec2 describe-instance-types \
        --region "$region" \
        --instance-types "${types[@]}" \
        --query 'InstanceTypes[].{Type:InstanceType,Arches:ProcessorInfo.SupportedArchitectures}' \
        --output json)" || die "failed to describe instance types in $region"

    local itype
    for itype in "${types[@]}"; do
        if ! jq -e --arg t "$itype" \
            'any(.[]; .Type == $t and ((.Arches // []) | index("arm64") != null))' \
            <<<"$types_json" >/dev/null; then
            die "EC2 instance type '$itype' in $region does not support arm64 architecture"
        fi
    done

    local resolved_ami="" root_dev=""
    if [ -n "$ami_id" ]; then
        say "validating configured AMI $ami_id in $region"
        local ami_info="" ami_arch="" ami_state=""
        ami_info="$(aws ec2 describe-images \
            --region "$region" \
            --image-ids "$ami_id" \
            --query 'Images[0].[ImageId,Architecture,State,RootDeviceName]' \
            --output text)" || die "failed to describe AMI $ami_id in $region"
        IFS=$'\t' read -r resolved_ami ami_arch ami_state root_dev <<<"$ami_info"
        [ "$resolved_ami" = "$ami_id" ] || die "AMI $ami_id not found in $region"
        [ "$ami_arch" = "arm64" ] || die "AMI $ami_id architecture is '$ami_arch', expected 'arm64'"
        [ "$ami_state" = "available" ] || die "AMI $ami_id state is '$ami_state', expected 'available'"
        [ -n "$root_dev" ] && [ "$root_dev" != "None" ] || die "AMI $ami_id has no RootDeviceName"
    else
        say "resolving latest Canonical Ubuntu 24.04 arm64 GP3 AMI in $region"
        local ami_info=""
        ami_info="$(aws ec2 describe-images \
            --region "$region" \
            --owners "$CANONICAL_AWS_OWNER" \
            --filters \
                'Name=name,Values=ubuntu/images/hvm-ssd-gp3/ubuntu-noble-24.04-arm64-server-*' \
                'Name=architecture,Values=arm64' \
                'Name=virtualization-type,Values=hvm' \
                'Name=root-device-type,Values=ebs' \
                'Name=state,Values=available' \
            --query 'sort_by(Images, &CreationDate)[-1].[ImageId,RootDeviceName]' \
            --output text)" || die "failed to resolve Canonical Ubuntu 24.04 arm64 AMI in $region"
        IFS=$'\t' read -r resolved_ami root_dev <<<"$ami_info"
        check_ami_id "$resolved_ami"
        [ -n "$root_dev" ] && [ "$root_dev" != "None" ] || die "resolved AMI $resolved_ami has no RootDeviceName"
    fi
    echo "using AMI $resolved_ami (root device $root_dev)"

    local runner_ip_url="${QEMINGA_AWS_RUNNER_IP_URL:-https://checkip.amazonaws.com}"
    local runner_ip=""
    runner_ip="$(curl -fsS --max-time 15 "$runner_ip_url" | tr -d '[:space:]')" \
        || die "failed to determine runner public IPv4 from $runner_ip_url"
    check_ipv4 "$runner_ip" || die "invalid runner public IPv4 '$runner_ip'"
    echo "runner egress IPv4: $runner_ip"

    local vpc_id=""
    local -a all_subnets=()
    if [ -n "$subnet_id" ]; then
        local sub_line="" s_id="" s_az="" s_vpc=""
        sub_line="$(aws ec2 describe-subnets \
            --region "$region" \
            --subnet-ids "$subnet_id" \
            --query 'Subnets[0].[SubnetId,AvailabilityZone,VpcId]' \
            --output text)" || die "failed to describe subnet $subnet_id in $region"
        IFS=$'\t' read -r s_id s_az s_vpc <<<"$sub_line"
        [ "$s_id" = "$subnet_id" ] && [ -n "$s_az" ] && [ -n "$s_vpc" ] \
            || die "invalid subnet metadata for $subnet_id in $region"
        vpc_id="$s_vpc"
        check_vpc_id "$vpc_id"
        all_subnets=("${s_id}:${s_az}")
    else
        vpc_id="$(aws ec2 describe-vpcs \
            --region "$region" \
            --filters 'Name=isDefault,Values=true' \
            --query 'Vpcs[0].VpcId' \
            --output text)" || die "failed to query default VPC in $region"
        [ -n "$vpc_id" ] && [ "$vpc_id" != "None" ] \
            || die "no default VPC in $region; configure AWS_KVM_ARM64_SUBNET_ID"
        check_vpc_id "$vpc_id"
        local sub_rows="" s_id="" s_az="" s_vpc=""
        sub_rows="$(aws ec2 describe-subnets \
            --region "$region" \
            --filters "Name=vpc-id,Values=$vpc_id" 'Name=default-for-az,Values=true' 'Name=state,Values=available' \
            --query 'Subnets[].[SubnetId,AvailabilityZone,VpcId]' \
            --output text)" || die "failed to list subnets in VPC $vpc_id"
        while IFS=$'\t' read -r s_id s_az s_vpc; do
            [ -n "$s_id" ] && [ -n "$s_az" ] || continue
            all_subnets+=("${s_id}:${s_az}")
        done <<<"$sub_rows"
        [ "${#all_subnets[@]}" -ge 1 ] || die "no available subnets in VPC $vpc_id"
    fi

    say "generating ephemeral per-run Ed25519 client and host keys"
    (
        umask 0077
        rm -f "$state_dir/id_ed25519" "$state_dir/id_ed25519.pub" \
            "$state_dir/host_ed25519" "$state_dir/host_ed25519.pub" \
            "$state_dir/known_hosts" "$state_dir/user-data.yaml"
        ssh-keygen -q -t ed25519 -N "" -C "qeminga-ci-${run_id}-${attempt}" -f "$state_dir/id_ed25519"
        ssh-keygen -q -t ed25519 -N "" -C "qeminga-host-${run_id}-${attempt}" -f "$state_dir/host_ed25519"
    )
    cmd_render_userdata \
        --host-priv-file "$state_dir/host_ed25519" \
        --host-pub-file "$state_dir/host_ed25519.pub" \
        --client-pub-file "$state_dir/id_ed25519.pub" \
        --self-terminate-minutes "$self_term" \
        --out "$state_dir/user-data.yaml"

    local res_name="qeminga-kvm-arm64-${run_id}-${attempt}"
    local sg_tags="ResourceType=security-group,Tags=[{Key=Name,Value=${res_name}},{Key=qeminga-managed,Value=true},{Key=qeminga-workflow,Value=libvirt-kvm-aws-arm64},{Key=qeminga-run-id,Value=${run_id}},{Key=qeminga-run-attempt,Value=${attempt}}]"
    local -a base_state=(
        "REGION=$region"
        "VPC_ID=$vpc_id"
        "SG_NAME=$res_name"
        "AMI_ID=$resolved_ami"
        "RUN_ID=$run_id"
        "RUN_ATTEMPT=$attempt"
    )

    # Persist region, VPC, deterministic SG name, and ambiguous create state BEFORE
    # submission so teardown knows to report incomplete cleanup if discovery expires
    # after an unconfirmed CreateSecurityGroup reply.
    write_state_env "$state_dir" "${base_state[@]}" "SG_CREATE_STATE=ambiguous"

    say "creating ephemeral security group $res_name in $vpc_id"
    local sg_id="" sg_create_err=""
    sg_create_err="$(mktemp "$state_dir/.create-sg.err.XXXXXX")"
    if sg_id="$(aws ec2 create-security-group \
        --region "$region" \
        --vpc-id "$vpc_id" \
        --group-name "$res_name" \
        --description "Ephemeral qeminga arm64 KVM smoke SG for run ${run_id}-${attempt}" \
        --tag-specifications "$sg_tags" \
        --query 'GroupId' \
        --output text 2>"$sg_create_err")"; then
        rm -f "$sg_create_err"
    else
        local sg_err_text=""
        sg_err_text="$(cat "$sg_create_err" 2>/dev/null || true)"
        rm -f "$sg_create_err"
        case "$sg_err_text" in
            *SecurityGroupLimitExceeded* | *InvalidVpcID.NotFound* | *InvalidParameterValue* | *UnauthorizedOperation* | *AuthFailure* | *OptInRequired* | *Blocked* | *AccessDenied*)
                write_state_env "$state_dir" "${base_state[@]}" "SG_CREATE_STATE=rejected"
                ;;
        esac
        die "failed to create security group in $vpc_id: $sg_err_text"
    fi
    [[ "$sg_id" =~ ^sg-[0-9a-f]{8,17}$ ]] || die "unexpected security group ID '$sg_id'"

    # Persist SG_ID immediately so teardown always deletes it on any subsequent failure.
    base_state+=("SG_ID=$sg_id" "SG_CREATE_STATE=created")
    write_state_env "$state_dir" "${base_state[@]}"

    aws ec2 authorize-security-group-ingress \
        --region "$region" \
        --group-id "$sg_id" \
        --protocol tcp \
        --port 22 \
        --cidr "${runner_ip}/32" >/dev/null \
        || die "failed to authorize SSH from ${runner_ip}/32 on $sg_id"

    base_state+=("SG_OBSERVED=1")
    write_state_env "$state_dir" "${base_state[@]}"

    local market_opts=""
    if [ -n "$spot_max_price" ]; then
        market_opts="$(jq -nc --arg mp "$spot_max_price" \
            '{MarketType:"spot",SpotOptions:{SpotInstanceType:"one-time",InstanceInterruptionBehavior:"terminate",MaxPrice:$mp}}')"
    else
        market_opts='{"MarketType":"spot","SpotOptions":{"SpotInstanceType":"one-time","InstanceInterruptionBehavior":"terminate"}}'
    fi
    local bdm=""
    bdm="$(jq -nc --arg dev "$root_dev" \
        '[{DeviceName:$dev,Ebs:{VolumeSize:30,VolumeType:"gp3",DeleteOnTermination:true,Encrypted:true}}]')"
    local common_tags="{Key=Name,Value=${res_name}},{Key=qeminga-managed,Value=true},{Key=qeminga-workflow,Value=libvirt-kvm-aws-arm64},{Key=qeminga-run-id,Value=${run_id}},{Key=qeminga-run-attempt,Value=${attempt}}"

    local instance_id="" launched_type="" launched_subnet="" launched_az="" try_idx=0
    local attempted_tokens=""
    for itype in "${types[@]}"; do
        local -a try_subnets=()
        if [ -n "$subnet_id" ]; then
            try_subnets=("${all_subnets[@]}")
        else
            local offered_azs=""
            offered_azs="$(aws ec2 describe-instance-type-offerings \
                --region "$region" \
                --location-type availability-zone \
                --filters "Name=instance-type,Values=$itype" \
                --query 'InstanceTypeOfferings[].Location' \
                --output text 2>/dev/null || true)"
            local pair s_id s_az
            for pair in "${all_subnets[@]}"; do
                s_id="${pair%%:*}"
                s_az="${pair#*:}"
                if [ -z "$offered_azs" ] || grep -qw -- "$s_az" <<<"$offered_azs"; then
                    try_subnets+=("$pair")
                fi
            done
            if [ "${#try_subnets[@]}" -eq 0 ]; then
                echo "skipping $itype: not offered in any available subnet AZ in $region"
                continue
            fi
        fi

        local pair s_id s_az launch_err="" launch_out="" client_token=""
        for pair in "${try_subnets[@]}"; do
            s_id="${pair%%:*}"
            s_az="${pair#*:}"
            try_idx=$((try_idx + 1))
            client_token="qeminga-${run_id}-${attempt}-${try_idx}"
            if [ -n "$attempted_tokens" ]; then
                attempted_tokens="${attempted_tokens},${client_token}"
            else
                attempted_tokens="$client_token"
            fi
            # Persist pending client token(s) and ambiguous run state BEFORE submission
            # so teardown can reconcile and terminate any accepted instance if the reply is lost.
            write_state_env "$state_dir" "${base_state[@]}" \
                "CLIENT_TOKENS=$attempted_tokens" \
                "RUN_STATE=ambiguous"

            say "requesting Spot $itype in $s_az ($s_id)"
            launch_err="$(mktemp "$state_dir/.run-instances.err.XXXXXX")"
            if launch_out="$(aws ec2 run-instances \
                --region "$region" \
                --image-id "$resolved_ami" \
                --instance-type "$itype" \
                --count 1 \
                --subnet-id "$s_id" \
                --security-group-ids "$sg_id" \
                --associate-public-ip-address \
                --instance-market-options "$market_opts" \
                --instance-initiated-shutdown-behavior terminate \
                --metadata-options 'HttpTokens=required,HttpEndpoint=enabled,HttpPutResponseHopLimit=1' \
                --block-device-mappings "$bdm" \
                --user-data "file://${state_dir}/user-data.yaml" \
                --tag-specifications "ResourceType=instance,Tags=[${common_tags}]" "ResourceType=volume,Tags=[${common_tags}]" \
                --client-token "$client_token" \
                --query 'Instances[0].InstanceId' \
                --output text 2>"$launch_err")"; then
                rm -f "$launch_err"
                [[ "$launch_out" =~ ^i-[0-9a-f]{8,17}$ ]] \
                    || die "unexpected EC2 instance ID '$launch_out'"
                instance_id="$launch_out"
                launched_type="$itype"
                launched_subnet="$s_id"
                launched_az="$s_az"
                # Persist INSTANCE_ID immediately before any wait.
                base_state+=(
                    "CLIENT_TOKENS=$attempted_tokens"
                    "RUN_STATE=created"
                    "INSTANCE_ID=$instance_id"
                    "INSTANCE_TYPE=$launched_type"
                    "SUBNET_ID=$launched_subnet"
                    "AZ=$launched_az"
                )
                write_state_env "$state_dir" "${base_state[@]}"
                break 2
            else
                local err_text=""
                err_text="$(cat "$launch_err" 2>/dev/null || true)"
                rm -f "$launch_err"
                case "$err_text" in
                    *InsufficientInstanceCapacity* | *SpotMaxPriceTooLow* | *Unsupported* | *InstanceLimitExceeded* | *MaxSpotInstanceCountExceeded* | *InsufficientCapacity*)
                        write_state_env "$state_dir" "${base_state[@]}" \
                            "CLIENT_TOKENS=$attempted_tokens" \
                            "RUN_STATE=rejected"
                        echo "Spot capacity unavailable for $itype in $s_az: $err_text" >&2
                        continue
                        ;;
                    *)
                        die "ec2 run-instances failed for $itype in $s_az: $err_text"
                        ;;
                esac
            fi
        done
    done

    [ -n "$instance_id" ] || die "could not acquire Spot capacity for '$instance_types_raw' in $region"
    echo "launched Spot instance $instance_id ($launched_type in $launched_az)"

    say "waiting for $instance_id to enter running state"
    aws ec2 wait instance-running --region "$region" --instance-ids "$instance_id" \
        || die "instance $instance_id failed to reach running state"

    local public_ip=""
    public_ip="$(aws ec2 describe-instances \
        --region "$region" \
        --instance-ids "$instance_id" \
        --query 'Reservations[0].Instances[0].PublicIpAddress' \
        --output text)" || die "failed to query public IP of $instance_id"
    check_ipv4 "$public_ip" || die "instance $instance_id has no valid public IPv4 (got '$public_ip')"
    echo "instance $instance_id public IPv4: $public_ip"

    write_state_env "$state_dir" "${base_state[@]}" "PUBLIC_IP=$public_ip"

    local host_pub=""
    host_pub="$(cat "$state_dir/host_ed25519.pub")"
    (
        umask 0077
        printf '%s %s\n' "$public_ip" "$host_pub" >"$state_dir/known_hosts"
    )

    local -a ssh_opts=(
        -i "$state_dir/id_ed25519"
        -o StrictHostKeyChecking=yes
        -o "UserKnownHostsFile=$state_dir/known_hosts"
        -o IdentitiesOnly=yes
        -o BatchMode=yes
        -o ConnectTimeout=10
    )

    say "waiting for pinned-host-key SSH and cloud-init bootstrap (up to ${ready_timeout}s)"
    local start now ssh_up=0 status=""
    start="$(date +%s)"
    while :; do
        now="$(date +%s)"
        if [ "$ssh_up" -eq 0 ] && [ $((now - start)) -ge "$ssh_timeout" ]; then
            die "timed out waiting for SSH on $instance_id ($public_ip) after ${ssh_timeout}s"
        fi
        if [ $((now - start)) -ge "$ready_timeout" ]; then
            ssh "${ssh_opts[@]}" "qeminga-ci@${public_ip}" 'cat /run/qeminga-ci-init.log 2>/dev/null || true' >&2 || true
            die "timed out waiting for cloud-init bootstrap on $instance_id after ${ready_timeout}s"
        fi
        if status="$(ssh "${ssh_opts[@]}" "qeminga-ci@${public_ip}" \
            'if [ -f /run/qeminga-ci-ready ]; then echo ready; elif [ -f /run/qeminga-ci-failed ]; then echo failed; else echo booting; fi' 2>/dev/null)"; then
            ssh_up=1
            case "$status" in
                ready)
                    echo "instance $instance_id ($launched_type) is ready"
                    return 0
                    ;;
                failed)
                    echo "cloud-init bootstrap failed on $instance_id; init log:" >&2
                    ssh "${ssh_opts[@]}" "qeminga-ci@${public_ip}" 'cat /run/qeminga-ci-init.log 2>/dev/null || true' >&2 || true
                    die "cloud-init bootstrap failed on $instance_id"
                    ;;
            esac
        fi
        sleep 5
    done
}

# ---- extract-evidence -----------------------------------------------------

cmd_extract_evidence() {
    local out_dir=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --out) out_dir="${2:-}"; shift 2 ;;
            *) die "extract-evidence: unknown option '$1'" ;;
        esac
    done
    check_no_dot_segments --out "$out_dir"
    command -v python3 >/dev/null || die "missing tool: python3"

    python3 -IB - "$out_dir" 3<&0 <<'PY'
import errno, os, stat, sys, tarfile

ALLOWED_EVIDENCE_FILES = frozenset({
    "domain.xml",
    "qemu.log",
    "serial.log",
    "result.json",
    "versions.txt",
    "e2e-libvirt.log",
    "e2e-libvirt.fallback.log",
    "cleanup.txt",
})
ALLOWED_TEST_FILES = frozenset({
    "production_install",
    "accelerator_kvm",
    "libvirt_interop",
    "agent_shutdown",
})
MAX_FILE_BYTES = 16 * 1024 * 1024
MAX_TOTAL_BYTES = 32 * 1024 * 1024

out_dir = sys.argv[1]
dir_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW
out_fd = os.open(out_dir, dir_flags)
try:
    st = os.fstat(out_fd)
    if st.st_uid != os.geteuid() or (st.st_mode & 0o077) != 0:
        sys.stderr.write(f"extract-evidence: '{out_dir}' must be owned by current user with mode 0700\n")
        sys.exit(1)

    tests_fd = None
    tests_created = False
    seen = set()
    created = []
    total_bytes = 0
    ok = False
    try:
        with os.fdopen(3, "rb") as tar_stream, tarfile.open(fileobj=tar_stream, mode="r|*") as tf:
            for member in tf:
                raw_name = member.name
                if "\x00" in raw_name or "\\" in raw_name or raw_name.startswith("/"):
                    raise ValueError(f"unsafe path '{raw_name}'")
                norm = raw_name
                while norm.startswith("./"):
                    norm = norm[2:]
                norm = norm.rstrip("/")
                if norm in ("", "."):
                    if not member.isdir():
                        raise ValueError(f"non-directory root entry '{raw_name}'")
                    continue
                parts = norm.split("/")
                if any(p in ("", ".", "..") for p in parts):
                    raise ValueError(f"path traversal '{raw_name}'")
                if norm == "tests":
                    if not member.isdir():
                        raise ValueError("'tests' must be a directory")
                    continue
                if not member.isreg():
                    raise ValueError(f"refusing non-regular entry '{raw_name}'")
                if member.size < 0 or member.size > MAX_FILE_BYTES:
                    raise ValueError(f"entry '{raw_name}' exceeds size limit")
                total_bytes += member.size
                if total_bytes > MAX_TOTAL_BYTES:
                    raise ValueError("archive exceeds total byte limit")

                if len(parts) == 1 and parts[0] in ALLOWED_EVIDENCE_FILES:
                    target_parent_fd = out_fd
                    leaf = parts[0]
                    key = leaf
                elif len(parts) == 2 and parts[0] == "tests" and parts[1] in ALLOWED_TEST_FILES:
                    if tests_fd is None:
                        try:
                            os.mkdir("tests", 0o700, dir_fd=out_fd)
                            tests_created = True
                        except FileExistsError:
                            pass
                        tests_fd = os.open("tests", dir_flags, dir_fd=out_fd)
                        tst = os.fstat(tests_fd)
                        if tst.st_uid != os.geteuid() or (tst.st_mode & 0o077) != 0:
                            raise ValueError("unsafe tests directory")
                    target_parent_fd = tests_fd
                    leaf = parts[1]
                    key = f"tests/{leaf}"
                else:
                    raise ValueError(f"unlisted entry '{raw_name}'")

                if key in seen:
                    raise ValueError(f"duplicate entry '{key}'")
                seen.add(key)

                src = tf.extractfile(member)
                if src is None:
                    raise ValueError(f"cannot read '{raw_name}'")
                data = src.read(MAX_FILE_BYTES + 1)
                if len(data) != member.size or len(data) > MAX_FILE_BYTES:
                    raise ValueError(f"size mismatch for '{raw_name}'")

                wfd = os.open(
                    leaf,
                    os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW,
                    0o600,
                    dir_fd=target_parent_fd,
                )
                created.append((target_parent_fd, leaf))
                try:
                    os.fchmod(wfd, 0o600)
                    view = memoryview(data)
                    written = 0
                    while written < len(view):
                        written += os.write(wfd, view[written:])
                finally:
                    os.close(wfd)
        if not seen:
            raise ValueError("archive contained no allowlisted evidence files")
        ok = True
    except (tarfile.TarError, OSError, ValueError) as exc:
        sys.stderr.write(f"extract-evidence: {exc}\n")
        sys.exit(1)
    finally:
        if not ok:
            for parent_fd, leaf in reversed(created):
                try:
                    os.unlink(leaf, dir_fd=parent_fd)
                except OSError:
                    pass
            if tests_created:
                try:
                    os.rmdir("tests", dir_fd=out_fd)
                except OSError:
                    pass
        if tests_fd is not None:
            os.close(tests_fd)
finally:
    os.close(out_fd)
PY
}

# ---- run-smoke ------------------------------------------------------------

cmd_run_smoke() {
    local state_dir="" candidate="" sha="" expect="" run_id="" attempt="" out_dir=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --state-dir) state_dir="${2:-}"; shift 2 ;;
            --candidate) candidate="${2:-}"; shift 2 ;;
            --source-sha) sha="${2:-}"; shift 2 ;;
            --expect-sha256) expect="${2:-}"; shift 2 ;;
            --run-id) run_id="${2:-}"; shift 2 ;;
            --run-attempt) attempt="${2:-}"; shift 2 ;;
            --out) out_dir="${2:-}"; shift 2 ;;
            *) die "run-smoke: unknown option '$1'" ;;
        esac
    done

    check_no_dot_segments --state-dir "$state_dir"
    check_no_dot_segments --candidate "$candidate"
    check_no_dot_segments --out "$out_dir"
    check_sha "$sha"
    check_digest "$expect"
    check_number --run-id "$run_id"
    check_number --run-attempt "$attempt"

    local state_file="$state_dir/state.env"
    [ -f "$state_file" ] || die "missing state file $state_file"
    local public_ip=""
    public_ip="$(read_state_key "$state_file" "PUBLIC_IP")"
    check_ipv4 "$public_ip" || die "state file has no valid PUBLIC_IP"
    [ -f "$state_dir/id_ed25519" ] || die "missing client key in $state_dir"
    [ -f "$state_dir/known_hosts" ] || die "missing known_hosts in $state_dir"

    say "verifying candidate digest locally before upload"
    local local_digest=""
    local_digest="$("$HERE/libvirt-kvm-smoke.sh" verify-candidate "$candidate" aarch64 "$sha")" \
        || die "local candidate verification failed"
    [ "$local_digest" = "$expect" ] \
        || die "candidate digest $local_digest does not match expected $expect"

    local -a ssh_opts=(
        -i "$state_dir/id_ed25519"
        -o StrictHostKeyChecking=yes
        -o "UserKnownHostsFile=$state_dir/known_hosts"
        -o IdentitiesOnly=yes
        -o BatchMode=yes
        -o ConnectTimeout=15
        -o ServerAliveInterval=30
        -o ServerAliveCountMax=6
    )

    local remote_work="qeminga-run-${run_id}-${attempt}"
    local remote_out="${remote_work}/out"
    local remote_stage="${remote_work}/stage"

    say "uploading scripts and verified aarch64 candidate to $public_ip"
    local stage_tar=""
    stage_tar="$(
        umask 0077
        mktemp -d "$state_dir/.upload.XXXXXX"
    )"
    mkdir -p "$stage_tar/scripts/ci" "$stage_tar/candidate"
    cp -a "$REPO/scripts/e2e-libvirt.sh" "$stage_tar/scripts/"
    cp -a "$REPO/scripts/ci/libvirt-kvm-smoke.sh" \
        "$REPO/scripts/ci/libvirt-smoke-common.sh" \
        "$REPO/scripts/ci/libvirt-tcg-guest.sh" \
        "$REPO/scripts/ci/libvirt_kvm_sysfs.py" \
        "$stage_tar/scripts/ci/"
    cp -a "$candidate/." "$stage_tar/candidate/"

    # shellcheck disable=SC2029 # remote_work and remote_out are validated numeric run identifiers expanded client-side
    tar -C "$stage_tar" -cf - candidate scripts \
        | ssh "${ssh_opts[@]}" "qeminga-ci@${public_ip}" \
            "umask 0077 && rm -rf -- '$remote_work' && mkdir -p '$remote_work' '$remote_out' && chmod 0700 '$remote_work' '$remote_out' && tar -C '$remote_work' -xf -"
    rm -rf -- "$stage_tar"

    say "running unprivileged qemu:///session aarch64 KVM smoke on $public_ip"
    local smoke_rc=0
    local remote_cmd=""
    remote_cmd="set -euo pipefail
test \"\$(uname -m)\" = 'aarch64'
test \"\$(id -u)\" -ne 0
export QEMINGA_E2E_CONNECT=qemu:///session
rc=0
bash \"\$HOME/${remote_work}/scripts/ci/libvirt-kvm-smoke.sh\" run \\
  --arch aarch64 \\
  --candidate \"\$HOME/${remote_work}/candidate\" \\
  --source-sha '${sha}' \\
  --expect-sha256 '${expect}' \\
  --run-id '${run_id}' \\
  --run-attempt '${attempt}' \\
  --out \"\$HOME/${remote_out}\" || rc=\$?
bash \"\$HOME/${remote_work}/scripts/ci/libvirt-kvm-smoke.sh\" cleanup \\
  --arch aarch64 \\
  --run-id '${run_id}' \\
  --run-attempt '${attempt}' \\
  --out \"\$HOME/${remote_out}\" || true
bash \"\$HOME/${remote_work}/scripts/ci/libvirt-kvm-smoke.sh\" ensure-result \\
  --out \"\$HOME/${remote_out}\" \\
  --arch aarch64 \\
  --source-sha '${sha}' \\
  --run-id '${run_id}' \\
  --run-attempt '${attempt}' \\
  --expect-sha256 '${expect}' || true
bash \"\$HOME/${remote_work}/scripts/ci/libvirt-kvm-smoke.sh\" stage-evidence \\
  --out \"\$HOME/${remote_out}\" \\
  --stage \"\$HOME/${remote_stage}\" \\
  --arch aarch64 \\
  --source-sha '${sha}' \\
  --run-id '${run_id}' \\
  --run-attempt '${attempt}' \\
  --expect-sha256 '${expect}' || true
exit \"\$rc\""
    # shellcheck disable=SC2029 # remote_cmd expands validated hex/numeric arguments client-side while escaping $HOME and $rc for the remote shell
    if ssh "${ssh_opts[@]}" "qeminga-ci@${public_ip}" "$remote_cmd"; then
        smoke_rc=0
    else
        smoke_rc=$?
    fi

    say "retrieving staged evidence from $public_ip into $out_dir"
    local fetch_rc=0
    # shellcheck disable=SC2029 # remote_stage is a validated numeric run identifier expanded client-side while $HOME expands remotely
    if ssh "${ssh_opts[@]}" "qeminga-ci@${public_ip}" \
        "test -d \"\$HOME/${remote_stage}\" && tar -C \"\$HOME/${remote_stage}\" -cf - ." \
        | cmd_extract_evidence --out "$out_dir"; then
        fetch_rc=0
    else
        fetch_rc=$?
        echo "libvirt-kvm-aws-arm64: warning: failed to retrieve remote staged evidence (exit $fetch_rc)" >&2
    fi

    if [ "$smoke_rc" -ne 0 ]; then
        return "$smoke_rc"
    fi
    return "$fetch_rc"
}

# ---- teardown -------------------------------------------------------------

reconcile_instances_for_tokens() {
    local region="$1" client_tokens="$2" max_attempts="$3" sleep_secs="$4"
    local attempt last_ok=0 raw="" line=""
    local -a ids=()
    for attempt in $(seq 1 "$max_attempts"); do
        if raw="$(aws ec2 describe-instances \
            --region "$region" \
            --filters \
                "Name=client-token,Values=$client_tokens" \
                "Name=tag:qeminga-managed,Values=true" \
                "Name=tag:qeminga-workflow,Values=libvirt-kvm-aws-arm64" \
                "Name=instance-state-name,Values=pending,running,stopping,stopped" \
            --query 'Reservations[].Instances[].InstanceId' \
            --output text)"; then
            last_ok=1
            ids=()
            while IFS= read -r line; do
                [ -n "$line" ] && [ "$line" != "None" ] || continue
                [[ "$line" =~ ^i-[0-9a-f]{8,17}$ ]] \
                    || die "unexpected reconciled EC2 instance ID '$line'"
                ids+=("$line")
            done < <(tr '[:space:]' '\n' <<<"$raw")
            if [ "${#ids[@]}" -gt 0 ]; then
                printf '%s\n' "${ids[@]}"
                return 0
            fi
        else
            last_ok=0
            echo "teardown: warning: describe-instances attempt $attempt/$max_attempts failed for client token(s) $client_tokens" >&2
        fi
        if [ "$attempt" -lt "$max_attempts" ] && [ "$sleep_secs" -gt 0 ]; then
            sleep "$sleep_secs"
        fi
    done
    [ "$last_ok" -eq 1 ]
}

reconcile_sg_by_name() {
    local region="$1" vpc_id="$2" sg_name="$3" max_attempts="$4" sleep_secs="$5"
    local attempt last_ok=0 found_sg=""
    for attempt in $(seq 1 "$max_attempts"); do
        if found_sg="$(aws ec2 describe-security-groups \
            --region "$region" \
            --filters \
                "Name=vpc-id,Values=$vpc_id" \
                "Name=group-name,Values=$sg_name" \
                "Name=tag:qeminga-managed,Values=true" \
                "Name=tag:qeminga-workflow,Values=libvirt-kvm-aws-arm64" \
            --query 'SecurityGroups[0].GroupId' \
            --output text)"; then
            last_ok=1
            found_sg="$(printf '%s' "$found_sg" | tr -d '[:space:]')"
            if [ -n "$found_sg" ] && [ "$found_sg" != "None" ]; then
                [[ "$found_sg" =~ ^sg-[0-9a-f]{8,17}$ ]] \
                    || die "unexpected reconciled security group ID '$found_sg'"
                printf '%s\n' "$found_sg"
                return 0
            fi
        else
            last_ok=0
            echo "teardown: warning: describe-security-groups attempt $attempt/$max_attempts failed for $sg_name in $vpc_id" >&2
        fi
        if [ "$attempt" -lt "$max_attempts" ] && [ "$sleep_secs" -gt 0 ]; then
            sleep "$sleep_secs"
        fi
    done
    [ "$last_ok" -eq 1 ]
}

# Confirm a previously observed security group is absent by ID across bounded
# backed-off DescribeSecurityGroups probes.
# Returns: 0 (confirmed absent on every probe), 2 (still present), 1 (API error).
confirm_sg_absent_by_id() {
    local region="$1" sg_id="$2" checks="$3" sleep_secs="$4"
    local attempt found_sg=""
    for attempt in $(seq 1 "$checks"); do
        if [ "$sleep_secs" -gt 0 ]; then
            sleep "$sleep_secs"
        fi
        if ! found_sg="$(aws ec2 describe-security-groups \
            --region "$region" \
            --filters "Name=group-id,Values=$sg_id" \
            --query 'SecurityGroups[0].GroupId' \
            --output text)"; then
            echo "teardown: warning: describe-security-groups absence check $attempt/$checks failed for $sg_id" >&2
            return 1
        fi
        found_sg="$(printf '%s' "$found_sg" | tr -d '[:space:]')"
        if [ -n "$found_sg" ] && [ "$found_sg" != "None" ]; then
            return 2
        fi
    done
    return 0
}

terminate_and_wait_instances() {
    local region="$1"
    shift
    local -a ids=("$@")
    [ "${#ids[@]}" -gt 0 ] || return 0
    say "terminating EC2 Spot instance(s) ${ids[*]} in $region"
    if aws ec2 terminate-instances --region "$region" --instance-ids "${ids[@]}" >/dev/null; then
        say "waiting for ${ids[*]} to terminate"
        if ! aws ec2 wait instance-terminated --region "$region" --instance-ids "${ids[@]}"; then
            echo "teardown: warning: wait instance-terminated failed for ${ids[*]}" >&2
            return 1
        fi
    else
        echo "teardown: error: terminate-instances failed for ${ids[*]}" >&2
        return 1
    fi
}

# Attempt to delete an ephemeral security group once using a pre-created stderr file.
# Returns: 0 (confirmed deleted), 2 (DependencyViolation), 3 (InvalidGroup.NotFound),
#          4 (definitive rejection; group not deleted), 5 (explicit throttle; retryable),
#          1 (ambiguous/5xx/transport error).
attempt_delete_sg() {
    local region="$1" sg_id="$2" sg_err="$3"
    local err_text=""
    # Disable AWS CLI internal retries so a dropped DeleteSecurityGroup reply
    # surfaces directly to the shell state machine instead of being masked by
    # an internal retry returning InvalidGroup.NotFound or a later rejection.
    if AWS_MAX_ATTEMPTS=1 aws ec2 delete-security-group --region "$region" --group-id "$sg_id" 2>"$sg_err"; then
        rm -f "$sg_err"
        return 0
    fi
    err_text="$(cat "$sg_err" 2>/dev/null || true)"
    rm -f "$sg_err"
    case "$err_text" in
        *InvalidGroup.NotFound*)
            return 3
            ;;
        *DependencyViolation*)
            return 2
            ;;
        *RequestLimitExceeded* | *Throttling* | *SlowDown* | *TooManyRequests*)
            echo "teardown: delete-security-group throttled for $sg_id: $err_text" >&2
            return 5
            ;;
        *InternalError* | *InternalFailure* | *ServiceUnavailable* | *Unavailable*)
            echo "teardown: error deleting security group $sg_id: $err_text" >&2
            return 1
            ;;
        *"An error occurred ("*") when calling the DeleteSecurityGroup operation"* | *UnauthorizedOperation* | *AccessDenied* | *AuthFailure* | *InvalidClientTokenId* | *SignatureDoesNotMatch* | *ExpiredToken* | *RequestExpired* | *OptInRequired* | *Blocked* | *DryRunOperation* | *CannotDelete* | *"Unable to locate credentials"* | *"Could not connect to the endpoint URL"*)
            echo "teardown: delete-security-group rejected for $sg_id: $err_text" >&2
            return 4
            ;;
        *)
            echo "teardown: error deleting security group $sg_id: $err_text" >&2
            return 1
            ;;
    esac
}

save_state_kv_nonempty() {
    local state_dir="$1"
    shift
    local -a entries=()
    local kv=""
    for kv in "$@"; do
        if [ -n "${kv#*=}" ]; then
            entries+=("$kv")
        fi
    done
    write_state_env "$state_dir" "${entries[@]}"
}

cmd_teardown() {
    local state_dir="" region_arg=""
    while [ $# -gt 0 ]; do
        case "$1" in
            --state-dir) state_dir="${2:-}"; shift 2 ;;
            --region) region_arg="${2:-}"; shift 2 ;;
            *) die "teardown: unknown option '$1'" ;;
        esac
    done

    check_no_dot_segments --state-dir "$state_dir"
    [ -z "$region_arg" ] || check_region "$region_arg"

    local state_file="$state_dir/state.env"
    if [ ! -f "$state_file" ]; then
        echo "teardown: no AWS resources recorded in $state_dir"
        return 0
    fi

    local region="" vpc_id="" sg_name="" ami_id="" run_id="" run_attempt=""
    local sg_id="" sg_create_state="" sg_observed="" sg_delete_submitted=""
    local client_tokens="" run_state=""
    local instance_id="" instance_type="" subnet_id="" az="" public_ip=""
    region="$(read_state_key "$state_file" "REGION")"
    [ -n "$region" ] || region="$region_arg"
    [ -n "$region" ] && check_region "$region"
    vpc_id="$(read_state_key "$state_file" "VPC_ID")"
    sg_name="$(read_state_key "$state_file" "SG_NAME")"
    ami_id="$(read_state_key "$state_file" "AMI_ID")"
    run_id="$(read_state_key "$state_file" "RUN_ID")"
    run_attempt="$(read_state_key "$state_file" "RUN_ATTEMPT")"
    sg_id="$(read_state_key "$state_file" "SG_ID")"
    sg_create_state="$(read_state_key "$state_file" "SG_CREATE_STATE")"
    sg_observed="$(read_state_key "$state_file" "SG_OBSERVED")"
    sg_delete_submitted="$(read_state_key "$state_file" "SG_DELETE_SUBMITTED")"
    client_tokens="$(read_state_key "$state_file" "CLIENT_TOKENS")"
    run_state="$(read_state_key "$state_file" "RUN_STATE")"
    instance_id="$(read_state_key "$state_file" "INSTANCE_ID")"
    instance_type="$(read_state_key "$state_file" "INSTANCE_TYPE")"
    subnet_id="$(read_state_key "$state_file" "SUBNET_ID")"
    az="$(read_state_key "$state_file" "AZ")"
    public_ip="$(read_state_key "$state_file" "PUBLIC_IP")"

    persist_teardown_state() {
        save_state_kv_nonempty "$state_dir" \
            "REGION=$region" \
            "VPC_ID=$vpc_id" \
            "SG_NAME=$sg_name" \
            "AMI_ID=$ami_id" \
            "RUN_ID=$run_id" \
            "RUN_ATTEMPT=$run_attempt" \
            "SG_ID=$sg_id" \
            "SG_CREATE_STATE=$sg_create_state" \
            "SG_OBSERVED=$sg_observed" \
            "SG_DELETE_SUBMITTED=$sg_delete_submitted" \
            "CLIENT_TOKENS=$client_tokens" \
            "RUN_STATE=$run_state" \
            "INSTANCE_ID=$instance_id" \
            "INSTANCE_TYPE=$instance_type" \
            "SUBNET_ID=$subnet_id" \
            "AZ=$az" \
            "PUBLIC_IP=$public_ip"
    }

    local reconcile_sleep="${QEMINGA_AWS_RECONCILE_SLEEP_SECS:-5}"
    check_number QEMINGA_AWS_RECONCILE_SLEEP_SECS "$reconcile_sleep"

    local rc=0
    local -a instance_ids=()
    if [ "$run_state" != "terminated" ]; then
        if [ -n "$instance_id" ]; then
            [[ "$instance_id" =~ ^i-[0-9a-f]{8,17}$ ]] || die "corrupt INSTANCE_ID in $state_file"
            instance_ids+=("$instance_id")
        elif [ -n "$client_tokens" ]; then
            [ -n "$region" ] || die "cannot reconcile pending client token(s) without REGION"
            check_client_tokens "$client_tokens"
            local inst_attempts=4
            if [ "$run_state" = "rejected" ]; then
                inst_attempts=1
            fi
            say "reconciling any EC2 instance created for pending client token(s) $client_tokens in $region"
            local found_instances="" iid=""
            if found_instances="$(reconcile_instances_for_tokens "$region" "$client_tokens" "$inst_attempts" "$reconcile_sleep")"; then
                while IFS= read -r iid; do
                    if [ -n "$iid" ]; then
                        instance_ids+=("$iid")
                    fi
                done <<<"$found_instances"
                if [ "${#instance_ids[@]}" -gt 0 ]; then
                    if [ "${#instance_ids[@]}" -eq 1 ]; then
                        instance_id="${instance_ids[0]}"
                    fi
                    run_state="created"
                    persist_teardown_state
                fi
            else
                echo "teardown: error: describe-instances failed while reconciling pending client token(s) $client_tokens" >&2
                rc=1
            fi
        fi

        if [ "${#instance_ids[@]}" -gt 0 ]; then
            [ -n "$region" ] || die "cannot terminate EC2 instance(s) without REGION"
            if terminate_and_wait_instances "$region" "${instance_ids[@]}"; then
                run_state="terminated"
                persist_teardown_state
            else
                rc=1
            fi
        fi
    fi

    if [ "$sg_create_state" != "deleted" ] && [ -z "$sg_id" ] && [ -n "$vpc_id" ] && [ -n "$sg_name" ]; then
        [ -n "$region" ] || die "cannot reconcile ephemeral security group without REGION"
        check_vpc_id "$vpc_id"
        check_sg_name "$sg_name"
        local sg_attempts=4
        if [ "$sg_create_state" = "rejected" ]; then
            sg_attempts=1
        fi
        say "reconciling ephemeral security group $sg_name in $vpc_id ($region)"
        local found_sg=""
        if found_sg="$(reconcile_sg_by_name "$region" "$vpc_id" "$sg_name" "$sg_attempts" "$reconcile_sleep")"; then
            if [ -n "$found_sg" ]; then
                sg_id="$found_sg"
                sg_create_state="created"
                sg_observed="1"
                persist_teardown_state
            elif [ "$sg_create_state" != "rejected" ]; then
                echo "teardown: incomplete cleanup: CreateSecurityGroup outcome was unconfirmed and security group '$sg_name' in VPC '$vpc_id' ($region) was not visible after $sg_attempts lookup attempts; verify and delete manually if it propagates" >&2
                rc=1
            fi
        else
            echo "teardown: error: describe-security-groups failed while reconciling $sg_name in $vpc_id" >&2
            rc=1
        fi
    fi

    if [ "$sg_create_state" != "deleted" ] && [ -n "$sg_id" ]; then
        [ -n "$region" ] || die "cannot delete security group $sg_id without REGION"
        [[ "$sg_id" =~ ^sg-[0-9a-f]{8,17}$ ]] || die "corrupt SG_ID in $state_file"
        say "deleting ephemeral security group $sg_id in $region"
        local sleep_secs="${QEMINGA_AWS_SG_DELETE_SLEEP_SECS:-10}"
        check_number QEMINGA_AWS_SG_DELETE_SLEEP_SECS "$sleep_secs"
        local attempt sg_deleted=0 del_rc=0 not_found_count=0 recovered_after_last=0 abs_rc=0
        local prior_delete_submitted=0
        if [ "$sg_delete_submitted" = "1" ]; then
            prior_delete_submitted=1
        fi
        attempt_delete_sg_retrying_throttles() {
            local t_try=0 t_rc=0 sg_err=""
            for t_try in 1 2 3 4; do
                if ! command -v aws >/dev/null 2>&1; then
                    echo "teardown: error: missing tool: aws" >&2
                    return 6
                fi
                if ! sg_err="$(
                    umask 0077
                    mktemp "$state_dir/.sg-del.err.XXXXXX"
                )"; then
                    echo "teardown: error: failed to create temp file before deleting security group $sg_id" >&2
                    return 6
                fi
                if [ "$sg_delete_submitted" != "1" ]; then
                    sg_delete_submitted="1"
                    if ! persist_teardown_state; then
                        sg_delete_submitted=""
                        rm -f "$sg_err"
                        echo "teardown: error: failed to persist state before deleting security group $sg_id" >&2
                        return 6
                    fi
                fi
                if attempt_delete_sg "$region" "$sg_id" "$sg_err"; then
                    return 0
                else
                    t_rc=$?
                fi
                if [ "$t_rc" -ne 5 ]; then
                    return "$t_rc"
                fi
                if [ "$prior_delete_submitted" -eq 0 ]; then
                    sg_delete_submitted=""
                    if ! persist_teardown_state; then
                        echo "teardown: error: failed to persist state after throttled delete of $sg_id" >&2
                        return 6
                    fi
                fi
                if [ "$t_try" -lt 4 ]; then
                    echo "security group $sg_id delete throttled (attempt $t_try/4); retrying with backoff..." >&2
                    [ "$reconcile_sleep" -eq 0 ] || sleep "$((reconcile_sleep * t_try))"
                else
                    echo "teardown: delete-security-group throttled across $t_try attempts for $sg_id" >&2
                fi
            done
            return 5
        }
        for attempt in $(seq 1 12); do
            if attempt_delete_sg_retrying_throttles; then
                sg_deleted=1
                sg_create_state="deleted"
                sg_delete_submitted=""
                persist_teardown_state
                break
            else
                del_rc=$?
            fi
            if [ "$del_rc" -eq 6 ]; then
                break
            fi
            if [ "$del_rc" -eq 3 ]; then
                if [ "$sg_observed" = "1" ] && [ "$prior_delete_submitted" -eq 1 ]; then
                    if confirm_sg_absent_by_id "$region" "$sg_id" 2 "$reconcile_sleep"; then
                        sg_deleted=1
                        sg_create_state="deleted"
                        sg_delete_submitted=""
                        persist_teardown_state
                        break
                    else
                        abs_rc=$?
                    fi
                    if [ "$abs_rc" -eq 2 ]; then
                        not_found_count=0
                        echo "security group $sg_id still present after InvalidGroup.NotFound; retrying deletion..." >&2
                        [ "$reconcile_sleep" -eq 0 ] || sleep "$reconcile_sleep"
                        continue
                    fi
                    echo "teardown: incomplete cleanup: could not confirm absence of previously observed security group '$sg_id' ($region)" >&2
                    break
                fi
                sg_delete_submitted=""
                persist_teardown_state
                not_found_count=$((not_found_count + 1))
                if [ "$not_found_count" -ge 4 ]; then
                    echo "teardown: incomplete cleanup: security group '$sg_id' (${sg_name:-unknown} in $region) returned InvalidGroup.NotFound across $not_found_count delete attempts without confirmed deletion; verify manually in EC2" >&2
                    break
                fi
                echo "security group $sg_id returned InvalidGroup.NotFound (attempt $not_found_count/4); retrying for EC2 propagation..." >&2
                [ "$reconcile_sleep" -eq 0 ] || sleep "$reconcile_sleep"
                continue
            fi
            if [ "$del_rc" -eq 4 ] || [ "$del_rc" -eq 5 ]; then
                if [ "$prior_delete_submitted" -eq 0 ]; then
                    sg_delete_submitted=""
                    persist_teardown_state
                fi
                break
            fi
            if [ "$del_rc" -ne 2 ]; then
                if [ "$sg_observed" = "1" ] && confirm_sg_absent_by_id "$region" "$sg_id" 2 "$reconcile_sleep"; then
                    sg_deleted=1
                    sg_create_state="deleted"
                    sg_delete_submitted=""
                    persist_teardown_state
                fi
                break
            fi
            prior_delete_submitted=0
            sg_observed="1"
            sg_delete_submitted=""
            persist_teardown_state
            not_found_count=0
            echo "security group $sg_id still attached (attempt $attempt/12); retrying..." >&2
            if [ "$run_state" != "terminated" ] && [ -z "$instance_id" ] && [ -n "$client_tokens" ]; then
                check_client_tokens "$client_tokens"
                local refreshed="" riid=""
                local -a refresh_ids=()
                if refreshed="$(reconcile_instances_for_tokens "$region" "$client_tokens" 1 0)"; then
                    while IFS= read -r riid; do
                        if [ -n "$riid" ]; then
                            refresh_ids+=("$riid")
                        fi
                    done <<<"$refreshed"
                    if [ "${#refresh_ids[@]}" -gt 0 ]; then
                        if [ "${#refresh_ids[@]}" -eq 1 ]; then
                            instance_id="${refresh_ids[0]}"
                        fi
                        run_state="created"
                        persist_teardown_state
                        if terminate_and_wait_instances "$region" "${refresh_ids[@]}"; then
                            run_state="terminated"
                            persist_teardown_state
                            if [ "$attempt" -eq 12 ]; then
                                recovered_after_last=1
                            fi
                        else
                            rc=1
                        fi
                        continue
                    fi
                else
                    rc=1
                fi
            fi
            [ "$sleep_secs" -eq 0 ] || sleep "$sleep_secs"
        done
        if [ "$sg_deleted" -ne 1 ] && [ "$recovered_after_last" -eq 1 ]; then
            say "retrying security group $sg_id deletion once after late instance termination"
            if attempt_delete_sg_retrying_throttles; then
                sg_deleted=1
                sg_create_state="deleted"
                sg_delete_submitted=""
                persist_teardown_state
            else
                del_rc=$?
                if [ "$del_rc" -eq 1 ] && [ "$sg_observed" = "1" ] \
                    && confirm_sg_absent_by_id "$region" "$sg_id" 2 "$reconcile_sleep"; then
                    sg_deleted=1
                    sg_create_state="deleted"
                    sg_delete_submitted=""
                    persist_teardown_state
                elif [ "$del_rc" -eq 2 ] || [ "$del_rc" -eq 3 ] || [ "$del_rc" -eq 4 ] || [ "$del_rc" -eq 5 ]; then
                    sg_delete_submitted=""
                    persist_teardown_state
                fi
            fi
        fi
        if [ "$sg_deleted" -ne 1 ]; then
            echo "teardown: failed to delete security group $sg_id" >&2
            rc=1
        fi
    fi

    if [ -z "$instance_id" ] && [ -n "$client_tokens" ] && [ "$run_state" != "terminated" ] && [ "$run_state" != "rejected" ]; then
        echo "teardown: incomplete cleanup: RunInstances outcome was unconfirmed and no instance was visible for client token(s) '$client_tokens' in $region; verify manually in EC2" >&2
        rc=1
    fi

    rm -f "$state_dir/id_ed25519" "$state_dir/id_ed25519.pub" \
        "$state_dir/host_ed25519" "$state_dir/host_ed25519.pub" \
        "$state_dir/user-data.yaml"
    return "$rc"
}

# ---- dispatch -------------------------------------------------------------

usage() { awk 'NR > 1 && /^set -euo/ { exit } NR > 1 { print }' "$0"; }

if [ "${BASH_SOURCE[0]}" = "$0" ]; then
    [ $# -ge 1 ] || { usage; exit 64; }
    sub="$1"; shift
    case "$sub" in
        check-config) cmd_check_config "$@" ;;
        should-run) cmd_should_run "$@" ;;
        render-userdata) cmd_render_userdata "$@" ;;
        launch) cmd_launch "$@" ;;
        run-smoke) cmd_run_smoke "$@" ;;
        extract-evidence) cmd_extract_evidence "$@" ;;
        teardown) cmd_teardown "$@" ;;
        -h | --help) usage ;;
        *) die "unknown subcommand '$sub'" ;;
    esac
fi
