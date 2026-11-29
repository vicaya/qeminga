//! The shipped packaging files match the design (T5.3): systemd unit
//! (§8.4, C-20), udev rule (§8.3, byte-for-byte), sysusers entry (§5.4),
//! and the example configuration (§8.2).
#![forbid(unsafe_code)]
#![allow(clippy::unwrap_used, clippy::expect_used, clippy::panic)]

mod e2e;

use std::collections::BTreeMap;
use std::path::Path;

use qeminga::config::Config;

fn read(rel: &str) -> String {
    let path = Path::new(env!("CARGO_MANIFEST_DIR")).join(rel);
    std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()))
}

/// Parses an INI-style unit into `section -> key -> values` (a key may
/// repeat).
fn parse_unit(text: &str) -> BTreeMap<String, BTreeMap<String, Vec<String>>> {
    let mut out: BTreeMap<String, BTreeMap<String, Vec<String>>> = BTreeMap::new();
    let mut section = String::new();
    for line in text.lines() {
        let line = line.trim();
        if line.is_empty() || line.starts_with('#') || line.starts_with(';') {
            continue;
        }
        if let Some(name) = line.strip_prefix('[').and_then(|l| l.strip_suffix(']')) {
            section = name.to_owned();
            continue;
        }
        let (key, value) = line.split_once('=').expect(line);
        out.entry(section.clone())
            .or_default()
            .entry(key.trim().to_owned())
            .or_default()
            .push(value.trim().to_owned());
    }
    out
}

fn values<'a>(
    unit: &'a BTreeMap<String, BTreeMap<String, Vec<String>>>,
    section: &str,
    key: &str,
) -> Vec<&'a str> {
    unit.get(section)
        .and_then(|s| s.get(key))
        .map(|v| v.iter().flat_map(|x| x.split_whitespace()).collect())
        .unwrap_or_default()
}

/// The fenced block that follows `marker` in docs/design.md.
fn design_block(marker: &str) -> String {
    md::Doc::parse(&read("docs/design.md"))
        .code_block_after(marker)
        .expect(marker)
}

#[test]
fn unit_conflicts_with_and_orders_after_qemu_guest_agent() {
    let unit = parse_unit(&read("packaging/systemd/qeminga.service"));
    assert!(values(&unit, "Unit", "Conflicts").contains(&"qemu-guest-agent.service"));
    assert!(values(&unit, "Unit", "After").contains(&"qemu-guest-agent.service"));
}

#[test]
fn unit_does_not_bind_to_the_virtio_port_device() {
    // A crash while frozen must be recovered whether or not the port is
    // there (OQ-7): the daemon retries the open itself, so the unit must
    // not be held by the device unit.
    let unit = parse_unit(&read("packaging/systemd/qeminga.service"));
    let device = "dev-virtio\\x2dports-org.qemu.guest_agent.0.device";
    assert!(values(&unit, "Unit", "BindsTo").is_empty());
    assert!(values(&unit, "Unit", "Requires").is_empty());
    assert!(!values(&unit, "Unit", "After").contains(&device));
    assert!(values(&unit, "Unit", "Before").contains(&"multi-user.target"));
    assert_eq!(values(&unit, "Service", "Restart"), ["always"]);
}

#[test]
fn unit_provisions_the_state_directory_for_the_service_account() {
    let unit = parse_unit(&read("packaging/systemd/qeminga.service"));
    assert_eq!(values(&unit, "Service", "Restart"), ["always"]);
    assert_eq!(
        values(&unit, "Service", "Type"),
        ["simple"],
        "no pid file (C-16)"
    );
    let exec = values(&unit, "Service", "ExecStart");
    assert_eq!(exec[0], "/usr/bin/qeminga");
    assert!(exec.contains(&"/etc/qeminga/config.toml"));
    // The marker is created and removed after the drop to `qeminga`, so
    // the directory must belong to that account before ExecStart, with
    // full privileges (`+`). RuntimeDirectory= must not be used: with no
    // User= systemd re-applies root ownership before every ExecStart and
    // undoes the hand-over (found by the installed-unit test below).
    let pre = values(&unit, "Service", "ExecStartPre");
    assert_eq!(
        pre,
        [
            "+/usr/bin/mkdir",
            "-p",
            "/run/qeminga",
            "+/usr/bin/chown",
            "qeminga:qeminga",
            "/run/qeminga",
            "+/usr/bin/chmod",
            "0700",
            "/run/qeminga",
        ],
        "{pre:?}"
    );
    for key in [
        "RuntimeDirectory",
        "RuntimeDirectoryMode",
        "RuntimeDirectoryPreserve",
    ] {
        assert!(
            values(&unit, "Service", key).is_empty(),
            "{key} must not be set"
        );
    }
    // The daemon drops privileges itself; systemd must not pre-empt it.
    assert!(values(&unit, "Service", "User").is_empty());
    assert!(values(&unit, "Service", "NoNewPrivileges").is_empty());
    let caps = values(&unit, "Service", "CapabilityBoundingSet");
    for needed in [
        "CAP_SYS_ADMIN",
        "CAP_SYS_BOOT",
        "CAP_DAC_READ_SEARCH",
        "CAP_SETUID",
        "CAP_SETGID",
        "CAP_SETPCAP",
    ] {
        assert!(caps.contains(&needed), "{needed}");
    }
}

#[test]
fn unit_constrains_filesystem_writes_to_marker_directory() {
    // #66: the packaged unit remounts the filesystem hierarchy read-only
    // (ProtectSystem=strict + ProtectHome=read-only, MNT_READONLY — compatible
    // with FIFREEZE on O_RDONLY|O_DIRECTORY handles including separate /home
    // mounts), punches only -/run/qeminga for ordinary file writes (with `-`
    // so ExecStartPre=+ can create an absent directory on cold start), locks
    // /sys and /dev (plus every filesystem already mounted beneath /dev, such
    // as /dev/shm and /dev/mqueue) recursively read-only via
    // BindReadOnlyPaths=/sys /dev while keeping character-device O_RDWR open
    // and reopen working, locks /run, prevents remounting via ~@mount, sets
    // UMask=0077, and deliberately keeps PrivateTmp=no and PrivateDevices
    // unset so real /tmp and /dev/virtio-ports stay reachable.
    let unit = parse_unit(&read("packaging/systemd/qeminga.service"));
    assert_eq!(values(&unit, "Service", "ProtectSystem"), ["strict"]);
    assert_eq!(
        values(&unit, "Service", "ReadWritePaths"),
        ["-/run/qeminga"]
    );
    assert_eq!(values(&unit, "Service", "ProtectKernelTunables"), ["yes"]);
    let bro = values(&unit, "Service", "BindReadOnlyPaths");
    assert!(bro.contains(&"/sys"), "{bro:?}");
    assert!(bro.contains(&"/dev"), "{bro:?}");
    let ro = values(&unit, "Service", "ReadOnlyPaths");
    assert!(ro.contains(&"/run"), "{ro:?}");
    let sc = values(&unit, "Service", "SystemCallFilter");
    assert!(sc.contains(&"~@mount"), "{sc:?}");
    assert_eq!(values(&unit, "Service", "UMask"), ["0077"]);
    assert_eq!(values(&unit, "Service", "PrivateTmp"), ["no"]);
    assert_eq!(values(&unit, "Service", "ProtectHome"), ["read-only"]);
    assert!(
        values(&unit, "Service", "PrivateDevices").is_empty(),
        "PrivateDevices=yes would hide /dev/virtio-ports/org.qemu.guest_agent.0"
    );
}

#[test]
fn packaging_docs_cover_write_confinement_custom_marker_suspend_and_baseline() {
    // #66: inventory writable objects during startup and after drop,
    // residual writable locations, custom state_path drop-in with its
    // trusted-parent requirement, optional suspend_ram
    // ReadWritePaths=/sys/power/state drop-in, and the supported systemd
    // baseline.
    let readme_doc = md::Doc::parse(&read("packaging/README.md"));
    let readme = readme_doc.visible_text();
    let suspend_tmpfiles = read("packaging/tmpfiles.d/qeminga-suspend.conf");
    let design_doc = md::Doc::parse(&read("docs/design.md"));
    let design = design_doc.visible_text();
    for needle in [
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        "ReadWritePaths=-/run/qeminga",
        "ProtectKernelTunables=yes",
        "BindReadOnlyPaths=/sys /dev",
        "ReadOnlyPaths=/run",
        "~@mount",
        "UMask=0077",
        "ReadWritePaths=/sys/power/state",
        "ReadWritePaths=-/run/custom-qeminga",
        "ExecStartPre=",
        "state_path",
        "systemd 245",
        "PrivateTmp=no",
        "PrivateDevices",
    ] {
        assert!(
            readme.contains(needle),
            "packaging/README.md missing {needle:?}"
        );
    }
    let lower_readme = readme.to_ascii_lowercase();
    assert!(
        lower_readme.contains("during privileged startup")
            && lower_readme.contains("after privilege drop")
            && lower_readme.contains("residual writable"),
        "packaging/README.md must inventory startup, post-drop, and residual writable locations"
    );
    assert!(
        lower_readme.contains("system-manager mount namespace")
            && lower_readme.contains("after the service starts"),
        "packaging/README.md must document guest system-manager mount propagation of post-start mounts"
    );
    readme_doc.assert_absent_ci(
        "packaging/README.md",
        &["mounted on the host"],
        "must not call the guest 'the host'",
    );
    readme_doc.assert_absent(
        "packaging/README.md",
        &["ReadOnlyPaths=/run -/dev/shm"],
        "must not retain stale ReadOnlyPaths=/run -/dev/shm directives",
    );
    assert!(
        lower_readme.contains("ancestor")
            && lower_readme.contains("entire lifetime")
            && readme.contains("Marker::open"),
        "packaging/README.md must require lifetime trusted ancestry across ExecStartPre, ReadWritePaths, and Marker::open"
    );
    readme_doc.assert_absent_ci(
        "packaging/README.md",
        &["fchown"],
        "must not suggest a mutable-ancestry workaround",
    );
    assert!(
        suspend_tmpfiles.contains("ReadWritePaths=/sys/power/state")
            && suspend_tmpfiles.contains("BindReadOnlyPaths=/sys"),
        "packaging/tmpfiles.d/qeminga-suspend.conf must note BindReadOnlyPaths=/sys and ReadWritePaths=/sys/power/state"
    );
    for needle in [
        "ProtectSystem=strict",
        "ProtectHome=read-only",
        "ReadWritePaths=-/run/qeminga",
        "ProtectKernelTunables=yes",
        "BindReadOnlyPaths=/sys /dev",
        "ReadOnlyPaths=/run",
        "SystemCallFilter=~@mount",
        "ReadWritePaths=/sys/power/state",
        "systemd 245",
    ] {
        assert!(design.contains(needle), "docs/design.md missing {needle:?}");
    }
    let lower_design = design.to_ascii_lowercase();
    assert!(
        lower_design.contains("ancestor")
            && lower_design.contains("entire lifetime")
            && design.contains("Marker::open"),
        "docs/design.md §8.4 must require lifetime trusted ancestry for custom state_path"
    );
    design_doc.assert_absent_ci(
        "docs/design.md",
        &["before ownership/mode changes"],
        "must not suggest a mutable-ancestry workaround",
    );
}

#[test]
fn tmpfiles_rule_provisions_the_state_directory_at_boot() {
    // C-20: /run is cleared at boot; the directory the dropped daemon
    // creates its marker in must exist and belong to the service account.
    let text = read("packaging/tmpfiles.d/qeminga.conf");
    let rules: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(rules.len(), 1, "{rules:?}");
    assert_eq!(
        rules[0].split_whitespace().collect::<Vec<_>>(),
        ["d", "/run/qeminga", "0700", "qeminga", "qeminga", "-"]
    );
    let readme = md::Doc::parse(&read("packaging/README.md")).visible_text();
    assert!(readme.contains("tmpfiles.d/qeminga.conf"));
}

#[test]
fn timeout_stop_exceeds_the_freeze_cap_plus_margin() {
    let unit = parse_unit(&read("packaging/systemd/qeminga.service"));
    assert_eq!(
        values(&unit, "Service", "KillMode"),
        vec!["control-group"],
        "qeminga.service must keep KillMode=control-group to terminate an uncooperative UID-601 parser without CAP_KILL on UID 600"
    );
    let stop = values(&unit, "Service", "TimeoutStopSec")[0];
    let secs: u64 = stop.strip_suffix('s').unwrap_or(stop).parse().unwrap();
    let config = Config::parse(&read("packaging/config.toml")).unwrap();
    let cap = config.agent.fsfreeze_max_timeout_secs;
    assert!(
        secs >= cap + 30,
        "TimeoutStopSec={secs} must be >= {cap} + 30 (§8.4)"
    );
    assert_eq!(secs, 330);
}

#[test]
fn udev_rule_matches_design_byte_for_byte() {
    let shipped: String = read("packaging/udev/99-qeminga.rules")
        .lines()
        .filter(|l| !l.starts_with('#'))
        .map(|l| format!("{l}\n"))
        .collect();
    let design = design_block("udev rule must be installed");
    assert_eq!(shipped, design);
    assert!(shipped.contains("OWNER=\"qeminga\""));
    assert!(shipped.contains("MODE=\"0600\""));
}

#[test]
fn sysusers_creates_qeminga_600_without_login_shell() {
    let text = read("packaging/sysusers.d/qeminga.conf");
    let users: Vec<&str> = text.lines().filter(|l| l.starts_with("u ")).collect();
    let groups: Vec<&str> = text.lines().filter(|l| l.starts_with("g ")).collect();
    assert_eq!(users.len(), 2, "{users:?}");
    assert_eq!(groups.len(), 2, "{groups:?}");

    for (expected_name, expected_ids, expected_gid) in [
        ("qeminga", "600:600", "600"),
        ("qeminga-parser", "601:601", "601"),
    ] {
        let user = users
            .iter()
            .find(|l| l.split_whitespace().nth(1) == Some(expected_name))
            .unwrap_or_else(|| panic!("missing `u {expected_name}` line in:\n{text}"));
        let fields: Vec<&str> = user.split_whitespace().collect();
        assert_eq!(fields[1], expected_name);
        assert_eq!(fields[2], expected_ids);
        assert!(user.ends_with("/usr/sbin/nologin"), "{user}");

        let group = groups
            .iter()
            .find(|l| l.split_whitespace().nth(1) == Some(expected_name))
            .unwrap_or_else(|| panic!("missing `g {expected_name}` line in:\n{text}"));
        assert_eq!(
            group.split_whitespace().collect::<Vec<_>>(),
            ["g", expected_name, expected_gid]
        );
    }
}

#[test]
fn example_config_equals_the_design_block_and_parses() {
    let shipped = read("packaging/config.toml");
    let design = design_block("qeminga reads a TOML configuration file");
    assert_eq!(
        shipped, design,
        "packaging/config.toml must be the §8.2 block"
    );
    let config = Config::parse(&shipped).unwrap();
    assert_eq!(config, Config::default());
    assert_eq!(shipped, read("tests/fixtures/config/default.toml"));
}

#[test]
fn data_protection_example_parses_and_keeps_only_the_snapshot_authority() {
    // #43 §5: the shipped data-protection configuration is valid, enforced,
    // and grants no reboot, information or trim authority.
    let config =
        qeminga::config::Config::parse(&read("packaging/config-data-protection.toml")).unwrap();
    assert!(config.agent.hardening.is_enforced());
    assert!(config.features.seccomp);
    assert_eq!(
        config.authority(),
        qeminga::config::Authority::data_protection()
    );
    assert!(!config.shutdown_enabled());
    assert!(!config.information_enabled());
    assert!(!config.fstrim_enabled());
    // Everything not about authority equals the default.
    let mut expected = qeminga::config::Config::default();
    expected.features.shutdown = false;
    expected.features.information = false;
    expected.features.fstrim = false;
    assert_eq!(config, expected);
}

#[test]
fn cvm_installation_defaults_to_data_protection_profile_and_documents_single_freezer() {
    // #53 CVM release blockers (AC27): the documented installation ships
    // the data-protection profile as the CVM default (disabling inventory
    // and trim together), warns that guest-fstrim discloses eligible mount
    // paths even when information = false, and states the v1 single-freezer
    // assumption explicitly.
    let readme_doc = md::Doc::parse(&read("packaging/README.md"));
    let install = readme_doc
        .code_block_after("To migrate by hand:")
        .expect("installation section code block");
    let readme = readme_doc.visible_text();
    assert!(
        install.contains("packaging/config-data-protection.toml /etc/qeminga/config.toml"),
        "default install command must install config-data-protection.toml:\n{install}"
    );
    assert!(
        !install.contains("packaging/config.toml /etc/qeminga/config.toml"),
        "default install command must not install the full lifecycle config.toml:\n{install}"
    );
    assert!(
        install.contains("packaging/tmpfiles.d/qeminga.conf")
            && install.contains("systemd-tmpfiles --create"),
        "default install command must provision tmpfiles.d/qeminga.conf:\n{install}"
    );
    assert!(
        readme.contains("fstrim")
            && readme.contains("information = false")
            && readme.contains("mount paths"),
        "packaging/README.md must warn that guest-fstrim discloses mount paths even when information = false"
    );
    let lower = readme.to_ascii_lowercase();
    assert!(
        lower.contains("single freezer") || lower.contains("single-freezer"),
        "packaging/README.md must state the v1 single-freezer assumption for CVMs"
    );
    assert!(
        readme.contains("EBUSY") && readme.contains("independent"),
        "packaging/README.md must explain the independent-freezer / EBUSY / recovery-drain hazard"
    );
    assert!(
        readme.contains("single reply") && readme.contains("fs-N"),
        "packaging/README.md must document that fs-N is valid only within one reply"
    );
    assert!(
        lower.contains("mount-binding") && readme.contains("intended volume"),
        "packaging/README.md must state the v1 mount-binding assumption"
    );
}

#[test]
fn documented_cvm_capabilities_files_and_sockets_match_executable_profile() {
    // #65: operator guidance in docs/design.md (§5.5, §5.9, §12) and
    // packaging/README.md must agree with the shipped executable policy
    // (packaging/systemd/qeminga.service, packaging/config*.toml,
    // src/config.rs, src/kernel/caps.rs, src/seccomp.rs, src/lib.rs).
    use std::collections::BTreeSet;

    let design_doc = md::Doc::parse(&read("docs/design.md"));
    let packaging_doc = md::Doc::parse(&read("packaging/README.md"));
    let readme_doc = md::Doc::parse(&read("README.md"));
    let unit = parse_unit(&read("packaging/systemd/qeminga.service"));

    let dp_cfg = Config::parse(&read("packaging/config-data-protection.toml")).unwrap();
    let gen_cfg = Config::parse(&read("packaging/config.toml")).unwrap();
    let empty_cfg = Config::parse("").unwrap();
    let dp_auth = dp_cfg.authority();
    let gen_auth = gen_cfg.authority();
    let empty_auth = empty_cfg.authority();
    assert_eq!(
        empty_auth, gen_auth,
        "empty TOML defaults must still match the general-VM lifecycle authority"
    );

    let cap_names = |auth: &qeminga::config::Authority| -> BTreeSet<String> {
        qeminga::kernel::caps::final_capability_set(auth)
            .into_iter()
            .map(|c| format!("{c:?}"))
            .collect()
    };
    let dp_caps = cap_names(&dp_auth);
    let gen_caps = cap_names(&gen_auth);
    let dropped_in_dp: BTreeSet<&String> = gen_caps.difference(&dp_caps).collect();
    assert!(
        dropped_in_dp.iter().any(|c| c.as_str() == "CAP_SYS_BOOT"),
        "expected CAP_SYS_BOOT to be dropped in data-protection profile: {dp_caps:?} vs {gen_caps:?}"
    );

    // Extract §5.9 via its h3 heading so assertions target the authority section.
    let s59 = design_doc
        .section(
            3,
            "5.9 Authority Follows the Configuration; Residual Authority",
        )
        .expect("design §5.9");

    // 1. Compare unit filesystem-confinement settings against docs/design.md
    //    §5.9, packaging/README.md (specifically the compromised-parser
    //    "Ordinary file writes" summary, not only the earlier write-confinement
    //    section), and README.md so changing the unit without updating every
    //    doc (or leaving stale unconfined wording) fails.
    let ordinary_writes = packaging_doc
        .list_item("Ordinary file writes:")
        .expect("Ordinary file writes item in packaging/README.md");
    let s59_text = s59.visible_text();
    let design_text = design_doc.visible_text();
    let packaging_text = packaging_doc.visible_text();
    let readme_text = readme_doc.visible_text();

    let single_value_keys = [
        "ProtectSystem",
        "ProtectHome",
        "PrivateTmp",
        "ReadWritePaths",
        "ProtectKernelTunables",
        "ReadOnlyPaths",
        "SystemCallFilter",
        "UMask",
    ];
    let mut unit_directives: Vec<String> = Vec::new();
    for key in single_value_keys {
        let vals = values(&unit, "Service", key);
        assert_eq!(
            vals.len(),
            1,
            "qeminga.service must specify exactly one {key}= value: {vals:?}"
        );
        unit_directives.push(format!("{key}={}", vals[0]));
    }
    let bro_vals = values(&unit, "Service", "BindReadOnlyPaths");
    assert_eq!(
        bro_vals.len(),
        2,
        "qeminga.service BindReadOnlyPaths must list /sys and /dev: {bro_vals:?}"
    );
    unit_directives.push(format!("BindReadOnlyPaths={}", bro_vals.join(" ")));

    for directive in &unit_directives {
        for (name, text) in [
            ("docs/design.md §5.9", s59_text.as_str()),
            (
                "packaging/README.md (*Ordinary file writes:*)",
                ordinary_writes.text(),
            ),
            ("README.md", readme_text.as_str()),
        ] {
            assert!(
                text.contains(directive.as_str()),
                "{name} must match shipped unit directive `{directive}`"
            );
        }
    }
    let stale_unconfined = [
        "ProtectSystem=no",
        "ProtectHome=no",
        "does not yet enforce a read-only filesystem namespace",
        "does not yet confine writes",
        "world-writable directories such as /tmp",
    ];
    s59.assert_absent(
        "docs/design.md §5.9",
        &stale_unconfined,
        "stale unconfined-unit wording",
    );
    ordinary_writes.assert_absent(
        "packaging/README.md (*Ordinary file writes:*)",
        &stale_unconfined,
        "stale unconfined-unit wording",
    );
    readme_doc.assert_absent(
        "README.md",
        &stale_unconfined,
        "stale unconfined-unit wording",
    );
    packaging_doc.assert_absent(
        "packaging/README.md",
        &["ProtectSystem=no", "does not yet confine writes"],
        "stale ProtectSystem=no or unconfined-unit wording",
    );

    // 2. Inspect the §5.9 GFM profile comparison table column-by-column and
    //    compare each profile cell against the corresponding config's derived
    //    authority.
    let table_rows = s59.table_rows();
    let header = table_rows.first().expect("§5.9 profile comparison header");
    assert_eq!(
        header.cells().len(),
        3,
        "expected 3-column table: {}",
        header.text()
    );
    assert!(
        header
            .cell(1)
            .text()
            .contains("config-data-protection.toml")
            && header.cell(2).text().contains("config.toml"),
        "§5.9 table columns must be CVM (col 1) and general-VM (col 2): {}",
        header.text()
    );

    let cap_row = s59
        .table_row("Post-drop UID/GID and capabilities")
        .expect("§5.9 capabilities row");
    assert_eq!(cap_row.cells().len(), 3);
    let (cvm_caps_cell, gen_caps_cell) = (cap_row.cell(1), cap_row.cell(2));
    for set in ["CapEff", "CapPrm", "CapBnd", "CapInh", "CapAmb"] {
        assert!(
            cvm_caps_cell.text().contains(set) && gen_caps_cell.text().contains(set),
            "§5.9 capability cells must name all five sets ({set}): CVM={:?} GEN={:?}",
            cvm_caps_cell.text(),
            gen_caps_cell.text()
        );
    }
    for cap in &dp_caps {
        assert!(
            cvm_caps_cell.has_code(cap),
            "CVM capability cell must include `{cap}`: {}",
            cvm_caps_cell.text()
        );
    }
    for cap in &dropped_in_dp {
        let absent_claim = format!("{cap} absent");
        assert!(
            cvm_caps_cell.has_code(cap) && cvm_caps_cell.text().contains(&absent_claim),
            "CVM capability cell must state `{cap}` is absent: {}",
            cvm_caps_cell.text()
        );
        gen_caps_cell.assert_absent(
            "general-VM capability cell",
            &[absent_claim.as_str()],
            "must not claim dropped CVM capability is absent in general-VM profile",
        );
    }
    for cap in &gen_caps {
        assert!(
            gen_caps_cell.has_code(cap),
            "general-VM capability cell must include `{cap}`: {}",
            gen_caps_cell.text()
        );
    }

    let seccomp_row = s59
        .table_row("Seccomp filter differences")
        .expect("§5.9 seccomp row");
    assert_eq!(seccomp_row.cells().len(), 3);
    assert!(!dp_auth.information && gen_auth.information);
    assert!(
        seccomp_row.cell(1).text().contains("Omits")
            && seccomp_row.cell(1).has_code("socket")
            && seccomp_row.cell(1).text().contains("SOCK_STREAM")
            && seccomp_row.cell(1).text().contains("peerless recvfrom")
            && seccomp_row.cell(1).has_code("recvfrom")
            && seccomp_row.cell(1).text().contains("peerless sendto")
            && seccomp_row.cell(1).has_code("sendto"),
        "CVM seccomp cell must distinguish omitted socket from narrowed socketpair and peerless sendto/recvfrom: {}",
        seccomp_row.cell(1).text()
    );
    assert!(
        seccomp_row.cell(2).text().contains("AF_NETLINK")
            && seccomp_row.cell(2).text().contains("NETLINK_ROUTE")
            && seccomp_row.cell(2).text().contains("addrlen == 12"),
        "general-VM seccomp cell must describe NETLINK_ROUTE and inventory sendto rules: {}",
        seccomp_row.cell(2).text()
    );

    // 3. CVM installation default vs. TOML schema defaults must stay distinct.
    assert!(
        s59_text.contains("CVM installation default vs. TOML schema defaults")
            && s59_text.contains("default to true")
            && packaging_text.contains("Custom CVM configs must disable features explicitly")
            && packaging_text.contains("default to true"),
        "both docs/design.md §5.9 and packaging/README.md must warn that omitted TOML feature keys default to true"
    );

    // 4. Residual authority: no overbroad write/socket claim, explicit enforcing
    //    seccomp prerequisite, and accurate narrowed socket/IPC rules.
    s59.assert_absent(
        "docs/design.md §5.9",
        &[
            "no configuration enables execution, arbitrary file writes, network egress",
            "No allowed protocol command writes guest files",
        ],
        "must not overstate seccomp/unit file-write prevention",
    );
    let stale_socket_wording = [
        "protocol unrestricted",
        "AF_NETLINK family check only",
        "no argument or peer restriction",
        "leaves the netlink protocol",
        "unrestricted socketpair",
    ];
    for (name, slice) in [
        ("docs/design.md §5.9", s59),
        ("packaging/README.md", packaging_doc.as_slice()),
        ("README.md", readme_doc.as_slice()),
    ] {
        slice.assert_absent(
            name,
            &stale_socket_wording,
            "stale unrestricted-netlink or unrestricted-IPC wording",
        );
    }
    let lifecycle = packaging_doc
        .list_item("General-VM / lifecycle profile")
        .expect("General-VM / lifecycle profile item in packaging/README.md");
    assert!(
        lifecycle.text().contains("NETLINK_ROUTE") && lifecycle.text().contains("addrlen == 12"),
        "packaging/README.md General-VM profile item must describe NETLINK_ROUTE and inventory sendto: {}",
        lifecycle.text()
    );
    assert!(
        s59_text.contains("Unix permissions")
            && s59_text.contains("no general-purpose file-write command")
            && s59_text.contains("CAP_DAC_READ_SEARCH")
            && s59_text.contains("host channel")
            && s59_text.contains("unenforced-development-only")
            && s59_text.contains("may be absent or logging-only")
            && s59_text.contains("installed, enforcing seccomp filter")
            && s59_text.contains("NETLINK_ROUTE")
            && s59_text.contains("peerless sendto")
            && s59_text.contains("addrlen == 12"),
        "§5.9 must document permissions, broad reads, enforcing-filter scope, and narrowed socket/IPC rules"
    );

    // 5. Reconcile AC3 and AC25 with the five Linux capability sets and shutdown switch.
    let ac3_row = design_doc
        .table_row_by_key("AC3")
        .expect("missing AC3 row in docs/design.md");
    let ac25_row = design_doc
        .table_row_by_key("AC25")
        .expect("missing AC25 row in docs/design.md");
    let ac3 = ac3_row.text();
    let ac25 = ac25_row.text();
    for set in ["CapEff", "CapPrm", "CapBnd", "CapInh", "CapAmb"] {
        assert!(ac3.contains(set), "AC3 must name {set}: {ac3}");
        assert!(ac25.contains(set), "AC25 must name {set}: {ac25}");
    }
    assert!(
        ac3.contains("[features] shutdown = true") && ac3.contains("shutdown = false"),
        "AC3 must qualify CAP_SYS_BOOT by [features] shutdown: {ac3}"
    );
    ac25_row.assert_absent(
        "AC25",
        &["in every set"],
        "must name the five sets accurately instead of saying 'in every set'",
    );
    assert!(
        ac25.contains("absent from all five sets"),
        "AC25 must name the five sets accurately: {ac25}"
    );

    // 6. Packaging guide, README, and §5.5: build instructions must name debug_assertions,
    //    not attribute a release startup failure to `seccomp-log`, and match #67 socket rules.
    packaging_doc.assert_absent(
        "packaging/README.md",
        &["and seccomp-log would fail the enforced hardening check at startup"],
        "must not attribute a release startup failure to seccomp-log",
    );
    assert!(
        design_text.contains("debug_assertions")
            && packaging_text.contains("debug_assertions")
            && packaging_text.contains("test-fakes")
            && packaging_text.contains("unenforced-development-only")
            && packaging_text.contains("NETLINK_ROUTE")
            && packaging_text.contains("addrlen == 12")
            && packaging_text.contains("peerless")
            && readme_text.contains("NETLINK_ROUTE")
            && readme_text.contains("addrlen == 12")
            && readme_text.contains("peerless"),
        "docs/design.md, packaging/README.md, and README.md must align on debug_assertions, enforcing-filter scope, and #67 narrowed socket/IPC rules"
    );

    // 7. #78, #79, #88: docs/design.md, packaging/README.md, and README.md must
    //    describe the merged two-process split (`qeminga` 600 executor and
    //    `qeminga-parser` 601 parser), distinguish healthy-startup fd 4
    //    inheritance (plus transient readiness pipe fd 5) and clean-drain
    //    same-descriptor reconnect from deferred-open / transport-reset fresh
    //    open via `SCM_RIGHTS` over fd 3, describe `parser_profile` accurately
    //    (linking to `parser_rules` in docs/design.md rather than claiming an
    //    abbreviated list is exhaustive or claiming "zero socket syscalls"),
    //    and preserve completed #79 verification evidence for both `x86_64`
    //    and `aarch64` with the native-suite vs. disposable-guest layer
    //    distinction.
    let stale_split_wording = [
        "the process would still hold",
        "is tracked in #79",
        "until #79 passes",
        "zero filesystem/ioctl/socket syscalls",
        "zero socket syscalls",
        "or a connection is lost",
        "allows only ppoll",
    ];
    for (name, doc, visible) in [
        ("docs/design.md", &design_doc, &design_text),
        ("packaging/README.md", &packaging_doc, &packaging_text),
        ("README.md", &readme_doc, &readme_text),
    ] {
        for needle in [
            "qeminga-parser",
            "601",
            "fd 4",
            "fd 5",
            "same descriptor",
            "fresh open",
            "SCM_RIGHTS",
            "#79",
            "x86_64",
            "aarch64",
            "docs/isolation-design.md",
            "2c48ac3",
        ] {
            assert!(
                visible.contains(needle),
                "{name} must document {needle:?} for the verified production parser/executor split"
            );
        }
        doc.assert_absent_ci(
            name,
            &stale_split_wording,
            "stale or overstated parser/executor split wording",
        );
        // Guard the #79 verification paragraph itself (not just incidental
        // occurrences elsewhere in the file or another paragraph of the same
        // list item) for both architectures, the canonical evidence reference,
        // and the native-suite vs. disposable-guest verification layers.
        let prose_paragraphs = doc.prose_paragraphs();
        let verify_para = prose_paragraphs
            .iter()
            .find(|b| b.text().contains("#79") && b.text().contains("2c48ac3"))
            .unwrap_or_else(|| {
                panic!("{name} must have a #79 verification paragraph citing 2c48ac3")
            })
            .text();
        for needle in ["x86_64", "aarch64", "docs/isolation-design.md", "2c48ac3"] {
            assert!(
                verify_para.contains(needle),
                "{name} #79 verification paragraph must name {needle:?}: {verify_para}"
            );
        }
        assert!(
            verify_para.contains("disposable-guest") && verify_para.contains("installed unit"),
            "{name} #79 verification paragraph must distinguish disposable-guest installed-unit inspection from native suite checks: {verify_para}"
        );
    }

    // Check each document's labeled channel-handoff passage(s) individually
    // (by heading, list label, or table row) so neighboring list items or
    // unrelated paragraphs can neither mask an omission nor false-positive.
    let readme_handoff = readme_doc
        .section(2, "Running")
        .unwrap()
        .paragraph("The daemon starts as root")
        .unwrap();
    check_handoff_passage("README.md", "## Running", readme_handoff.text(), true).unwrap();

    let s59_row = s59
        .table_row("Authority of a compromised parser vs. executor process")
        .unwrap()
        .text();
    check_handoff_passage("docs/design.md", "§5.9 authority table row", &s59_row, true).unwrap();

    let s59_separated = s59
        .list_item("Separated host channel and guest-file reads:")
        .unwrap();
    check_handoff_passage(
        "docs/design.md",
        "§5.9 Separated host channel and guest-file reads",
        s59_separated.text(),
        true,
    )
    .unwrap();

    let s59_status = s59
        .paragraph("Parser-to-executor isolation design and verification status")
        .unwrap();
    check_handoff_passage(
        "docs/design.md",
        "§5.9 isolation verification status",
        s59_status.text(),
        false,
    )
    .unwrap();

    let s83_handoff = design_doc
        .section(3, "8.3 Device Node Permissions")
        .unwrap()
        .paragraph("The daemon's first open attempt")
        .unwrap();
    check_handoff_passage(
        "docs/design.md",
        "§8.3 Device Node Permissions",
        s83_handoff.text(),
        false,
    )
    .unwrap();

    let pkg_udev_row = packaging_doc
        .table_row_by_key("udev/99-qeminga.rules")
        .unwrap()
        .text();
    check_handoff_passage(
        "packaging/README.md",
        "udev/99-qeminga.rules table row",
        &pkg_udev_row,
        false,
    )
    .unwrap();

    let pkg_inventory = packaging_doc
        .section(3, "Writable object inventory (packaged CVM service)")
        .unwrap();
    let pkg_startup = pkg_inventory
        .list_item("ExecStart=/usr/bin/qeminga")
        .unwrap();
    for needle in ["fd 4", "fd 5", "readiness pipe"] {
        assert!(
            pkg_startup.text().contains(needle),
            "packaging/README.md ExecStart startup inventory item must mention {needle:?}: {}",
            pkg_startup.text()
        );
    }
    let pkg_port = pkg_inventory
        .list_item("/dev/virtio-ports/org.qemu.guest_agent.0")
        .unwrap();
    check_handoff_passage(
        "packaging/README.md",
        "writable inventory virtio port item",
        pkg_port.text(),
        false,
    )
    .unwrap();

    let pkg_separated = packaging_doc
        .list_item("Separated host channel and guest-file reads:")
        .unwrap();
    check_handoff_passage(
        "packaging/README.md",
        "Separated host channel and guest-file reads",
        pkg_separated.text(),
        true,
    )
    .unwrap();

    assert!(
        design_text.contains("parser_rules"),
        "docs/design.md must reference `parser_rules` for the full per-architecture parser seccomp allowlist"
    );
    for (name, text) in [
        ("docs/design.md", &design_text),
        ("packaging/README.md", &packaging_text),
    ] {
        assert!(
            text.contains("channel_port_name"),
            "{name} must document \"channel_port_name\" for the production parser/executor split"
        );
    }
}

/// CommonMark + GFM AST query helpers backed by `markdown::to_mdast`.
///
/// Every text accessor renders visible Markdown content (`Text`, `InlineCode`,
/// `Break`, emphasis/strong/links) while ignoring `Node::Html` (HTML comments
/// and raw tags), so doc guards match rendered structure without handwritten
/// fence, list-interruption, pipe-escape, or comment-stripping parsers.
mod md {
    use markdown::{ParseOptions, mdast::Node};

    fn normalize_ws(s: &str) -> String {
        s.split_whitespace().collect::<Vec<_>>().join(" ")
    }

    fn check_absent_text(
        name: &str,
        visible: &str,
        raw: &str,
        phrases: &[&str],
        case_insensitive: bool,
    ) -> Result<(), String> {
        let raw_norm = normalize_ws(raw);
        let raw_plain = normalize_ws(&raw.replace(['`', '*'], ""));
        let (vis_cmp, raw_cmp, plain_cmp) = if case_insensitive {
            (
                visible.to_ascii_lowercase(),
                raw_norm.to_ascii_lowercase(),
                raw_plain.to_ascii_lowercase(),
            )
        } else {
            (visible.to_owned(), raw_norm, raw_plain)
        };
        for &phrase in phrases {
            let needle = if case_insensitive {
                phrase.to_ascii_lowercase()
            } else {
                phrase.to_owned()
            };
            if vis_cmp.contains(&needle) || raw_cmp.contains(&needle) || plain_cmp.contains(&needle)
            {
                return Err(format!("{name} must not retain stale wording {phrase:?}"));
            }
        }
        Ok(())
    }

    pub struct Doc {
        src: String,
        nodes: Vec<Node>,
    }

    #[derive(Clone, Copy)]
    pub struct Slice<'a> {
        src: &'a str,
        span: (usize, usize),
        nodes: &'a [Node],
    }

    pub struct Block {
        text: String,
        raw: String,
        inline_codes: Vec<String>,
    }

    pub struct TableRow {
        cells: Vec<Block>,
        raw: String,
    }

    impl Doc {
        pub fn parse(src: &str) -> Self {
            let Node::Root(root) = markdown::to_mdast(src, &ParseOptions::gfm())
                .expect("GFM markdown parsing never returns an error")
            else {
                unreachable!("to_mdast always returns Node::Root");
            };
            Self {
                src: src.to_owned(),
                nodes: root.children,
            }
        }

        pub fn as_slice(&self) -> Slice<'_> {
            Slice {
                src: &self.src,
                span: (0, self.src.len()),
                nodes: &self.nodes,
            }
        }

        pub fn section(&self, depth: u8, title: &str) -> Result<Slice<'_>, String> {
            self.as_slice().section(depth, title)
        }

        pub fn list_item(&self, prefix: &str) -> Result<Block, String> {
            self.as_slice().list_item(prefix)
        }

        pub fn table_row_by_key(&self, first_cell: &str) -> Result<TableRow, String> {
            self.as_slice().table_row_by_key(first_cell)
        }

        pub fn prose_paragraphs(&self) -> Vec<Block> {
            self.as_slice().prose_paragraphs()
        }

        pub fn code_block_after(&self, marker: &str) -> Result<String, String> {
            self.as_slice().code_block_after(marker)
        }

        pub fn visible_text(&self) -> String {
            self.as_slice().visible_text()
        }

        pub fn has_html_anchor(&self, id: &str) -> bool {
            self.as_slice().has_html_anchor(id)
        }

        pub fn check_absent(
            &self,
            name: &str,
            phrases: &[&str],
            case_insensitive: bool,
        ) -> Result<(), String> {
            self.as_slice()
                .check_absent(name, phrases, case_insensitive)
        }

        pub fn assert_absent(&self, name: &str, phrases: &[&str], reason: &str) {
            self.as_slice().assert_absent(name, phrases, reason);
        }

        pub fn assert_absent_ci(&self, name: &str, phrases: &[&str], reason: &str) {
            self.as_slice().assert_absent_ci(name, phrases, reason);
        }
    }

    impl<'a> Slice<'a> {
        pub fn section(&self, depth: u8, title: &str) -> Result<Slice<'a>, String> {
            let target = normalize_ws(title);
            let matches: Vec<usize> = self
                .nodes
                .iter()
                .enumerate()
                .filter_map(|(idx, node)| match node {
                    Node::Heading(h)
                        if h.depth == depth && inline_visible_text(&h.children) == target =>
                    {
                        Some(idx)
                    }
                    _ => None,
                })
                .collect();
            let start = only_one(matches, &format!("h{depth} heading {target:?}"))?;
            let end = self.nodes[start + 1..]
                .iter()
                .position(|node| matches!(node, Node::Heading(h) if h.depth <= depth))
                .map_or(self.nodes.len(), |off| start + 1 + off);
            let span_start = self.nodes[start]
                .position()
                .map_or(self.span.0, |p| p.end.offset);
            let span_end = self
                .nodes
                .get(end)
                .and_then(Node::position)
                .map_or(self.span.1, |p| p.start.offset);
            Ok(Slice {
                src: self.src,
                span: (span_start, span_end),
                nodes: &self.nodes[start + 1..end],
            })
        }

        pub fn paragraph(&self, prefix: &str) -> Result<Block, String> {
            let norm = normalize_ws(prefix);
            let matches: Vec<Block> = self
                .nodes
                .iter()
                .filter(|n| matches!(n, Node::Paragraph(_)))
                .map(|n| Block::from_node(self.src, n))
                .filter(|b| b.text.starts_with(&norm))
                .collect();
            only_one(matches, &format!("paragraph starting with {norm:?}"))
        }

        pub fn list_item(&self, prefix: &str) -> Result<Block, String> {
            let norm = normalize_ws(prefix);
            let mut items = Vec::new();
            collect_list_items(self.src, self.nodes, &mut items);
            let matches = items
                .into_iter()
                .filter(|b| b.text.starts_with(&norm))
                .collect();
            only_one(matches, &format!("list item starting with {norm:?}"))
        }

        pub fn table_rows(&self) -> Vec<TableRow> {
            self.nodes
                .iter()
                .filter_map(|n| match n {
                    Node::Table(t) => Some(&t.children),
                    _ => None,
                })
                .flatten()
                .filter_map(|r| match r {
                    Node::TableRow(tr) => Some(TableRow {
                        cells: tr
                            .children
                            .iter()
                            .filter(|c| matches!(c, Node::TableCell(_)))
                            .map(|c| Block::from_node(self.src, c))
                            .collect(),
                        raw: node_raw(self.src, r).to_owned(),
                    }),
                    _ => None,
                })
                .collect()
        }

        pub fn table_row(&self, first_cell_prefix: &str) -> Result<TableRow, String> {
            let norm = normalize_ws(first_cell_prefix);
            let matches = self
                .table_rows()
                .into_iter()
                .filter(|r| r.cells.first().is_some_and(|c| c.text.starts_with(&norm)))
                .collect();
            only_one(matches, &format!("table row starting with {norm:?}"))
        }

        pub fn table_row_by_key(&self, first_cell: &str) -> Result<TableRow, String> {
            let norm = normalize_ws(first_cell);
            let matches = self
                .table_rows()
                .into_iter()
                .filter(|r| r.cells.first().is_some_and(|c| c.text == norm))
                .collect();
            only_one(matches, &format!("table row with key {norm:?}"))
        }

        pub fn prose_paragraphs(&self) -> Vec<Block> {
            let mut blocks = Vec::new();
            collect_prose_paragraphs(self.src, self.nodes, &mut blocks);
            blocks
        }

        pub fn code_block_after(&self, marker: &str) -> Result<String, String> {
            let norm = normalize_ws(marker);
            let visible: Vec<&Node> = self
                .nodes
                .iter()
                .filter(|n| !matches!(n, Node::Html(_)))
                .collect();
            let matches = visible
                .windows(2)
                .filter_map(|pair| {
                    if matches!(pair[0], Node::Code(_)) {
                        return None;
                    }
                    let Node::Code(code) = pair[1] else {
                        return None;
                    };
                    let mut text = String::new();
                    collect_block(pair[0], true, false, &mut text, None);
                    normalize_ws(&text)
                        .contains(&norm)
                        .then(|| code_block_body(self.src, code))
                })
                .collect();
            only_one(matches, &format!("code block after {norm:?}"))
        }

        pub fn visible_text(&self) -> String {
            let mut out = String::new();
            for node in self.nodes {
                collect_block(node, true, true, &mut out, None);
            }
            normalize_ws(&out)
        }

        pub fn raw_text(&self) -> &'a str {
            &self.src[self.span.0..self.span.1]
        }

        pub fn links(&self) -> Vec<&'a str> {
            let mut urls = Vec::new();
            collect_links(self.nodes, &mut urls);
            urls
        }

        pub fn has_html_anchor(&self, id: &str) -> bool {
            contains_html_anchor(self.nodes, id)
        }

        pub fn check_absent(
            &self,
            name: &str,
            phrases: &[&str],
            case_insensitive: bool,
        ) -> Result<(), String> {
            check_absent_text(
                name,
                &self.visible_text(),
                self.raw_text(),
                phrases,
                case_insensitive,
            )
        }

        pub fn assert_absent(&self, name: &str, phrases: &[&str], reason: &str) {
            if let Err(err) = self.check_absent(name, phrases, false) {
                panic!("{err} ({reason})");
            }
        }

        pub fn assert_absent_ci(&self, name: &str, phrases: &[&str], reason: &str) {
            if let Err(err) = self.check_absent(name, phrases, true) {
                panic!("{err} ({reason})");
            }
        }
    }

    impl Block {
        fn from_node(src: &str, node: &Node) -> Self {
            let mut out = String::new();
            let mut inline_codes = Vec::new();
            collect_block(node, false, false, &mut out, Some(&mut inline_codes));
            Self {
                text: normalize_ws(&out),
                raw: node_raw(src, node).to_owned(),
                inline_codes,
            }
        }

        pub fn text(&self) -> &str {
            &self.text
        }

        pub fn has_code(&self, code: &str) -> bool {
            self.inline_codes.iter().any(|c| c == code)
        }

        pub fn assert_absent(&self, name: &str, phrases: &[&str], reason: &str) {
            if let Err(err) = check_absent_text(name, &self.text, &self.raw, phrases, false) {
                panic!("{err} ({reason})");
            }
        }
    }

    impl TableRow {
        pub fn cells(&self) -> &[Block] {
            &self.cells
        }

        pub fn cell(&self, idx: usize) -> &Block {
            &self.cells[idx]
        }

        pub fn text(&self) -> String {
            self.cells
                .iter()
                .map(Block::text)
                .collect::<Vec<_>>()
                .join(" | ")
        }

        pub fn assert_absent(&self, name: &str, phrases: &[&str], reason: &str) {
            if let Err(err) = check_absent_text(name, &self.text(), &self.raw, phrases, false) {
                panic!("{err} ({reason})");
            }
        }
    }

    fn node_raw<'a>(src: &'a str, node: &Node) -> &'a str {
        node.position()
            .map_or("", |p| &src[p.start.offset..p.end.offset])
    }

    fn is_closing_fence(line: &str, ch: u8, min_len: usize) -> bool {
        let trimmed = line.trim_start_matches(' ');
        let indent = line.len() - trimmed.len();
        if indent > 3 {
            return false;
        }
        let run = trimmed.bytes().take_while(|&b| b == ch).count();
        run >= min_len && trimmed[run..].trim_matches([' ', '\t', '\r']).is_empty()
    }

    fn code_block_body(src: &str, code: &markdown::mdast::Code) -> String {
        if let Some(pos) = &code.position {
            let raw = &src[pos.start.offset..pos.end.offset];
            let trimmed_open = raw.trim_start_matches(' ');
            let open_indent = raw.len() - trimmed_open.len();
            if open_indent <= 3
                && let Some(&ch) = trimmed_open.as_bytes().first()
                && matches!(ch, b'`' | b'~')
            {
                let fence_len = trimmed_open.bytes().take_while(|&b| b == ch).count();
                if fence_len >= 3
                    && let Some(first_nl) = raw.find('\n')
                {
                    let body_with_close = &raw[first_nl + 1..];
                    let body = match body_with_close.rfind('\n') {
                        Some(last_nl)
                            if is_closing_fence(&body_with_close[last_nl + 1..], ch, fence_len) =>
                        {
                            &body_with_close[..=last_nl]
                        }
                        None if is_closing_fence(body_with_close, ch, fence_len) => "",
                        _ => body_with_close,
                    };
                    if open_indent == 0 {
                        return body.to_owned();
                    }
                    return body
                        .split_inclusive('\n')
                        .map(|line| {
                            let strip = line
                                .bytes()
                                .take(open_indent)
                                .take_while(|&b| b == b' ')
                                .count();
                            &line[strip..]
                        })
                        .collect();
                }
            }
        }
        if code.value.is_empty() {
            String::new()
        } else {
            format!("{}\n", code.value)
        }
    }

    fn only_one<T>(mut items: Vec<T>, desc: &str) -> Result<T, String> {
        if items.len() != 1 {
            return Err(format!("expected exactly 1 {desc}, found {}", items.len()));
        }
        Ok(items.remove(0))
    }

    fn push_sep(out: &mut String) {
        if !out.is_empty() && !out.ends_with(char::is_whitespace) {
            out.push(' ');
        }
    }

    fn inline_visible_text(children: &[Node]) -> String {
        let mut out = String::new();
        for child in children {
            collect_inline(child, &mut out, None);
        }
        normalize_ws(&out)
    }

    fn collect_inline(node: &Node, out: &mut String, mut codes: Option<&mut Vec<String>>) {
        match node {
            Node::Text(x) => out.push_str(&x.value),
            Node::InlineCode(x) => {
                out.push_str(&x.value);
                if let Some(codes) = codes.as_deref_mut() {
                    codes.push(x.value.clone());
                }
            }
            Node::Break(_) => out.push(' '),
            Node::Image(x) => out.push_str(&x.alt),
            Node::Html(_) => {}
            _ => {
                if let Some(children) = node.children() {
                    for c in children {
                        collect_inline(c, out, codes.as_deref_mut());
                    }
                }
            }
        }
    }

    fn collect_block(
        node: &Node,
        include_nested_lists: bool,
        include_code_blocks: bool,
        out: &mut String,
        mut codes: Option<&mut Vec<String>>,
    ) {
        match node {
            Node::Paragraph(_) | Node::Heading(_) | Node::TableCell(_) => {
                push_sep(out);
                if let Some(children) = node.children() {
                    for c in children {
                        collect_inline(c, out, codes.as_deref_mut());
                    }
                }
            }
            Node::Code(x) if include_code_blocks => {
                push_sep(out);
                out.push_str(&x.value);
            }
            Node::Code(_) | Node::Html(_) => {}
            Node::List(_) if !include_nested_lists => {}
            _ => {
                if let Some(children) = node.children() {
                    for c in children {
                        collect_block(
                            c,
                            include_nested_lists,
                            include_code_blocks,
                            out,
                            codes.as_deref_mut(),
                        );
                    }
                }
            }
        }
    }

    fn collect_list_items(src: &str, nodes: &[Node], out: &mut Vec<Block>) {
        for node in nodes {
            if let Node::List(list) = node {
                for item in &list.children {
                    if let Node::ListItem(li) = item {
                        out.push(Block::from_node(src, item));
                        collect_list_items(src, &li.children, out);
                    }
                }
            }
        }
    }

    fn collect_prose_paragraphs(src: &str, nodes: &[Node], out: &mut Vec<Block>) {
        for node in nodes {
            match node {
                Node::Paragraph(_) => out.push(Block::from_node(src, node)),
                Node::List(list) => {
                    for item in &list.children {
                        if let Node::ListItem(li) = item {
                            collect_prose_paragraphs(src, &li.children, out);
                        }
                    }
                }
                _ => {}
            }
        }
    }

    fn collect_links<'a>(nodes: &'a [Node], out: &mut Vec<&'a str>) {
        for node in nodes {
            if let Node::Link(link) = node {
                out.push(link.url.as_str());
            }
            if let Some(children) = node.children() {
                collect_links(children, out);
            }
        }
    }

    fn strip_html_comments(mut raw: &str) -> String {
        let mut out = String::new();
        while let Some(start) = raw.find("<!--") {
            out.push_str(&raw[..start]);
            match raw[start + 4..].find("-->") {
                Some(end) => raw = &raw[start + 4 + end + 3..],
                None => return out,
            }
        }
        out.push_str(raw);
        out
    }

    fn contains_html_anchor(nodes: &[Node], id: &str) -> bool {
        let open_tag = format!("<a id=\"{id}\">");
        let full_tag = format!("<a id=\"{id}\"></a>");
        for (idx, node) in nodes.iter().enumerate() {
            if let Node::Html(open) = node
                && open.value.trim() == open_tag
                && nodes[idx + 1..]
                    .iter()
                    .any(|n| matches!(n, Node::Html(close) if close.value.trim() == "</a>"))
            {
                return true;
            }
        }
        nodes.iter().any(|node| match node {
            Node::Html(h) => strip_html_comments(&h.value).contains(&full_tag),
            _ => node
                .children()
                .is_some_and(|children| contains_html_anchor(children, id)),
        })
    }
}

fn check_handoff_passage(
    doc_name: &str,
    passage_name: &str,
    passage: &str,
    require_readiness_pipe: bool,
) -> Result<(), String> {
    for needle in ["fd 4", "same descriptor", "fresh open", "SCM_RIGHTS"] {
        if !passage.contains(needle) {
            return Err(format!(
                "{doc_name} ({passage_name}) must document {needle:?}: {passage}"
            ));
        }
    }
    if require_readiness_pipe {
        for needle in ["fd 5", "readiness pipe"] {
            if !passage.contains(needle) {
                return Err(format!(
                    "{doc_name} ({passage_name}) must document {needle:?}: {passage}"
                ));
            }
        }
    }
    Ok(())
}

#[test]
fn handoff_doc_guard_limits_checks_to_labeled_passages() {
    // 1. Adjacent list items without blank lines (matching packaging/README.md):
    //    putting "same descriptor" or "fresh open" in a neighboring list item
    //    must not satisfy the handoff item, and an unrelated paragraph talking
    //    about a fresh open of an ordinary file must not false-positive.
    let valid_list_doc = "\
- **Two-process parser/executor authority (both profiles):**
  - *Separated host channel and guest-file reads:* At startup the parser
    inherits fd 4 plus a transient readiness pipe on fd 5; clean disconnect
    drains and resumes on the same descriptor, while a deferred open or
    transport-reset fresh open uses SCM_RIGHTS over IPC_FD (3).
  - *Ordinary file writes:* The parser has no filesystem syscalls.

Unrelated note: a fresh open of an ordinary file checks permissions.
";
    let sep = md::Doc::parse(valid_list_doc)
        .list_item("Separated host channel and guest-file reads:")
        .expect("labeled handoff list item must be extracted");
    assert!(
        !sep.text().contains("Ordinary file writes"),
        "list-item extraction must stop before the next sibling bullet: {}",
        sep.text()
    );
    check_handoff_passage("fixture.md", "separated", sep.text(), true)
        .expect("valid handoff list item with unrelated fresh-open note must pass");

    let leaked_to_neighbor = "\
- **Two-process parser/executor authority (both profiles):**
  - *Separated host channel and guest-file reads:* At startup the parser
    inherits fd 4 plus a transient readiness pipe on fd 5; a deferred open or
    transport-reset fresh open uses SCM_RIGHTS over IPC_FD (3).
  - *Ordinary file writes:* Reuses the same descriptor for the marker dir.
";
    let sep_leaked = md::Doc::parse(leaked_to_neighbor)
        .list_item("Separated host channel and guest-file reads:")
        .expect("labeled handoff list item must still be extracted");
    assert!(
        check_handoff_passage("fixture.md", "separated", sep_leaked.text(), true).is_err(),
        "putting \"same descriptor\" in the neighboring list item must not satisfy the handoff check"
    );

    let missing_fresh_in_item = "\
- **Two-process parser/executor authority (both profiles):**
  - *Separated host channel and guest-file reads:* Inherits fd 4 and readiness
    pipe fd 5; resumes on the same descriptor or uses SCM_RIGHTS.
  - *Ordinary file writes:* Performs a fresh open of the marker file.
";
    let sep_no_fresh = md::Doc::parse(missing_fresh_in_item)
        .list_item("Separated host channel and guest-file reads:")
        .expect("labeled handoff list item must be extracted");
    assert!(
        check_handoff_passage("fixture.md", "separated", sep_no_fresh.text(), true).is_err(),
        "putting \"fresh open\" in the neighboring list item must not satisfy the handoff check"
    );

    let missing_fd5 = "\
- **Two-process parser/executor authority (both profiles):**
  - *Separated host channel and guest-file reads:* Inherits fd 4; clean
    disconnect resumes on the same descriptor, while a fresh open uses
    SCM_RIGHTS.
";
    let sep_no_fd5 = md::Doc::parse(missing_fd5)
        .list_item("Separated host channel and guest-file reads:")
        .expect("labeled handoff list item must be extracted");
    assert!(
        check_handoff_passage("fixture.md", "separated", sep_no_fd5.text(), true).is_err(),
        "dropping fd 5 / readiness pipe must fail when readiness pipe is required"
    );
    assert!(
        check_handoff_passage("fixture.md", "separated", sep_no_fd5.text(), false).is_ok(),
        "readiness pipe is optional when require_readiness_pipe is false"
    );

    // 2. Table row extraction isolates one row from adjacent rows.
    let table_doc = "\
| File | Purpose |
|---|---|
| `udev/99-qeminga.rules` | Inherits fd 4, resumes on the same descriptor, or passes a fresh open via SCM_RIGHTS. |
| `other.conf` | Unrelated row. |
";
    let row = md::Doc::parse(table_doc)
        .table_row_by_key("udev/99-qeminga.rules")
        .expect("udev row must be extracted")
        .text();
    check_handoff_passage("fixture.md", "udev row", &row, false)
        .expect("valid table row must pass");

    let table_leaked = "\
| File | Purpose |
|---|---|
| `udev/99-qeminga.rules` | Inherits fd 4 or passes a fresh open via SCM_RIGHTS. |
| `other.conf` | Mentions same descriptor in a neighboring row. |
";
    let row_leaked = md::Doc::parse(table_leaked)
        .table_row_by_key("udev/99-qeminga.rules")
        .expect("udev row must be extracted")
        .text();
    assert!(
        check_handoff_passage("fixture.md", "udev row", &row_leaked, false).is_err(),
        "putting \"same descriptor\" in a neighboring table row must not satisfy the udev row check"
    );

    // 3. Heading + wrapped prose paragraph ignores line wrapping and stops at
    //    the paragraph boundary (ignoring fences and following paragraphs).
    let running_handoff = |src: &str| {
        md::Doc::parse(src)
            .section(2, "Running")
            .expect("## Running section must be extracted")
            .paragraph("The daemon starts as root")
            .expect("Running handoff paragraph must be extracted")
    };
    let section_doc = "\
## Running

```sh
# fake comment inside fence
The daemon starts as root (fenced decoy)
```

The daemon starts as root and passes fd 4 plus
the readiness pipe fd 5; clean disconnect resumes on
the same descriptor, while a deferred or transport-reset
fresh open uses SCM_RIGHTS.

## Other

A fresh open of an ordinary file checks permissions.
";
    let para = running_handoff(section_doc);
    check_handoff_passage("fixture.md", "## Running", para.text(), true)
        .expect("wrapped paragraph must pass regardless of line breaks");

    let section_rewrapped = section_doc.replace(
        "resumes on\nthe same descriptor",
        "resumes on the\nsame descriptor",
    );
    let para2 = running_handoff(&section_rewrapped);
    check_handoff_passage("fixture.md", "## Running", para2.text(), true)
        .expect("rewrapping words across lines must not break the guard");

    // Soft wrap inside the selector prefix itself must still match the
    // normalized paragraph (and list item).
    let wrapped_in_prefix =
        section_doc.replace("The daemon starts as root", "The daemon starts\nas root");
    let para_prefix_wrap = running_handoff(&wrapped_in_prefix);
    check_handoff_passage("fixture.md", "## Running", para_prefix_wrap.text(), true)
        .expect("paragraph with soft-wrapped selector prefix must pass");

    let wrapped_list_label = valid_list_doc.replace(
        "- *Separated host channel and guest-file reads:*",
        "- *Separated host channel\n    and guest-file reads:*",
    );
    let sep_wrapped_label = md::Doc::parse(&wrapped_list_label)
        .list_item("Separated host channel and guest-file reads:")
        .expect("soft wrap inside list-item label must still match");
    check_handoff_passage("fixture.md", "separated", sep_wrapped_label.text(), true)
        .expect("list item with soft-wrapped label must pass");

    let section_leaked = "\
## Running

The daemon starts as root and passes fd 4 plus the readiness pipe fd 5; a
deferred or transport-reset fresh open uses SCM_RIGHTS.

Follow-up paragraph mentioning same descriptor.
";
    let para3 = running_handoff(section_leaked);
    assert!(
        check_handoff_passage("fixture.md", "## Running", para3.text(), true).is_err(),
        "putting \"same descriptor\" in a following paragraph must not satisfy the handoff paragraph"
    );

    // Adjacent blockquote without a blank line is a separate GFM block and
    // must not supply a missing requirement.
    let adjacent_blockquote = "\
## Running

The daemon starts as root and passes fd 4 plus the readiness pipe fd 5; a
deferred or transport-reset fresh open uses SCM_RIGHTS.
> Clean reconnect resumes on the same descriptor.
";
    let para_bq = running_handoff(adjacent_blockquote);
    assert!(
        check_handoff_passage("fixture.md", "## Running", para_bq.text(), true).is_err(),
        "putting \"same descriptor\" in an adjacent blockquote must not satisfy the handoff paragraph"
    );

    // Adjacent `1)` ordered list item without a blank line is a separate GFM
    // block and must not supply a missing requirement.
    let adjacent_paren_list = "\
## Running

The daemon starts as root and passes fd 4 plus the readiness pipe fd 5; a
deferred or transport-reset fresh open uses SCM_RIGHTS.
1) Clean reconnect resumes on the same descriptor.
";
    let para_ol = running_handoff(adjacent_paren_list);
    assert!(
        check_handoff_passage("fixture.md", "## Running", para_ol.text(), true).is_err(),
        "putting \"same descriptor\" in an adjacent 1) ordered list item must not satisfy the handoff paragraph"
    );

    // Per CommonMark §5.2, a wrapped non-1 numeral (e.g. `600)`) does NOT
    // interrupt an open paragraph.
    let wrapped_numeral = "\
## Running

The daemon starts as root and splits into a privileged executor (UID/GID
600) and parser; fd 4 and readiness pipe fd 5 are inherited, clean reconnect
resumes on the same descriptor, and a fresh open uses SCM_RIGHTS.
";
    let para_num = running_handoff(wrapped_numeral);
    check_handoff_passage("fixture.md", "## Running", para_num.text(), true)
        .expect("wrapped non-1 numeral (600)) must remain part of the paragraph");

    // 4. HTML comments (`<!-- ... -->`) are invisible in rendered Markdown and
    //    must not satisfy the check — whether inline, multi-line, unclosed
    //    CommonMark Type 2 block, or in a table cell — while standalone comment
    //    blocks still separate adjacent paragraphs and literal backtick code
    //    spans stay visible.
    let commented_out_clause = "\
## Running

The daemon starts as root and passes fd 4 plus the readiness pipe fd 5;
<!-- when a host controller disconnects and drains cleanly, the parser resumes
on the same descriptor; --> a deferred or transport-reset fresh open uses
SCM_RIGHTS.
";
    let para_comment = running_handoff(commented_out_clause);
    assert!(
        check_handoff_passage("fixture.md", "## Running", para_comment.text(), true).is_err(),
        "commented-out clean-reconnect clause must not satisfy the handoff check: {}",
        para_comment.text()
    );

    // Per CommonMark §4.6 (HTML block condition 2), a line-start `<!--`
    // without a closing `-->` is an HTML comment block extending to EOF.
    let unclosed_comment = "\
## Running

The daemon starts as root and passes fd 4 plus the readiness pipe fd 5; a
deferred or transport-reset fresh open uses SCM_RIGHTS.
<!-- resumes on the
same descriptor
";
    let para_unclosed = running_handoff(unclosed_comment);
    assert!(
        check_handoff_passage("fixture.md", "## Running", para_unclosed.text(), true).is_err(),
        "unclosed HTML comment block must not satisfy the handoff check: {}",
        para_unclosed.text()
    );

    let comment_between_paras = "\
## Running

The daemon starts as root and passes fd 4 plus the readiness pipe fd 5; a
deferred or transport-reset fresh open uses SCM_RIGHTS.
<!-- separator comment -->
Following paragraph mentioning same descriptor.
";
    let para_sep = running_handoff(comment_between_paras);
    assert!(
        check_handoff_passage("fixture.md", "## Running", para_sep.text(), true).is_err(),
        "standalone HTML comment block must keep following paragraph separate: {}",
        para_sep.text()
    );

    let commented_table_row = "\
| File | Purpose |
|---|---|
| `udev/99-qeminga.rules` | Inherits fd 4 <!-- resumes on the same descriptor --> or passes a fresh open via SCM_RIGHTS. |
";
    let row_commented = md::Doc::parse(commented_table_row)
        .table_row_by_key("udev/99-qeminga.rules")
        .unwrap()
        .text();
    assert!(
        check_handoff_passage("fixture.md", "udev row", &row_commented, false).is_err(),
        "HTML comment inside a table row must not satisfy the handoff check: {row_commented}"
    );

    let inline_commented_clause = "\
## Running

The daemon starts as root and passes fd 4 plus the readiness pipe fd 5; <!-- when
a host controller disconnects cleanly, it resumes on the same descriptor; --> a
deferred or transport-reset fresh open uses SCM_RIGHTS.
";
    let para_inline = running_handoff(inline_commented_clause);
    let err_inline = check_handoff_passage("fixture.md", "## Running", para_inline.text(), true)
        .expect_err("mid-line multi-line HTML comment must hide the commented clause");
    assert!(
        err_inline.contains("same descriptor"),
        "expected missing \"same descriptor\" error, got: {err_inline}"
    );

    let code_span_comment_syntax = "\
## Running

The daemon starts as root (ignoring `<!--` and `<!-- literal -->` tokens) and
passes fd 4 plus the readiness pipe fd 5; clean disconnect resumes on the same
descriptor, while a deferred or transport-reset fresh open uses SCM_RIGHTS.
";
    let para_code = running_handoff(code_span_comment_syntax);
    check_handoff_passage("fixture.md", "## Running", para_code.text(), true)
        .expect("backtick code span containing comment syntax must remain visible");

    // A multiline inline code span wrapping after `<!--` must not be mistaken
    // for an unclosed HTML comment that hides subsequent text.
    let wrapped_code_span = "\
## Running

Note mentioning `<!--
marker` before the handoff paragraph.

The daemon starts as root and passes fd 4 plus the readiness pipe fd 5; clean
disconnect resumes on the same descriptor, while a deferred or transport-reset
fresh open uses SCM_RIGHTS.

Trailing claim: zero filesystem/ioctl/socket syscalls.
";
    let doc_wrapped = md::Doc::parse(wrapped_code_span);
    let visible_wrapped = doc_wrapped.visible_text();
    assert!(
        visible_wrapped.contains("zero filesystem/ioctl/socket syscalls"),
        "wrapped multiline code span containing `<!--` must not hide trailing text: {visible_wrapped}"
    );
    let para_wrapped_code = running_handoff(wrapped_code_span);
    check_handoff_passage("fixture.md", "## Running", para_wrapped_code.text(), true)
        .expect("handoff paragraph after a wrapped multiline code span must remain visible");
}

#[test]
fn markdown_ast_helpers_handle_sections_tables_code_blocks_and_links() {
    let sample = "\
## Intro

See [anchor target](#target-id).

<!-- ## Fake Heading -->

```md
## Table Section
```

<a id=\"target-id\"></a>
<!-- <a id=\"commented-id\"></a> -->

<div>
<!-- <a id=\"block-commented-id\"></a> -->
</div>

## Table Section

Run this command:

<!-- intervening comment before fenced block -->

```sh
echo hello
```

| Key | CVM | General |
|---|---|---|
| AC3 | Keeps `socketpair(AF_UNIX, SOCK_STREAM \\| SOCK_NONBLOCK, 0)` and omits `socket`. | Adds `AF_NETLINK`. |
| AC30 | Unrelated row. | Other. |

- **Parent item:**
  - *Child item:* Uses `fd 4` and <!-- hidden `secret` --> `fd 5`.
  - *Sibling item:* Mentions `secret` outside child.
";
    let doc = md::Doc::parse(sample);

    // Sections ignore HTML-commented and fenced headings.
    let intro = doc.section(2, "Intro").expect("Intro section");
    assert_eq!(intro.links(), vec!["#target-id"]);
    assert!(doc.has_html_anchor("target-id"));
    assert!(
        !doc.has_html_anchor("commented-id") && !doc.has_html_anchor("block-commented-id"),
        "commented-out HTML anchors must not satisfy has_html_anchor"
    );
    assert!(
        doc.section(2, "Fake Heading").is_err(),
        "commented-out heading must not create a section"
    );

    let sec = doc.section(2, "Table Section").expect("Table Section");
    assert_eq!(
        sec.code_block_after("Run this command:").unwrap(),
        "echo hello\n"
    );

    // Exact table-row key lookup must not collide AC3 with AC30, and GFM
    // escaped pipes (`\\|`) stay inside one cell.
    let ac3 = sec.table_row_by_key("AC3").expect("exact AC3 row");
    assert_eq!(ac3.cells().len(), 3);
    assert!(ac3.cell(1).text().contains("SOCK_STREAM | SOCK_NONBLOCK"));
    assert!(ac3.cell(1).has_code("socket"));
    assert!(!ac3.cell(1).has_code("socketpair"));

    // Nested list items stay isolated from their parent and siblings, and HTML
    // comments hide both prose and inline code spans inside them.
    let parent = sec.list_item("Parent item:").expect("parent item");
    assert!(!parent.text().contains("Child item"));
    let child = sec.list_item("Child item:").expect("child item");
    assert!(child.has_code("fd 4") && child.has_code("fd 5"));
    assert!(!child.text().contains("secret") && !child.has_code("secret"));
    assert!(!child.text().contains("Sibling item"));

    // Prose paragraphs keep parent, child, and sibling items separate.
    let prose = sec.prose_paragraphs();
    assert!(
        prose.iter().any(|b| {
            b.text().starts_with("Child item:") && !b.text().contains("Sibling item:")
        })
    );
}

#[test]
fn markdown_ast_regressions_raw_html_list_paragraphs_and_trailing_blank_lines() {
    // 1. Byte-for-byte fenced code blocks must preserve trailing and leading
    //    blank lines (including empty vs. single-blank-line blocks).
    let fenced_cases = "\
Trailing blank:

```toml
key = 1

```

Leading blank:

```toml

key = 1
```

Empty block:

```
```

Single blank line:

```

```
";
    let fenced_doc = md::Doc::parse(fenced_cases);
    assert_eq!(
        fenced_doc.code_block_after("Trailing blank:").unwrap(),
        "key = 1\n\n",
        "an extra blank line before the closing fence must not be dropped"
    );
    assert_eq!(
        fenced_doc.code_block_after("Leading blank:").unwrap(),
        "\nkey = 1\n",
        "an extra blank line after the opening fence must not be dropped"
    );
    assert_eq!(
        fenced_doc.code_block_after("Empty block:").unwrap(),
        "",
        "empty fenced block must remain empty"
    );
    assert_eq!(
        fenced_doc.code_block_after("Single blank line:").unwrap(),
        "\n",
        "single-blank-line fenced block must preserve its newline"
    );

    // 2. Multi-paragraph list items must yield each paragraph separately so
    //    the #79 verification check cannot borrow disposable-guest installed-
    //    unit evidence from a separate indented paragraph in the same item.
    let multi_para_item = "\
- *Separated host channel and guest-file reads:* In **#79** (`2c48ac3`), both
  native privileged CI jobs (`x86_64` and `aarch64`) passed
  `docs/isolation-design.md` §6.

  A separate indented paragraph describing disposable-guest installed unit
  checks for another procedure.
";
    let list_doc = md::Doc::parse(multi_para_item);
    let paras = list_doc.prose_paragraphs();
    let verify_para = paras
        .iter()
        .find(|p| p.text().contains("#79") && p.text().contains("2c48ac3"))
        .expect("#79 paragraph must be found");
    assert!(
        !verify_para.text().contains("disposable-guest")
            && !verify_para.text().contains("installed unit"),
        "a separate indented paragraph inside the same list item must not merge into the #79 paragraph: {}",
        verify_para.text()
    );

    // 3. Shared negative assertions check both rendered AST text and
    //    normalized raw source, catching visible claims inside raw HTML blocks
    //    as well as stale directives/phrases inside HTML comments at document,
    //    section, and block scope.
    let html_block_doc = md::Doc::parse(
        "\
## Security

<div>
The CVM profile permits an unrestricted socketpair.
</div>
",
    );
    assert!(
        html_block_doc
            .check_absent("fixture.md", &["unrestricted socketpair"], false)
            .is_err(),
        "visible text inside a raw HTML <div> block must be caught by negative assertions"
    );
    assert!(
        html_block_doc
            .section(2, "Security")
            .unwrap()
            .check_absent("fixture.md §Security", &["unrestricted socketpair"], false)
            .is_err(),
        "section-scoped negative assertions must also catch raw HTML <div> blocks"
    );

    let commented_stale_doc = md::Doc::parse(
        "\
## Confinement

<!-- ProtectSystem=no -->
<!-- allows only `ppoll` -->
",
    );
    assert!(
        commented_stale_doc
            .check_absent("fixture.md", &["ProtectSystem=no"], false)
            .is_err(),
        "HTML-commented ProtectSystem=no must be caught by negative assertions"
    );
    assert!(
        commented_stale_doc
            .section(2, "Confinement")
            .unwrap()
            .check_absent("fixture.md §Confinement", &["allows only ppoll"], true)
            .is_err(),
        "HTML-commented formatted stale phrase must be caught without duplicating phrase lists"
    );

    let clean_doc = md::Doc::parse("## Confinement\n\nUses `ProtectSystem=strict`.\n");
    clean_doc
        .check_absent(
            "fixture.md",
            &["ProtectSystem=no", "unrestricted socketpair"],
            false,
        )
        .expect("clean document must pass negative assertions");
}

#[test]
fn cvm_docs_record_freeze_count_confidentiality_and_guest_allowlist() {
    // #63: design.md and packaging/README.md distinguish host controller
    // provisioning from guest-enforced `freeze_allowed_mountpoints` policy.
    let readme = md::Doc::parse(&read("packaging/README.md")).visible_text();
    let design = md::Doc::parse(&read("docs/design.md")).visible_text();
    let dp_cfg = read("packaging/config-data-protection.toml");
    assert!(
        readme.contains("freeze_allowed_mountpoints")
            && readme
                .to_ascii_lowercase()
                .contains("controller provisioning")
            && readme.contains("guest-independent count 0"),
        "packaging/README.md must document freeze_allowed_mountpoints and the count confidentiality boundary"
    );
    assert!(
        design.contains("Confidentiality of freeze counts")
            && design.contains("freeze_allowed_mountpoints")
            && design.contains("guest-independent"),
        "docs/design.md must document the CVM freeze-count confidentiality decision"
    );
    assert!(
        dp_cfg.contains("freeze_allowed_mountpoints"),
        "packaging/config-data-protection.toml must document the optional freeze_allowed_mountpoints key"
    );
}

#[test]
fn cooperative_freeze_ownership_preconditions_and_default_sole_freezer_are_documented() {
    // OQ-11 (#69): cooperative multi-freezer mode is opt-in via
    // `freeze_ownership_dir` with explicit deployment preconditions, while
    // omitting it retains the documented sole-freezer restriction.
    let readme_doc = md::Doc::parse(&read("packaging/README.md"));
    let readme = readme_doc.visible_text();
    let design = md::Doc::parse(&read("docs/design.md")).visible_text();
    for needle in [
        "freeze_ownership_dir",
        "03770",
        "sticky bit",
        "setgid bit",
        "fstatfs(2)",
        "SupplementaryGroups=",
        "UMask=0027",
        "ReadWritePaths=-/run/qeminga-freeze-owners",
        "O_CREAT | O_EXCL | O_NOFOLLOW",
        "explicit prerequisite",
        "ambiguous",
        "sole-freezer",
    ] {
        assert!(
            readme.contains(needle),
            "packaging/README.md missing cooperative ownership requirement {needle:?}"
        );
    }
    readme_doc.assert_absent(
        "packaging/README.md",
        &["(when unit write confinement is active)"],
        "must not treat unit write confinement as optional after #66",
    );
    // #82: the writable-object inventory must qualify `/run/qeminga` as the
    // default writable ordinary-file directory on pre-start mounts and link to
    // the opt-in cooperative ownership drop-in recipe without duplicating it.
    let inventory_sec = readme_doc
        .section(3, "Writable object inventory (packaged CVM service)")
        .expect("writable-object inventory heading");
    let inventory = inventory_sec.visible_text();
    let inventory_lower = inventory.to_ascii_lowercase();
    assert!(
        inventory_lower.contains("by default")
            && inventory.contains("freeze_ownership_dir")
            && inventory_sec
                .links()
                .contains(&"#cooperative-freeze-ownership")
            && inventory_lower.contains("drop-in"),
        "writable-object inventory must qualify /run/qeminga as default and link directly to #cooperative-freeze-ownership:\n{inventory}"
    );
    assert!(
        readme_doc.has_html_anchor("cooperative-freeze-ownership"),
        "packaging/README.md must define the #cooperative-freeze-ownership anchor target"
    );
    for needle in [
        "freeze_ownership_dir",
        "03770",
        "TMPFS_MAGIC",
        "UMask=0027",
        "O_NONBLOCK",
        "OwnedByOther",
        "AlreadyOwnedBySelf",
        "explicit prerequisite",
        "ambiguous",
        "sole-freezer",
    ] {
        assert!(
            design.contains(needle),
            "docs/design.md missing cooperative ownership specification {needle:?}"
        );
    }
}

#[test]
fn tmpfiles_rule_hands_sys_power_state_to_the_service_account() {
    // OQ-6: after the drop the daemon cannot write the 0644 root:root
    // file; the (optional) rule gives group qeminga write access.
    let text = read("packaging/tmpfiles.d/qeminga-suspend.conf");
    let rules: Vec<&str> = text
        .lines()
        .map(str::trim)
        .filter(|l| !l.is_empty() && !l.starts_with('#'))
        .collect();
    assert_eq!(rules.len(), 1, "{rules:?}");
    assert_eq!(
        rules[0].split_whitespace().collect::<Vec<_>>(),
        ["z", "/sys/power/state", "0664", "root", "qeminga", "-"]
    );
    assert!(
        text.contains("suspend_ram = true"),
        "the header says when to install it"
    );
    let readme = md::Doc::parse(&read("packaging/README.md")).visible_text();
    assert!(readme.contains("tmpfiles.d/qeminga-suspend.conf"));
}

#[test]
fn systemd_analyze_verify_accepts_the_unit_when_available() {
    // `systemd-analyze verify` needs the ExecStart binary to exist; CI
    // installs it. Locally, run only when both are present.
    if !Path::new("/usr/bin/qeminga").exists() {
        eprintln!("skipped: /usr/bin/qeminga not installed");
        return;
    }
    let output = match std::process::Command::new("systemd-analyze")
        .args(["verify", "--man=no"])
        .arg(Path::new(env!("CARGO_MANIFEST_DIR")).join("packaging/systemd/qeminga.service"))
        .output()
    {
        Ok(o) => o,
        Err(_) => {
            eprintln!("skipped: systemd-analyze not available");
            return;
        }
    };
    assert!(
        output.status.success(),
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
}

/// The files the privileged unit test installs, removed on drop (the
/// service stopped first) whatever happened.
struct InstalledUnit {
    backup: Option<std::path::PathBuf>,
}

impl InstalledUnit {
    const UNIT: &'static str = "/run/systemd/system/qeminga.service";
    const DROPIN_DIR: &'static str = "/run/systemd/system/qeminga.service.d";
    const CONFIG: &'static str = "/etc/qeminga/config.toml";
    const BIN: &'static str = "/usr/bin/qeminga";
}

impl Drop for InstalledUnit {
    fn drop(&mut self) {
        // A daemon that never thawed defers SIGTERM (C-21) and the unit's
        // TimeoutStopSec is 330 s: kill first, then stop, so a failed run
        // does not hold the job.
        let _ = std::process::Command::new("systemctl")
            .args(["kill", "--signal=SIGKILL", "qeminga.service"])
            .status();
        let _ = std::process::Command::new("systemctl")
            .args(["stop", "qeminga.service"])
            .status();
        let _ = std::fs::remove_file(Self::UNIT);
        let _ = std::fs::remove_dir_all(Self::DROPIN_DIR);
        let _ = std::fs::remove_file(Self::CONFIG);
        let _ = std::fs::remove_file("/run/qeminga/frozen");
        match &self.backup {
            Some(backup) => {
                let _ = std::fs::rename(backup, Self::BIN);
            }
            None => {
                let _ = std::fs::remove_file(Self::BIN);
            }
        }
        let _ = std::process::Command::new("systemctl")
            .args(["daemon-reload"])
            .status();
    }
}

fn sh(program: &str, args: &[&str]) -> (bool, String) {
    let output = std::process::Command::new(program)
        .args(args)
        .output()
        .unwrap_or_else(|e| panic!("{program}: {e}"));
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

/// `Some(guard)` once the shipped unit, the built binary, the service
/// account and a config with `channel_path` are installed for the
/// duration; `None` when there is no systemd to install into (and CI did
/// not insist). The unit gets a drop-in for the fake kernel (test-fakes
/// builds: no real ioctl; a build without the feature ignores the
/// variable and drains with real FITHAWs, which answer EINVAL on an
/// unfrozen host) and a short stop timeout.
fn install_unit(channel_path: &str) -> Option<InstalledUnit> {
    install_unit_with(channel_path, false)
}

/// As [`install_unit`]; with `production` the shipped defaults apply
/// (enforced hardening, the real kernel, no drop-in environment), which
/// is the profile a distributed artifact runs under, and the binary
/// installed is the distributed artifact itself when
/// `QEMINGA_RELEASE_BINARY` names it (CI's enforced privileged run builds
/// `--release --features seccomp` and points here), else this test build.
/// The development installs (`production == false`) always use the test
/// build: their fake-kernel drop-in needs `test-fakes`, which a release
/// cannot carry.
fn install_unit_with(channel_path: &str, production: bool) -> Option<InstalledUnit> {
    assert!(nix::unistd::geteuid().is_root(), "run as root");
    // A container without systemd cannot run this; CI's privileged job
    // sets QEMINGA_REQUIRE_SYSTEMD so the check can never pass vacuously.
    if !Path::new("/run/systemd/system").is_dir() {
        assert!(
            std::env::var_os("QEMINGA_REQUIRE_SYSTEMD").is_none(),
            "systemd is not the running service manager"
        );
        eprintln!("skipped: systemd is not the running service manager");
        return None;
    }
    let repo = Path::new(env!("CARGO_MANIFEST_DIR"));
    let backup = Path::new(InstalledUnit::BIN)
        .exists()
        .then(|| std::path::PathBuf::from("/usr/bin/qeminga.qeminga-test-backup"));
    if let Some(backup) = &backup {
        std::fs::rename(InstalledUnit::BIN, backup).unwrap();
    }
    let installed = InstalledUnit { backup };
    let test_build = std::path::PathBuf::from(env!("CARGO_BIN_EXE_qeminga"));
    let binary = match std::env::var_os("QEMINGA_RELEASE_BINARY") {
        Some(release) if production => std::path::PathBuf::from(release),
        _ => test_build,
    };
    eprintln!("installing {} as {}", binary.display(), InstalledUnit::BIN);
    std::fs::copy(&binary, InstalledUnit::BIN)
        .unwrap_or_else(|e| panic!("copy {}: {e}", binary.display()));
    std::fs::set_permissions(
        InstalledUnit::BIN,
        <std::fs::Permissions as std::os::unix::fs::PermissionsExt>::from_mode(0o755),
    )
    .unwrap();
    let (ok, text) = sh(
        "systemd-sysusers",
        &[repo
            .join("packaging/sysusers.d/qeminga.conf")
            .to_str()
            .unwrap()],
    );
    assert!(ok, "{text}");
    std::fs::create_dir_all("/etc/qeminga").unwrap();
    let hardening = if production {
        ""
    } else {
        "hardening = \"unenforced-development-only\"\n"
    };
    let transport = if channel_path.starts_with("/dev/virtio-ports/") {
        ""
    } else {
        "channel_transport = \"pty-test-only\"\n"
    };
    std::fs::write(
        InstalledUnit::CONFIG,
        format!(
            "[agent]\nchannel_path = \"{channel_path}\"\n{transport}fsfreeze_idle_timeout_secs = 1\n{hardening}"
        ),
    )
    .unwrap();
    std::fs::copy(
        repo.join("packaging/systemd/qeminga.service"),
        InstalledUnit::UNIT,
    )
    .unwrap();
    std::fs::create_dir_all(InstalledUnit::DROPIN_DIR).unwrap();
    let dropin = if production {
        "[Service]\nTimeoutStopSec=15s\n"
    } else {
        "[Service]\nEnvironment=QEMINGA_TEST_FAKE_KERNEL=1\nTimeoutStopSec=15s\n"
    };
    std::fs::write(
        Path::new(InstalledUnit::DROPIN_DIR).join("50-test.conf"),
        dropin,
    )
    .unwrap();
    let (ok, text) = sh("systemctl", &["daemon-reload"]);
    assert!(ok, "{text}");
    let (_, fragment) = sh(
        "systemctl",
        &["show", "-p", "FragmentPath", "--value", "qeminga.service"],
    );
    assert_eq!(
        fragment.trim(),
        InstalledUnit::UNIT,
        "another qeminga.service shadows the test copy"
    );
    let _ = sh("systemctl", &["reset-failed", "qeminga.service"]);
    Some(installed)
}

/// A pty whose slave is the daemon's channel; requests go in and replies
/// come out through the master.
struct PtyChannel {
    master: std::fs::File,
    slave_path: String,
}

impl PtyChannel {
    fn open() -> Self {
        use nix::fcntl::OFlag;
        let master =
            nix::pty::posix_openpt(OFlag::O_RDWR | OFlag::O_NOCTTY | OFlag::O_CLOEXEC).unwrap();
        nix::pty::grantpt(&master).unwrap();
        nix::pty::unlockpt(&master).unwrap();
        let slave_path = nix::pty::ptsname_r(&master).unwrap();
        let mut termios = nix::sys::termios::tcgetattr(&master).unwrap();
        nix::sys::termios::cfmakeraw(&mut termios);
        nix::sys::termios::tcsetattr(&master, nix::sys::termios::SetArg::TCSANOW, &termios)
            .unwrap();
        PtyChannel {
            master: std::fs::File::from(std::os::fd::OwnedFd::from(master)),
            slave_path,
        }
    }

    fn open_for_qeminga() -> Self {
        let pty = Self::open();
        let (ok, text) = sh("chown", &["600:600", &pty.slave_path]);
        assert!(ok, "chown {}: {text}", pty.slave_path);
        let (ok, text) = sh("chmod", &["0600", &pty.slave_path]);
        assert!(ok, "chmod {}: {text}", pty.slave_path);
        pty
    }

    /// Sends one request line and returns the reply line, or panics after
    /// ten seconds.
    fn request(&mut self, json: &str) -> String {
        self.request_in_phase("request", json)
    }

    /// Sends one request line in a named test `phase` and returns the reply
    /// line, reporting phase, request, poll flags, transport errno, partial
    /// bytes, and the unit journal on any failure.
    fn request_in_phase(&mut self, phase: &str, json: &str) -> String {
        use std::io::{Read, Write};
        use std::os::fd::AsFd;
        let dump_journal = || -> String {
            let (_, journal) = sh(
                "journalctl",
                &["-u", "qeminga.service", "-b", "--no-pager", "-n", "40"],
            );
            journal
        };
        if let Err(err) = self
            .master
            .write_all(json.as_bytes())
            .and_then(|()| self.master.write_all(b"\n"))
        {
            panic!(
                "PTY write failed in phase {phase:?} on {} for {json}: {err}\njournal:\n{}",
                self.slave_path,
                dump_journal()
            );
        }
        let mut line = Vec::new();
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(10);
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                panic!(
                    "PTY timeout in phase {phase:?} on {} for {json}; partial={:?}\njournal:\n{}",
                    self.slave_path,
                    String::from_utf8_lossy(&line),
                    dump_journal()
                );
            }
            let mut fds = [nix::poll::PollFd::new(
                self.master.as_fd(),
                nix::poll::PollFlags::POLLIN,
            )];
            let ready =
                match nix::poll::poll(&mut fds, nix::poll::PollTimeout::try_from(left).unwrap()) {
                    Ok(n) => n,
                    Err(nix::errno::Errno::EINTR) => continue,
                    Err(err) => panic!(
                        "PTY poll failed in phase {phase:?} on {} for {json}: {err}\njournal:\n{}",
                        self.slave_path,
                        dump_journal()
                    ),
                };
            if ready == 0 {
                continue;
            }
            let revents = fds[0].revents().unwrap_or(nix::poll::PollFlags::empty());
            let mut byte = [0u8; 1];
            match self.master.read(&mut byte) {
                Ok(0) => panic!(
                    "PTY EOF in phase {phase:?} on {} for {json} (revents={revents:?}); partial={:?}\njournal:\n{}",
                    self.slave_path,
                    String::from_utf8_lossy(&line),
                    dump_journal()
                ),
                Ok(_) => {
                    if byte[0] == b'\n' {
                        return String::from_utf8(line).unwrap();
                    }
                    line.push(byte[0]);
                }
                Err(err) => panic!(
                    "PTY read error in phase {phase:?} on {} for {json} (revents={revents:?}): {err}; partial={:?}\njournal:\n{}",
                    self.slave_path,
                    String::from_utf8_lossy(&line),
                    dump_journal()
                ),
            }
        }
    }
}

/// Removes a test file or symlink on drop.
struct PathGuard(std::path::PathBuf);

impl Drop for PathGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_file(&self.0);
    }
}

/// Removes a unique test-owned directory tree on drop.
struct DirGuard(std::path::PathBuf);

impl Drop for DirGuard {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.0);
    }
}

/// Atomically points symlink `link` at `target`.
fn repoint_symlink(link: &Path, target: &str) {
    let tmp = link.with_extension("next");
    let _ = std::fs::remove_file(&tmp);
    std::os::unix::fs::symlink(target, &tmp).unwrap();
    std::fs::rename(&tmp, link).unwrap();
}

/// Returns `(mnt_id, vfs_opts, mount_point)` for the mount actually serving
/// `target` inside `pid`'s mount namespace by opening `target` inside that
/// namespace, reading `mnt_id:` from `/proc/self/fdinfo/3`, and looking up the
/// exact row in `/proc/self/mountinfo`.
fn effective_mount_in_ns(pid: &str, target: &str) -> (u64, String, String) {
    let ns_arg = format!("--mount=/proc/{pid}/ns/mnt");
    let output = std::process::Command::new("nsenter")
        .env("LC_ALL", "C")
        .args([
            &ns_arg,
            "--",
            "/bin/sh",
            "-c",
            concat!(
                "exec 3<\"$1\" || exit 1; ",
                "id=\"$(awk '$1 == \"mnt_id:\" { print $2; exit }' /proc/self/fdinfo/3)\"; ",
                "[ -n \"$id\" ] || exit 1; ",
                "awk -v id=\"$id\" '$1 == id { print $1, $6, $5; found = 1; exit } END { exit(found ? 0 : 1) }' /proc/self/mountinfo",
            ),
            "_",
            target,
        ])
        .output()
        .unwrap();
    let stdout = String::from_utf8_lossy(&output.stdout).trim().to_owned();
    let stderr = String::from_utf8_lossy(&output.stderr).trim().to_owned();
    assert!(
        output.status.success(),
        "effective_mount_in_ns({pid}, {target}) failed: stdout={stdout:?} stderr={stderr:?}"
    );
    let mut parts = stdout.splitn(3, ' ');
    let mnt_id: u64 = parts
        .next()
        .unwrap_or_else(|| panic!("missing mnt_id in {stdout:?}"))
        .parse()
        .unwrap();
    let vfs_opts = parts
        .next()
        .unwrap_or_else(|| panic!("missing vfs_opts in {stdout:?}"))
        .to_owned();
    let mount_point = parts
        .next()
        .unwrap_or_else(|| panic!("missing mount_point in {stdout:?}"))
        .to_owned();
    (mnt_id, vfs_opts, mount_point)
}

fn vfs_opts_has(opts: &str, flag: &str) -> bool {
    opts.split(',').any(|opt| opt == flag)
}

/// Runs `script` with argument `arg` as UID/GID 600 inside `pid`'s mount
/// namespace.
fn run_as_qeminga_in_ns(pid: &str, script: &str, arg: &str) -> (bool, String) {
    let ns_arg = format!("--mount=/proc/{pid}/ns/mnt");
    let output = std::process::Command::new("nsenter")
        .env("LC_ALL", "C")
        .args([
            &ns_arg,
            "--",
            "setpriv",
            "--reuid",
            "600",
            "--regid",
            "600",
            "--clear-groups",
            "--",
            "/bin/sh",
            "-c",
            script,
            "_",
            arg,
        ])
        .output()
        .unwrap();
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text)
}

/// Creates a unique test-owned directory under `parent`, sets UID/GID 600 and
/// mode `0700` on its open directory descriptor, creates `"probe"` and
/// `"unlink-outside"` exclusively with `O_CREAT|O_EXCL|O_NOFOLLOW` and
/// descriptor-based `fchown`/`fchmod`, confirms UID 600 can genuinely write and
/// unlink outside confinement, then asserts both fail with `EROFS` inside
/// `pid`'s mount namespace and leaves only this run's directory to drop.
fn assert_ro_dir_confinement(pid: &str, parent: &Path) {
    use nix::fcntl::{OFlag, open, openat};
    use nix::sys::stat::{Mode, fchmod};
    use nix::unistd::{Gid, Uid, fchown, write};

    let dir = tempfile::Builder::new()
        .prefix("qeminga-confinement-")
        .tempdir_in(parent)
        .unwrap_or_else(|e| panic!("tempdir in {}: {e}", parent.display()));
    let uid = Some(Uid::from_raw(600));
    let gid = Some(Gid::from_raw(600));
    let dfd = open(
        dir.path(),
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    fchown(&dfd, uid, gid).unwrap();
    fchmod(&dfd, Mode::from_bits_truncate(0o700)).unwrap();

    for name in ["probe", "unlink-outside"] {
        let fd = openat(
            &dfd,
            name,
            OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
            Mode::from_bits_truncate(0o600),
        )
        .unwrap();
        fchown(&fd, uid, gid).unwrap();
        fchmod(&fd, Mode::from_bits_truncate(0o600)).unwrap();
        let written = write(&fd, b"intact\n").unwrap();
        assert_eq!(written, b"intact\n".len());
    }

    let probe = dir.path().join("probe");
    let unlink_outside = dir.path().join("unlink-outside");

    // Outside confinement, UID 600 must genuinely be able to write and unlink.
    let (ok, text) = sh(
        "setpriv",
        &[
            "--reuid",
            "600",
            "--regid",
            "600",
            "--clear-groups",
            "--",
            "/bin/sh",
            "-c",
            "printf 'intact\\n' > \"$1\"",
            "_",
            probe.to_str().unwrap(),
        ],
    );
    assert!(
        ok,
        "uid 600 must be able to write {} outside unit: {text}",
        probe.display()
    );
    let (ok, text) = sh(
        "setpriv",
        &[
            "--reuid",
            "600",
            "--regid",
            "600",
            "--clear-groups",
            "--",
            "/bin/rm",
            "--",
            unlink_outside.to_str().unwrap(),
        ],
    );
    assert!(
        ok,
        "uid 600 must be able to unlink {} outside unit: {text}",
        unlink_outside.display()
    );
    assert!(!unlink_outside.exists());

    // Inside the service mount namespace, both write and unlink must fail EROFS.
    let (ok, text) = run_as_qeminga_in_ns(
        pid,
        "printf 'tampered\\n' > \"$1\"",
        probe.to_str().unwrap(),
    );
    assert!(
        !ok && text.contains("Read-only file system"),
        "write under {} must fail with EROFS: ok={ok} text={text}",
        parent.display()
    );
    let (ok, text) = run_as_qeminga_in_ns(pid, "/bin/rm -- \"$1\"", probe.to_str().unwrap());
    assert!(
        !ok && text.contains("Read-only file system"),
        "unlink under {} must fail with EROFS: ok={ok} text={text}",
        parent.display()
    );
    assert_eq!(
        std::fs::read_to_string(&probe).unwrap(),
        "intact\n",
        "probe file under {} must remain untouched",
        parent.display()
    );
}

/// Verifies #66 write confinement inside `qeminga.service`'s mount namespace:
/// unique UID-600-owned directories under `/var/tmp`, `/home`, `/run`, `/dev`,
/// and `/dev/shm` allow write+unlink outside confinement but fail both with
/// `EROFS` inside it; the effective mounts serving `/`, `/sys`,
/// `/sys/power/state` (when present), `/run`, `/home`, `/dev`, and `/dev/shm`
/// are `ro`; and `/run/qeminga` stays writable to UID 600.
fn assert_unit_write_confinement(pid: &str) {
    assert_ro_dir_confinement(pid, Path::new("/var/tmp"));
    assert_ro_dir_confinement(pid, Path::new("/home"));
    assert_ro_dir_confinement(pid, Path::new("/run"));
    assert_ro_dir_confinement(pid, Path::new("/dev"));
    assert_ro_dir_confinement(pid, Path::new("/dev/shm"));

    let mut ro_targets = vec!["/", "/sys", "/run", "/home", "/dev", "/dev/shm"];
    if Path::new("/sys/power/state").exists() {
        ro_targets.push("/sys/power/state");
    }
    for target in ro_targets {
        let (mnt_id, vfs_opts, mp) = effective_mount_in_ns(pid, target);
        assert!(
            vfs_opts_has(&vfs_opts, "ro"),
            "effective mount for {target} must be ro (mnt_id={mnt_id} opts={vfs_opts:?} mp={mp:?})"
        );
    }

    let (ok, text) = run_as_qeminga_in_ns(
        pid,
        "p=\"$(mktemp \"$1/confinement-probe.XXXXXX\")\" && printf 'ok\\n' > \"$p\" && /bin/rm -- \"$p\"",
        "/run/qeminga",
    );
    assert!(
        ok,
        "/run/qeminga must remain writable to uid 600 in service mount namespace: {text}"
    );
}

/// Creates `name` inside `dir` owned by UID/GID 600 mode `0600` exclusively
/// through open directory and file descriptors.
fn create_qeminga_file(dir: &Path, name: &str) {
    use nix::fcntl::{OFlag, open, openat};
    use nix::sys::stat::{Mode, fchmod};
    use nix::unistd::{Gid, Uid, fchown};

    let dfd = open(
        dir,
        OFlag::O_RDONLY | OFlag::O_DIRECTORY | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::empty(),
    )
    .unwrap();
    let fd = openat(
        &dfd,
        name,
        OFlag::O_WRONLY | OFlag::O_CREAT | OFlag::O_EXCL | OFlag::O_NOFOLLOW | OFlag::O_CLOEXEC,
        Mode::from_bits_truncate(0o600),
    )
    .unwrap();
    fchown(&fd, Some(Uid::from_raw(600)), Some(Gid::from_raw(600))).unwrap();
    fchmod(&fd, Mode::from_bits_truncate(0o600)).unwrap();
}

/// The installed unit, not just the binary, freezes and thaws: the
/// daemon started by systemd, dropped to `qeminga`, must be able to
/// create its marker in /run/qeminga and remove it again. (With
/// RuntimeDirectory= it could not: systemd re-applied root ownership
/// before ExecStart and every freeze failed on the marker.) Also removes
/// `/run/qeminga` before starting so `ExecStartPre=+` creating it ahead
/// of `ReadWritePaths=-/run/qeminga` is exercised (#66), and confirms an
/// existing marker is preserved across restarts. The channel is a pty
/// the test holds the master of.
#[test]
#[ignore = "needs root and a running systemd (installs the shipped unit for the duration)"]
fn privileged_installed_unit_freezes_and_thaws_over_a_pty() {
    use std::os::unix::fs::MetadataExt;
    let mut pty = PtyChannel::open();
    let Some(installed) = install_unit(&pty.slave_path) else {
        return;
    };
    let _ = std::fs::remove_dir_all("/run/qeminga");
    let (ok, text) = sh("systemctl", &["start", "qeminga.service"]);
    assert!(ok, "systemctl start from absent /run/qeminga: {text}");
    let reply = pty.request(r#"{"execute":"guest-ping"}"#);
    assert_eq!(reply, r#"{"return":{}}"#);
    let reply = pty.request(r#"{"execute":"guest-fsfreeze-freeze"}"#);
    assert!(
        reply.starts_with(r#"{"return":"#),
        "freeze under the unit: {reply}"
    );
    let marker = std::fs::metadata("/run/qeminga/frozen")
        .unwrap_or_else(|e| panic!("marker not created by the dropped daemon: {e}"));
    assert_eq!(marker.uid(), 600, "created by the service account");
    assert_eq!(
        marker.mode() & 0o777,
        0o600,
        "marker mode 0600 (UMask=0077)"
    );
    let dir = std::fs::metadata("/run/qeminga").unwrap();
    assert_eq!(
        (dir.uid(), dir.mode() & 0o777),
        (600, 0o700),
        "owned by the service account"
    );
    assert_eq!(
        pty.request(r#"{"execute":"guest-fsfreeze-status"}"#),
        r#"{"return":"frozen"}"#
    );
    let reply = pty.request(r#"{"execute":"guest-fsfreeze-thaw"}"#);
    assert!(
        reply.starts_with(r#"{"return":"#),
        "thaw under the unit: {reply}"
    );
    assert!(
        !Path::new("/run/qeminga/frozen").exists(),
        "marker removed by the dropped daemon"
    );
    // Restarting with a pre-existing marker must preserve it across ExecStartPre=+
    // so the restarted daemon enters recovery mode and drains/removes it.
    let (ok, text) = sh("systemctl", &["stop", "qeminga.service"]);
    assert!(ok, "systemctl stop: {text}");
    let (_, since_raw) = sh("date", &["-u", "+%Y-%m-%d %H:%M:%S UTC"]);
    let since = since_raw.trim();
    create_qeminga_file(Path::new("/run/qeminga"), "frozen");
    let (ok, text) = sh("systemctl", &["start", "qeminga.service"]);
    assert!(ok, "systemctl start with existing marker: {text}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while Path::new("/run/qeminga/frozen").exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let (_, log) = sh(
        "journalctl",
        &[
            "-u",
            "qeminga.service",
            "--no-pager",
            "-o",
            "cat",
            "--since",
            since,
        ],
    );
    assert!(
        !Path::new("/run/qeminga/frozen").exists(),
        "restarted unit must preserve and recover a pre-existing marker:\n{log}"
    );
    assert!(
        log.contains("\"recovery\":true"),
        "restarted unit must enter recovery mode from preserved marker:\n{log}"
    );
    assert_eq!(
        pty.request(r#"{"execute":"guest-fsfreeze-status"}"#),
        r#"{"return":"thawed"}"#
    );
    let (ok, text) = sh("systemctl", &["stop", "qeminga.service"]);
    assert!(ok, "systemctl stop: {text}");
    drop(installed);
}

/// Exercises the documented custom-marker drop-in recipe (#66) starting from
/// an absent custom directory: `ExecStartPre=+` provisions it owned by UID 600
/// mode `0700` without `226/NAMESPACE`, `/run` outside the custom directory
/// stays `ro`, freeze/thaw creates and removes the custom marker, and a
/// pre-existing marker is preserved across restarts for recovery.
#[test]
#[ignore = "needs root and a running systemd (installs the shipped unit for the duration)"]
fn privileged_installed_unit_custom_marker_path_from_absent_dir() {
    use std::os::unix::fs::MetadataExt;
    let mut pty = PtyChannel::open();
    let custom_dir =
        std::path::PathBuf::from(format!("/run/qeminga-custom-{}", std::process::id()));
    let custom_marker = custom_dir.join("frozen");
    let _custom_guard = DirGuard(custom_dir.clone());
    let Some(installed) = install_unit(&pty.slave_path) else {
        return;
    };
    let _ = std::fs::remove_dir_all(&custom_dir);
    assert!(!custom_dir.exists());

    std::fs::write(
        InstalledUnit::CONFIG,
        format!(
            "[agent]\nchannel_path = \"{}\"\nchannel_transport = \"pty-test-only\"\nstate_path = \"{}\"\nfsfreeze_idle_timeout_secs = 1\nhardening = \"unenforced-development-only\"\n",
            pty.slave_path,
            custom_marker.display()
        ),
    )
    .unwrap();
    let custom_str = custom_dir.to_str().unwrap();
    std::fs::write(
        Path::new(InstalledUnit::DROPIN_DIR).join("60-custom-marker.conf"),
        format!(
            "[Service]\nExecStartPre=\nExecStartPre=+/usr/bin/mkdir -p {custom_str}\nExecStartPre=+/usr/bin/chown qeminga:qeminga {custom_str}\nExecStartPre=+/usr/bin/chmod 0700 {custom_str}\nReadWritePaths=\nReadWritePaths=-{custom_str}\n"
        ),
    )
    .unwrap();
    let (ok, text) = sh("systemctl", &["daemon-reload"]);
    assert!(ok, "daemon-reload: {text}");

    let (ok, text) = sh("systemctl", &["start", "qeminga.service"]);
    assert!(
        ok,
        "systemctl start from absent custom marker dir {custom_str}: {text}"
    );
    assert_eq!(
        pty.request(r#"{"execute":"guest-ping"}"#),
        r#"{"return":{}}"#
    );
    let (_, pid_raw) = sh(
        "systemctl",
        &["show", "-p", "MainPID", "--value", "qeminga.service"],
    );
    let pid = pid_raw.trim();
    let (run_id, run_opts, _) = effective_mount_in_ns(pid, "/run");
    assert!(
        vfs_opts_has(&run_opts, "ro"),
        "/run must stay ro under custom marker drop-in (mnt_id={run_id} opts={run_opts:?})"
    );
    let (cust_id, cust_opts, _) = effective_mount_in_ns(pid, custom_str);
    assert!(
        vfs_opts_has(&cust_opts, "rw") && cust_id != run_id,
        "{custom_str} must be rw on a distinct mount (mnt_id={cust_id} run_id={run_id} opts={cust_opts:?})"
    );

    let reply = pty.request(r#"{"execute":"guest-fsfreeze-freeze"}"#);
    assert!(reply.starts_with(r#"{"return":"#), "freeze: {reply}");
    let dir = std::fs::metadata(&custom_dir).unwrap();
    assert_eq!((dir.uid(), dir.mode() & 0o777), (600, 0o700));
    let marker = std::fs::metadata(&custom_marker).unwrap();
    assert_eq!((marker.uid(), marker.mode() & 0o777), (600, 0o600));
    let reply = pty.request(r#"{"execute":"guest-fsfreeze-thaw"}"#);
    assert!(reply.starts_with(r#"{"return":"#), "thaw: {reply}");
    assert!(!custom_marker.exists());

    // Restart with a pre-existing custom marker: ExecStartPre=+ must preserve it
    // and the restarted daemon must enter recovery mode and drain/remove it.
    let (ok, text) = sh("systemctl", &["stop", "qeminga.service"]);
    assert!(ok, "systemctl stop: {text}");
    let (_, since_raw) = sh("date", &["-u", "+%Y-%m-%d %H:%M:%S UTC"]);
    let since = since_raw.trim();
    create_qeminga_file(&custom_dir, "frozen");
    let (ok, text) = sh("systemctl", &["start", "qeminga.service"]);
    assert!(ok, "systemctl start with existing custom marker: {text}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
    while custom_marker.exists() && std::time::Instant::now() < deadline {
        std::thread::sleep(std::time::Duration::from_millis(100));
    }
    let (_, log) = sh(
        "journalctl",
        &[
            "-u",
            "qeminga.service",
            "--no-pager",
            "-o",
            "cat",
            "--since",
            since,
        ],
    );
    assert!(
        !custom_marker.exists(),
        "restarted unit must preserve and recover pre-existing custom marker:\n{log}"
    );
    assert!(
        log.contains("\"recovery\":true"),
        "restarted unit must enter recovery mode from preserved custom marker:\n{log}"
    );
    assert_eq!(
        pty.request(r#"{"execute":"guest-fsfreeze-status"}"#),
        r#"{"return":"thawed"}"#
    );
    let (ok, text) = sh("systemctl", &["stop", "qeminga.service"]);
    assert!(ok, "systemctl stop: {text}");
    drop(installed);
}

/// The installed unit, not just the binary: a marker from a previous
/// instance and no channel device at all. systemd must start the service
/// (nothing binds it to the device), and the daemon must run its
/// recovery and remove the marker without the port ever appearing
/// (§4.4, OQ-7). Needs root and a running systemd; the built binary is
/// installed as /usr/bin/qeminga for the duration (a previous one is put
/// back), the unit goes under /run/systemd/system.
#[test]
#[ignore = "needs root and a running systemd (installs the shipped unit for the duration)"]
fn privileged_installed_unit_recovers_without_the_channel_device() {
    use std::time::{Duration, Instant};
    let Some(installed) = install_unit("/dev/virtio-ports/qeminga-test-no-such-port") else {
        return;
    };
    // The marker of a previous instance, in a directory provisioned as the
    // tmpfiles rule would at boot.
    std::fs::create_dir_all("/run/qeminga").unwrap();
    std::fs::write("/run/qeminga/frozen", b"").unwrap();
    let started = Instant::now();
    let (ok, text) = sh("systemctl", &["start", "--no-block", "qeminga.service"]);
    assert!(ok, "systemctl start: {text}");
    // Recovery: the service is active with no device, the open was
    // deferred, the watchdog drained and the marker is gone.
    let journal = || {
        sh(
            "journalctl",
            &[
                "-u",
                "qeminga.service",
                "--no-pager",
                "-o",
                "cat",
                "--since",
                "-2min",
            ],
        )
        .1
    };
    let deadline = started + Duration::from_secs(30);
    let mut log = String::new();
    while Instant::now() < deadline {
        log = journal();
        if !Path::new("/run/qeminga/frozen").exists()
            && log.contains("\"event\":\"channel_open_deferred\"")
        {
            break;
        }
        std::thread::sleep(Duration::from_millis(250));
    }
    // Everything a failure needs to be understood from the CI log: the
    // unit's view, the process's capabilities and where it is blocked,
    // the runtime directory, and the journal with its metadata.
    let diagnose = || {
        let (_, status) = sh(
            "systemctl",
            &["status", "--no-pager", "-l", "qeminga.service"],
        );
        let (_, show) = sh(
            "systemctl",
            &[
                "show",
                "-p",
                "ExecMainPID,Environment,CapabilityBoundingSet,Result,NRestarts",
                "qeminga.service",
            ],
        );
        let (_, pid) = sh(
            "systemctl",
            &["show", "-p", "MainPID", "--value", "qeminga.service"],
        );
        let pid = pid.trim().to_owned();
        let proc_ =
            |name: &str| std::fs::read_to_string(format!("/proc/{pid}/{name}")).unwrap_or_default();
        let tasks = std::fs::read_dir(format!("/proc/{pid}/task"))
            .map(|d| {
                d.filter_map(Result::ok)
                    .map(|t| {
                        let tid = t.file_name().to_string_lossy().into_owned();
                        let stack =
                            std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/stack"))
                                .unwrap_or_default();
                        let wchan =
                            std::fs::read_to_string(format!("/proc/{pid}/task/{tid}/wchan"))
                                .unwrap_or_default();
                        format!("task {tid} wchan={wchan}\n{stack}")
                    })
                    .collect::<Vec<_>>()
                    .join("\n")
            })
            .unwrap_or_default();
        let (_, journal_full) = sh(
            "journalctl",
            &[
                "-u",
                "qeminga.service",
                "--no-pager",
                "-o",
                "short-precise",
                "--since",
                "-2min",
            ],
        );
        let (_, runtime_dir) = sh("ls", &["-la", "/run/qeminga"]);
        format!(
            "== systemctl status\n{status}\n== systemctl show\n{show}\n== /proc/{pid}/status\n{}\n== stderr target\n{}\n== tasks\n{tasks}\n== /run/qeminga\n{runtime_dir}\n== journal\n{journal_full}",
            proc_("status"),
            std::fs::read_link(format!("/proc/{pid}/fd/2"))
                .map(|p| p.display().to_string())
                .unwrap_or_default(),
        )
    };
    let (_, active) = sh("systemctl", &["is-active", "qeminga.service"]);
    assert_eq!(
        active.trim(),
        "active",
        "the service is held back:\n{}",
        diagnose()
    );
    assert!(
        log.contains("\"event\":\"channel_open_deferred\""),
        "no deferred open in the journal (marker present: {}):\n{}",
        Path::new("/run/qeminga/frozen").exists(),
        diagnose()
    );
    assert!(
        log.contains("\"recovery\":true"),
        "not started in recovery mode: {log}"
    );
    assert!(
        !Path::new("/run/qeminga/frozen").exists(),
        "the marker was not recovered with no channel: {log}"
    );
    assert!(
        log.contains("\"event\":\"watchdog_thaw\"")
            || log.contains("\"event\":\"fsfreeze_thawed\""),
        "no drain in the journal: {log}"
    );
    // And it stops while the port is still missing.
    let (ok, text) = sh("systemctl", &["stop", "qeminga.service"]);
    assert!(ok, "systemctl stop: {text}");
    let (_, active) = sh("systemctl", &["is-active", "qeminga.service"]);
    assert_ne!(active.trim(), "active");
    drop(installed);
}

/// The installed artifact under the shipped defaults (enforced
/// hardening, real kernel): the daemon's effective capabilities,
/// no-new-privileges, seccomp mode, filesystem write confinement (#66),
/// a prohibited operation, a real freeze/thaw with pinned deduplicated
/// counts on the known loop layout (ext4, bind mount, and xfs when
/// present), post-drop read-write channel reopen, and SIGKILL crash
/// recovery all match the advertised profile, and a test-kernel request
/// is refused with the marker left alone (#43 §4). Under the
/// `seccomp-log` compatibility build the same start is refused outright,
/// which is the negative half of the same property.
#[test]
#[ignore = "needs root, a running systemd and a loop-mounted ext4 (scripts/ci/mk-loop-fs.sh)"]
fn privileged_installed_unit_matches_the_advertised_profile() {
    use std::io::Write;
    use std::os::unix::fs::MetadataExt;
    let ext4 = std::env::var("QEMINGA_TEST_EXT4_MOUNT")
        .expect("QEMINGA_TEST_EXT4_MOUNT: run scripts/ci/mk-loop-fs.sh setup");
    let ext4_bind = std::env::var("QEMINGA_TEST_EXT4_BIND").ok();
    let xfs = std::env::var("QEMINGA_TEST_XFS_MOUNT").ok();
    let mut thaw_targets = vec![ext4.clone()];
    if let Some(ref x) = xfs {
        thaw_targets.push(x.clone());
    }
    // A failed assertion between the freeze and the thaw would otherwise
    // leave a loop filesystem frozen for the rest of the serial run: the
    // unit's drop SIGKILLs the daemon, watchdog included.
    let _thaw = e2e::ThawGuard::new(&thaw_targets);

    let channel_link = Path::new("/run/qeminga-test-channel");
    let _channel_guard = PathGuard(channel_link.to_path_buf());
    let mut pty1 = PtyChannel::open_for_qeminga();
    repoint_symlink(channel_link, &pty1.slave_path);
    let Some(installed) = install_unit_with(channel_link.to_str().unwrap(), true) else {
        return;
    };
    let _ = std::fs::remove_file("/run/qeminga/frozen");
    let journal = || {
        sh(
            "journalctl",
            &[
                "-u",
                "qeminga.service",
                "--no-pager",
                "-o",
                "cat",
                "--since",
                "-2min",
            ],
        )
        .1
    };
    let refused = |what: &str| {
        // `Type=simple`: `systemctl start` returns once the process is
        // forked, so the refusal shows as the main process exiting 78 and
        // the unit's `Restart=always` loop, never as a served request.
        let (ok, text) = sh("systemctl", &["start", "--no-block", "qeminga.service"]);
        assert!(ok, "{what}: systemctl start: {text}");
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
        loop {
            let (_, status) = sh(
                "systemctl",
                &["show", "-p", "ExecMainStatus", "--value", "qeminga.service"],
            );
            if status.trim() == "78" {
                break;
            }
            assert!(
                std::time::Instant::now() < deadline,
                "{what}: no exit status 78 observed (last {status:?}):\n{}",
                journal()
            );
            std::thread::sleep(std::time::Duration::from_millis(200));
        }
        assert!(
            journal().contains("refusing to serve the host"),
            "{what}: the refusal names itself:\n{}",
            journal()
        );
        assert!(
            !Path::new("/run/qeminga/frozen").exists(),
            "{what}: a refusal touches no marker"
        );
        let _ = sh("systemctl", &["stop", "qeminga.service"]);
        let _ = sh("systemctl", &["reset-failed", "qeminga.service"]);
        let (_, active) = sh("systemctl", &["is-active", "qeminga.service"]);
        assert_ne!(active.trim(), "active", "{what}: never serving");
    };
    if qeminga::daemon::seccomp_mode() != "enforce" {
        // The compatibility build cannot provide the profile: it says so
        // and serves nothing.
        refused("logging filter under enforced hardening");
        drop(installed);
        return;
    }
    let (ok, text) = sh("systemctl", &["start", "qeminga.service"]);
    assert!(ok, "systemctl start: {text}\n{}", journal());
    assert_eq!(
        pty1.request(r#"{"execute":"guest-ping"}"#),
        r#"{"return":{}}"#
    );
    let (_, pid_raw) = sh(
        "systemctl",
        &["show", "-p", "MainPID", "--value", "qeminga.service"],
    );
    let pid = pid_raw.trim().to_owned();
    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let field = |name: &str| -> String {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .unwrap_or_else(|| panic!("{name} missing in {status}"))
            .trim()
            .to_owned()
    };
    // CAP_DAC_READ_SEARCH (2), CAP_SYS_ADMIN (21), CAP_SYS_BOOT (22).
    const FINAL_CAPS: &str = "0000000000600004";
    assert_eq!(field("CapEff:"), FINAL_CAPS, "effective set (AC3)");
    assert_eq!(field("CapPrm:"), FINAL_CAPS, "permitted set (AC3)");
    assert_eq!(field("CapBnd:"), FINAL_CAPS, "bounding set (AC3)");
    assert_eq!(field("CapInh:"), "0000000000000000");
    assert_eq!(field("CapAmb:"), "0000000000000000");
    assert_eq!(field("NoNewPrivs:"), "1");
    assert_eq!(field("Seccomp:"), "2", "SECCOMP_MODE_FILTER");
    assert!(field("Uid:").starts_with("600\t600"), "{}", field("Uid:"));

    // #66: verify write confinement inside the running service's mount namespace.
    assert_unit_write_confinement(&pid);

    // A prohibited operation is refused; a real freeze/thaw on the known loop
    // layout (ext4 + bind alias deduplicated, plus xfs when available) works
    // under ProtectSystem=strict with exact nonzero counts.
    let reply = pty1.request(r#"{"execute":"guest-exec","arguments":{"path":"/bin/true"}}"#);
    assert!(reply.contains("CommandNotFound"), "{reply}");
    let mut requested = vec![ext4.clone()];
    if let Some(ref bind) = ext4_bind {
        requested.push(bind.clone());
    }
    if let Some(ref x) = xfs {
        requested.push(x.clone());
    }
    let expected_count: u64 = if xfs.is_some() { 2 } else { 1 };
    let freeze_req = serde_json::json!({
        "execute": "guest-fsfreeze-freeze-list",
        "arguments": { "mountpoints": requested },
    })
    .to_string();
    let expected_reply = format!(r#"{{"return":{expected_count}}}"#);

    let reply = pty1.request(&freeze_req);
    assert_eq!(
        reply, expected_reply,
        "pinned freeze count under ProtectSystem=strict for {requested:?}"
    );
    let marker = std::fs::metadata("/run/qeminga/frozen").unwrap();
    assert_eq!(marker.uid(), 600);
    assert_eq!(marker.mode() & 0o777, 0o600);
    let reply = pty1.request(r#"{"execute":"guest-fsfreeze-thaw"}"#);
    assert_eq!(
        reply, expected_reply,
        "pinned thaw count under ProtectSystem=strict"
    );
    assert!(!Path::new("/run/qeminga/frozen").exists());
    for target in &thaw_targets {
        std::fs::File::create(format!("{target}/installed-unit-probe"))
            .and_then(|mut f| f.write_all(b"ok"))
            .unwrap_or_else(|e| panic!("loop filesystem {target} must be thawed: {e}"));
    }

    // #66: read-write channel reopen after privilege drop under ProtectSystem=strict.
    let mut pty2 = PtyChannel::open_for_qeminga();
    repoint_symlink(channel_link, &pty2.slave_path);
    drop(pty1);
    assert_eq!(
        pty2.request(r#"{"execute":"guest-ping"}"#),
        r#"{"return":{}}"#,
        "dropped daemon must reopen channel O_RDWR under ProtectSystem=strict"
    );
    let (_, pid_after_reopen) = sh(
        "systemctl",
        &["show", "-p", "MainPID", "--value", "qeminga.service"],
    );
    assert_eq!(
        pid_after_reopen.trim(),
        pid,
        "channel reopen must occur in the existing dropped daemon"
    );

    // Every thread, not only the main one (§5.4): the ceiling is per
    // thread, and the freeze and thaw have put the audit writer and the
    // blocking pool to work.
    let threads = e2e::thread_statuses(pid.parse().unwrap());
    let names: Vec<&str> = threads.iter().map(|t| t.name.as_str()).collect();
    assert!(names.contains(&"qeminga-audit"), "{names:?}");
    assert!(threads.len() >= 3, "{names:?}");
    for t in &threads {
        for set in ["CapEff:", "CapPrm:", "CapBnd:"] {
            assert_eq!(t.field(set), FINAL_CAPS, "{} {set} (AC3)", t.name);
        }
        assert_eq!(t.field("CapInh:"), "0000000000000000", "{}", t.name);
        assert_eq!(t.field("CapAmb:"), "0000000000000000", "{}", t.name);
        assert_eq!(t.field("NoNewPrivs:"), "1", "{}", t.name);
        assert_eq!(t.field("Seccomp:"), "2", "{}", t.name);
        assert!(
            t.field("Uid:").starts_with("600\t600"),
            "{}: {}",
            t.name,
            t.field("Uid:")
        );
    }

    // #78 (OQ-10): verify the isolated host-facing parser child process under
    // `qeminga.service`: UID/GID 601, zero capabilities across all five sets,
    // NoNewPrivs=1, Seccomp=2, single thread, and /dev/null on fds 0/1/2
    // distinct from the executor's stderr journald sink.
    let mut parser_children = Vec::new();
    for task in std::fs::read_dir(format!("/proc/{pid}/task"))
        .unwrap()
        .flatten()
    {
        if let Ok(text) = std::fs::read_to_string(task.path().join("children")) {
            for tok in text.split_whitespace() {
                if let Ok(cpid) = tok.parse::<u32>()
                    && !parser_children.contains(&cpid)
                {
                    parser_children.push(cpid);
                }
            }
        }
    }
    assert_eq!(
        parser_children.len(),
        1,
        "expected exactly one isolated parser child of MainPID {pid}, found {parser_children:?}"
    );
    let parser_pid = parser_children[0];
    let parser_threads = e2e::thread_statuses(parser_pid);
    assert_eq!(
        parser_threads.len(),
        1,
        "parser child must run a single-threaded ppoll loop: {parser_threads:?}"
    );
    let pt = &parser_threads[0];
    for set in ["CapEff:", "CapPrm:", "CapBnd:", "CapInh:", "CapAmb:"] {
        assert_eq!(pt.field(set), "0000000000000000", "parser {set} (OQ-10)");
    }
    assert_eq!(pt.field("NoNewPrivs:"), "1", "parser NoNewPrivs");
    assert_eq!(pt.field("Seccomp:"), "2", "parser SECCOMP_MODE_FILTER");
    assert!(
        pt.field("Uid:").starts_with("601\t601"),
        "parser Uid: {}",
        pt.field("Uid:")
    );
    assert!(
        pt.field("Gid:").starts_with("601\t601"),
        "parser Gid: {}",
        pt.field("Gid:")
    );
    let exec_stderr = std::fs::metadata(format!("/proc/{pid}/fd/2")).unwrap();
    for fd_num in [0, 1, 2] {
        use std::os::unix::fs::FileTypeExt;
        let meta = std::fs::metadata(format!("/proc/{parser_pid}/fd/{fd_num}")).unwrap();
        assert!(
            meta.file_type().is_char_device(),
            "parser fd {fd_num} must be char device"
        );
        assert_eq!(
            (
                nix::sys::stat::major(meta.rdev()),
                nix::sys::stat::minor(meta.rdev())
            ),
            (1, 3),
            "parser fd {fd_num} must be /dev/null (1, 3)"
        );
        assert_ne!(
            (meta.dev(), meta.ino()),
            (exec_stderr.dev(), exec_stderr.ino()),
            "parser fd {fd_num} must not alias executor stderr audit sink"
        );
    }

    // #66: crash recovery under the confined unit (SIGKILL while frozen ->
    // Restart=always -> marker recovery drains real ext4/xfs superblocks
    // and removes the marker under ProtectSystem=strict).
    let reply = pty2.request(&freeze_req);
    assert_eq!(reply, expected_reply, "second freeze before SIGKILL");
    assert!(Path::new("/run/qeminga/frozen").exists());
    let (ok, text) = sh(
        "systemctl",
        &["kill", "--signal=SIGKILL", "qeminga.service"],
    );
    assert!(ok, "systemctl kill: {text}");
    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    loop {
        let (_, active) = sh("systemctl", &["is-active", "qeminga.service"]);
        let (_, new_pid) = sh(
            "systemctl",
            &["show", "-p", "MainPID", "--value", "qeminga.service"],
        );
        let new_pid = new_pid.trim();
        if active.trim() == "active"
            && !new_pid.is_empty()
            && new_pid != "0"
            && new_pid != pid
            && !Path::new("/run/qeminga/frozen").exists()
        {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "restarted unit did not recover marker after SIGKILL (active={active:?}, new_pid={new_pid:?}, marker={}):\n{}",
            Path::new("/run/qeminga/frozen").exists(),
            journal()
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    assert_eq!(
        pty2.request(r#"{"execute":"guest-fsfreeze-status"}"#),
        r#"{"return":"thawed"}"#,
        "restarted unit must report thawed after crash recovery"
    );
    for target in &thaw_targets {
        std::fs::File::create(format!("{target}/installed-unit-recovery-probe"))
            .and_then(|mut f| f.write_all(b"recovered"))
            .unwrap_or_else(|e| {
                panic!("loop filesystem {target} must be thawed after recovery: {e}")
            });
    }

    let (ok, text) = sh("systemctl", &["stop", "qeminga.service"]);
    assert!(ok, "systemctl stop: {text}");
    // The distributed profile cannot be talked into faking the kernel.
    std::fs::write(
        Path::new(InstalledUnit::DROPIN_DIR).join("60-fake.conf"),
        "[Service]\nEnvironment=QEMINGA_TEST_FAKE_KERNEL=1\n",
    )
    .unwrap();
    let (ok, text) = sh("systemctl", &["daemon-reload"]);
    assert!(ok, "{text}");
    refused("test-kernel request under enforced hardening");
    drop(installed);
}

/// Verifies the packaged CVM/data-protection profile (`shutdown = false`,
/// `information = false`, `fstrim = false`) and no-`CAP_KILL` parser
/// supervision under the real installed `qeminga.service` unit (#78, OQ-10):
/// - executor drops `CAP_SYS_BOOT` (`CapEff = CapPrm = CapBnd = 0000000000200004`)
///   and runs under the enforcing CVM `executor_profile` (`sendmsg`/`recvmsg`
///   restricted strictly to `arg0 == IPC_FD` = 3, `wait4` allowed, `kill` absent);
/// - isolated `qeminga-parser` child runs single-threaded as UID/GID 601 with
///   zero capabilities across all five sets, `NoNewPrivs = 1`, `Seccomp = 2`,
///   and `/dev/null` on fds `0`/`1`/`2`;
/// - `RequestChannelReopen` (`SCM_RIGHTS` over `IPC_FD`) succeeds post-seccomp;
/// - killing the parser child while `Frozen` preserves `FreezeState`, marker,
///   and watchdog until autonomous thaw completes, after which the executor
///   exits non-zero and systemd `Restart=always` brings up a fresh pair.
#[test]
#[ignore = "needs root, a running systemd and a loop-mounted ext4 (scripts/ci/mk-loop-fs.sh)"]
fn privileged_installed_unit_cvm_profile_and_parser_supervision() {
    use std::io::Write;
    use std::os::unix::fs::{FileTypeExt, MetadataExt};

    if qeminga::daemon::seccomp_mode() != "enforce" {
        return;
    }
    let ext4 = std::env::var("QEMINGA_TEST_EXT4_MOUNT")
        .expect("QEMINGA_TEST_EXT4_MOUNT: run scripts/ci/mk-loop-fs.sh setup");
    let _thaw = e2e::ThawGuard::new(std::slice::from_ref(&ext4));

    let channel_link = Path::new("/run/qeminga-cvm-test-channel");
    let _channel_guard = PathGuard(channel_link.to_path_buf());
    let mut pty1 = PtyChannel::open_for_qeminga();
    repoint_symlink(channel_link, &pty1.slave_path);
    let Some(installed) = install_unit_with(channel_link.to_str().unwrap(), true) else {
        return;
    };
    let _ = std::fs::remove_file("/run/qeminga/frozen");
    std::fs::write(
        InstalledUnit::CONFIG,
        format!(
            "[agent]\nchannel_path = \"{}\"\nchannel_transport = \"pty-test-only\"\nfsfreeze_idle_timeout_secs = 1\n[features]\nshutdown = false\ninformation = false\nfstrim = false\n",
            channel_link.display()
        ),
    )
    .unwrap();

    let wait_for_parser_holding_pty = |phase: &str,
                                       exec_pid: &str,
                                       expected_slave: &str,
                                       timeout: std::time::Duration|
     -> u32 {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let mut children = Vec::new();
            if let Ok(tasks) = std::fs::read_dir(format!("/proc/{exec_pid}/task")) {
                for task in tasks.flatten() {
                    if let Ok(text) = std::fs::read_to_string(task.path().join("children")) {
                        for tok in text.split_whitespace() {
                            if let Ok(cpid) = tok.parse::<u32>()
                                && !children.contains(&cpid)
                            {
                                children.push(cpid);
                            }
                        }
                    }
                }
            }
            if children.len() == 1 {
                let cpid = children[0];
                let has_slave = std::fs::read_dir(format!("/proc/{cpid}/fd"))
                    .ok()
                    .into_iter()
                    .flatten()
                    .flatten()
                    .filter_map(|e| std::fs::read_link(e.path()).ok())
                    .any(|t| t.to_string_lossy() == expected_slave);
                let status =
                    std::fs::read_to_string(format!("/proc/{cpid}/status")).unwrap_or_default();
                let ready = has_slave
                    && status.contains("Name:\tqeminga-parser")
                    && status.contains("Uid:\t601\t601")
                    && (!cfg!(feature = "seccomp") || status.contains("Seccomp:\t2"));
                if ready {
                    return cpid;
                }
            }
            if std::time::Instant::now() >= deadline {
                let (_, journal) = sh(
                    "journalctl",
                    &["-u", "qeminga.service", "-b", "--no-pager", "-n", "40"],
                );
                panic!(
                    "timed out in phase {phase:?} waiting for parser child of {exec_pid} to own {expected_slave} (children={children:?})\njournal:\n{journal}"
                );
            }
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    };

    let (ok, text) = sh("systemctl", &["start", "qeminga.service"]);
    assert!(ok, "systemctl start (CVM): {text}");

    let pid = {
        let deadline = std::time::Instant::now() + std::time::Duration::from_secs(15);
        loop {
            let (_, pid_raw) = sh(
                "systemctl",
                &["show", "-p", "MainPID", "--value", "qeminga.service"],
            );
            let p = pid_raw.trim();
            if !p.is_empty() && p != "0" && Path::new(&format!("/proc/{p}/status")).exists() {
                break p.to_owned();
            }
            assert!(
                std::time::Instant::now() < deadline,
                "qeminga.service MainPID did not appear"
            );
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
    };
    let parser_pid = wait_for_parser_holding_pty(
        "initial-start",
        &pid,
        &pty1.slave_path,
        std::time::Duration::from_secs(15),
    );
    assert_eq!(
        pty1.request_in_phase("initial-ping", r#"{"execute":"guest-ping"}"#),
        r#"{"return":{}}"#
    );

    let status = std::fs::read_to_string(format!("/proc/{pid}/status")).unwrap();
    let field = |name: &str| -> String {
        status
            .lines()
            .find_map(|l| l.strip_prefix(name))
            .unwrap_or_else(|| panic!("{name} missing in {status}"))
            .trim()
            .to_owned()
    };
    // CVM profile: CAP_DAC_READ_SEARCH (2) + CAP_SYS_ADMIN (21), NO CAP_SYS_BOOT, NO CAP_KILL.
    const CVM_CAPS: &str = "0000000000200004";
    assert_eq!(field("CapEff:"), CVM_CAPS, "CVM effective caps");
    assert_eq!(field("CapPrm:"), CVM_CAPS, "CVM permitted caps");
    assert_eq!(field("CapBnd:"), CVM_CAPS, "CVM bounding caps");
    assert_eq!(field("CapInh:"), "0000000000000000");
    assert_eq!(field("CapAmb:"), "0000000000000000");
    assert_eq!(field("NoNewPrivs:"), "1");
    assert_eq!(field("Seccomp:"), "2");
    assert!(field("Uid:").starts_with("600\t600"), "{}", field("Uid:"));

    let parser_threads = e2e::thread_statuses(parser_pid);
    assert_eq!(parser_threads.len(), 1);
    let pt = &parser_threads[0];
    for set in ["CapEff:", "CapPrm:", "CapBnd:", "CapInh:", "CapAmb:"] {
        assert_eq!(pt.field(set), "0000000000000000", "CVM parser {set}");
    }
    assert_eq!(pt.field("NoNewPrivs:"), "1");
    assert_eq!(pt.field("Seccomp:"), "2");
    assert!(pt.field("Uid:").starts_with("601\t601"));
    assert!(pt.field("Gid:").starts_with("601\t601"));
    let exec_stderr = std::fs::metadata(format!("/proc/{pid}/fd/2")).unwrap();
    for fd_num in [0, 1, 2] {
        let meta = std::fs::metadata(format!("/proc/{parser_pid}/fd/{fd_num}")).unwrap();
        assert!(meta.file_type().is_char_device());
        assert_eq!(
            (
                nix::sys::stat::major(meta.rdev()),
                nix::sys::stat::minor(meta.rdev())
            ),
            (1, 3)
        );
        assert_ne!(
            (meta.dev(), meta.ino()),
            (exec_stderr.dev(), exec_stderr.ino())
        );
    }

    // Disabled CVM commands are denied independently by the executor.
    for method in ["guest-get-osinfo", "guest-shutdown", "guest-fstrim"] {
        let reply = pty1.request_in_phase("cvm-disabled", &format!(r#"{{"execute":"{method}"}}"#));
        assert!(
            reply.contains("disabled"),
            "CVM profile must deny {method}: {reply}"
        );
    }

    // Post-seccomp `RequestChannelReopen` + `SCM_RIGHTS` over `IPC_FD = 3`
    // under the enforcing CVM executor filter.
    let mut pty2 = PtyChannel::open_for_qeminga();
    repoint_symlink(channel_link, &pty2.slave_path);
    drop(pty1);
    let reopened_parser_pid = wait_for_parser_holding_pty(
        "post-reopen",
        &pid,
        &pty2.slave_path,
        std::time::Duration::from_secs(15),
    );
    assert_eq!(reopened_parser_pid, parser_pid);
    assert_eq!(
        pty2.request_in_phase("post-reopen-ping", r#"{"execute":"guest-ping"}"#),
        r#"{"return":{}}"#,
        "CVM executor must complete SCM_RIGHTS channel reopen over IPC_FD"
    );

    // Freeze ext4, then kill the parser child with SIGKILL while Frozen:
    // executor keeps freeze + marker + watchdog alive, thaws autonomously at
    // idle expiry, removes the marker, exits non-zero, and systemd restarts
    // a fresh executor+parser pair.
    let freeze_req = serde_json::json!({
        "execute": "guest-fsfreeze-freeze-list",
        "arguments": { "mountpoints": [ext4.clone()] },
    })
    .to_string();
    assert_eq!(
        pty2.request_in_phase("freeze-before-parser-kill", &freeze_req),
        r#"{"return":1}"#
    );
    assert!(Path::new("/run/qeminga/frozen").exists());

    nix::sys::signal::kill(
        nix::unistd::Pid::from_raw(parser_pid as i32),
        nix::sys::signal::Signal::SIGKILL,
    )
    .unwrap();

    let deadline = std::time::Instant::now() + std::time::Duration::from_secs(30);
    let restarted_pid = loop {
        let (_, active) = sh("systemctl", &["is-active", "qeminga.service"]);
        let (_, new_pid) = sh(
            "systemctl",
            &["show", "-p", "MainPID", "--value", "qeminga.service"],
        );
        let new_pid = new_pid.trim();
        if active.trim() == "active"
            && !new_pid.is_empty()
            && new_pid != "0"
            && new_pid != pid
            && !Path::new("/run/qeminga/frozen").exists()
        {
            break new_pid.to_owned();
        }
        assert!(
            std::time::Instant::now() < deadline,
            "CVM unit did not thaw and restart cleanly after parser SIGKILL (active={active:?}, new_pid={new_pid:?}, marker={})",
            Path::new("/run/qeminga/frozen").exists()
        );
        std::thread::sleep(std::time::Duration::from_millis(200));
    };

    // Wait for the replacement parser child to hold `pty2.slave_path` before
    // writing to `pty2.master` (under `Type=simple`, `active` and `MainPID`
    // advance before the replacement parser opens the PTY slave).
    let restarted_parser_pid = wait_for_parser_holding_pty(
        "post-restart",
        &restarted_pid,
        &pty2.slave_path,
        std::time::Duration::from_secs(15),
    );
    assert_ne!(restarted_parser_pid, parser_pid);

    assert_eq!(
        pty2.request_in_phase("post-restart-ping", r#"{"execute":"guest-ping"}"#),
        r#"{"return":{}}"#,
        "restarted CVM unit must serve requests"
    );
    std::fs::File::create(format!("{ext4}/cvm-supervision-probe"))
        .and_then(|mut f| f.write_all(b"thawed"))
        .expect("ext4 must be thawed after parser crash supervision");

    let (ok, text) = sh("systemctl", &["stop", "qeminga.service"]);
    assert!(ok, "systemctl stop: {text}");
    drop(installed);
}
