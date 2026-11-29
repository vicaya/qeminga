# qeminga — Design Document

## Minimum Secure Subset of QEMU Guest Agent in Rust

**Status:** Implemented (0.1.0)  
**Last updated:** 2026-09-09

---

## 1. Background and Motivation

The upstream QEMU Guest Agent (`qemu-ga`) is a C daemon that runs inside a virtual machine and exposes a rich command set to the hypervisor via a `virtio-serial` or `isa-serial` channel. While powerful, this broad command surface creates a significant attack vector: a compromised hypervisor layer, a rogue management plane, or a misconfigured orchestration system can instruct the guest agent to execute arbitrary shell commands, write arbitrary files, or manipulate running processes.

**qeminga** replaces `qemu-ga` with a Rust daemon that exposes only the commands required for safe VM lifecycle management, and refuses or ignores every command that could allow the host to gain privileged control of the guest operating system.

### 1.1 Goals

| # | Goal |
|---|------|
| G1 | Support reboot and power-off initiated by the hypervisor. (The implemented path is `sync(2)` + `reboot(2)`, a kernel-level action rather than a service-manager shutdown; §3 and OQ-1.) |
| G2 | Support filesystem freeze/thaw (`guest-fsfreeze-freeze` / `guest-fsfreeze-thaw`) so hypervisor-initiated snapshots are crash-consistent. |
| G3 | Report guest information (OS version, file-system state, agent version) so the hypervisor can make informed decisions. |
| G4 | Support host-requested, read-only network interface enumeration (used during cloud-init / IP reporting). |
| G5 | Refuse **all** commands that execute arbitrary code, write arbitrary files, or modify guest users/passwords. |
| G6 | Operate with the minimum OS privileges required (non-root where possible, capability-dropped where root is unavoidable). |
| G7 | Be auditable: command disposition is recorded. During a filesystem-freeze window, records are deferred in a bounded in-memory buffer and may be dropped on overflow; the loss is reported after thaw. |
| G8 | Written in safe Rust; `unsafe` blocks are forbidden except in a single, explicitly reviewed kernel module for syscall-level operations. |

### 1.2 Non-Goals

- Full `qemu-ga` protocol compatibility (only a strict subset is implemented).
- Guest-initiated communication toward the hypervisor beyond heartbeat/info replies.
- Dynamic plugin loading or scripting hooks.

---

## 2. Threat Model

### 2.1 Trust Boundaries

```mermaid
graph TD
    subgraph HypervisorSide["Hypervisor — Management Plane UNTRUSTED"]
        H[Host Management API]
        QMP[QEMU Monitor Protocol]
    end

    subgraph Channel["virtio-serial channel — bidirectional framed"]
        VC["virtio-ports: org.qemu.guest_agent.0"]
    end

    subgraph GuestSide["Guest OS — TRUSTED"]
        DA[qeminga daemon]
        AL[Allowlist Dispatcher]
        KB[Kernel syscall boundary]
        FS[Filesystems]
        PM[Power Management]
    end

    H -->|JSON-RPC commands| QMP
    QMP -->|framed JSON| VC
    VC -->|raw bytes| DA
    DA -->|parsed command| AL
    AL -->|allowed| KB
    AL -->|denied: log and error reply| DA
    KB -->|FIFREEZE and FITHAW ioctl| FS
    KB -->|reboot or halt syscall| PM
```

The hypervisor is treated as **untrusted input**. Every byte arriving from the virtio-serial channel is adversarial data from qeminga's perspective.

### 2.2 Attacker Capabilities

| Capability | In scope? |
|---|---|
| Hypervisor sends malformed / oversized JSON | ✅ Yes |
| Hypervisor sends a valid but disallowed command | ✅ Yes |
| Hypervisor replays or floods commands | ✅ Yes |
| Hypervisor sends a valid allowed command at the wrong lifecycle phase | ✅ Yes |
| Local guest process injects into the virtio channel | ❌ Out of scope (single-open device; access controlled by the `0600 qeminga:qeminga` udev rule in §8) |
| Physical memory access by the hypervisor | ❌ Out of scope (hardware / trusted-execution domain) |

### 2.3 Denied Command Categories

The following upstream `qemu-ga` command families are **explicitly denied** by design:

| Category | Examples | Reason for denial |
|---|---|---|
| Arbitrary execution | `guest-exec`, `guest-exec-status` | Direct code execution on guest |
| File I/O | `guest-file-open`, `guest-file-read`, `guest-file-write`, `guest-file-close`, `guest-file-seek`, `guest-file-flush` | Read/write of arbitrary guest files |
| User management | `guest-set-user-password` | Credential manipulation |
| SSH key injection | `guest-ssh-add-authorized-keys`, `guest-ssh-remove-authorized-keys`, `guest-ssh-get-authorized-keys` | Persistent backdoor creation |
| Time synchronization | `guest-set-time` | Can disrupt security protocols (TLS, Kerberos) |
| CPU and memory mutation | `guest-set-vcpus`, `guest-set-memory-blocks` | Host-driven changes to the running guest's CPU or memory topology |
| Disk and hybrid suspend | `guest-suspend-disk`, `guest-suspend-hybrid` | Can leave the guest unavailable or alter its persisted power state |
| Read-only information commands denied in this release | `guest-get-users`, `guest-get-host-name`, `guest-get-time`, `guest-get-timezone`, `guest-get-devices`, `guest-get-disks`, `guest-get-diskstats`, `guest-get-cpustats`, `guest-get-load`, `guest-get-vcpus`, `guest-get-memory-blocks`, `guest-get-memory-block-info`, `guest-network-get-route` | Not required for snapshot or lifecycle operations; each expands the read surface exposed to the host, including the guest routing topology |

`guest-set-timezone` is not an upstream `qemu-ga` command and therefore needs no deny rule.

---

## 3. Allowed Command Set

Only the commands in the following table are implemented. All other commands receive a `{"error": {"class": "CommandNotFound", "desc": "..."}}` response.

| Command | Direction | Description |
|---|---|---|
| `guest-ping` | host → guest | Liveness check; replies `{}` |
| `guest-info` | host → guest | Returns agent version and a QAPI-compatible capability list (§3.1) |
| `guest-sync` | host → guest | Synchronises the request ID for in-flight message tracking |
| `guest-sync-delimited` | host → guest | Echo back the sync ID; prepend a `0xFF` sentinel byte to the response (and expect one in the request) so clients can flush stale partial JSON from a previous connection |
| `guest-get-osinfo` | host → guest | Returns OS name, kernel release, kernel version, machine architecture, and `/etc/os-release` fields `ID`, `NAME`, `PRETTY_NAME`, `VERSION`, `VERSION_ID`, `VARIANT`, `VARIANT_ID` (read-only; **does not** return `/etc/machine-id`) |
| `guest-network-get-interfaces` | host → guest | Returns interface names, hardware addresses, and unicast IP addresses (read-only); loopback and link-local addresses are filtered out to limit host visibility into overlay and management networks |
| `guest-get-fsinfo` | host → guest | Returns metadata for mounts visible in the mount tree with valid UTF-8 mount points (opaque per-superblock `fs-N` `name` valid within that single reply and shared by visible valid-UTF-8 aliases — never the raw mount source — plus `type`, `mountpoint`, and descriptor-verified `used-bytes`/`total-bytes`; errors on a non-empty mount table lacking a `/` root) |
| `guest-fsfreeze-status` | host → guest | Returns `"thawed"` or `"frozen"` |
| `guest-fsfreeze-freeze` | host → guest | Calls `FIFREEZE` only on discovered freezable local filesystem superblocks; pseudo, network, and duplicate bind mounts are excluded; returns count of frozen FSes |
| `guest-fsfreeze-freeze-list` | host → guest | As above, restricted to a specified subset of discovered freezable local mountpoints |
| `guest-fsfreeze-thaw` | host → guest | Drains `FITHAW` calls on all discovered freezable local filesystems; returns count of thawed FSes |
| `guest-fstrim` | host → guest | Calls `FITRIM` ioctl to discard unused blocks (storage efficiency) |
| `guest-shutdown` | host → guest | Initiates a shutdown. Accepts optional `mode` ∈ `{"halt", "powerdown", "reboot"}` (default `"powerdown"`). **Does not send a success reply** (`success-response: false` upstream); errors are still reported. Clients watch for VM exit. **Hard semantics:** the agent calls `sync(2)` and then `reboot(2)`, an immediate kernel action; no service is stopped and no filesystem is unmounted (upstream asks the service manager instead; see OQ-1 in `docs/tasks.md`). |
| `guest-suspend-ram` | host → guest | Suspends guest to RAM (S3) — **opt-in, disabled by default** via `[features] suspend_ram = false` in `config.toml`. **Does not send a success reply** (`success-response: false` upstream; the host watches the QMP `SUSPEND`/`WAKEUP` events); errors are still reported. |

### 3.1 `guest-info` Capability Contract

`guest-info` uses the upstream-compatible `GuestAgentInfo` shape: a build version and a `supported_commands` array (the member name deliberately uses an underscore). Each `GuestAgentCommandInfo` entry contains `name`, `enabled`, and `success-response`.

Every command in §3 appears exactly once. `guest-suspend-ram` remains listed with `"enabled": false` when its Cargo feature is absent or its runtime setting is off; `guest-fstrim`, `guest-shutdown`, `guest-get-osinfo`, `guest-network-get-interfaces` and `guest-get-fsinfo` similarly remain listed when disabled at runtime (`[features] fstrim`, `shutdown` and `information`, §5.9). The remaining implemented commands report `"enabled": true` in normal operation. A temporary `Frozen` state does not change these advertised capabilities; it is enforced by the lifecycle gate in §5.3.

`guest-shutdown` and `guest-suspend-ram` are the listed commands with `"success-response": false` (as upstream declares them; OQ-2); every other listed command has `"success-response": true`. Denied commands do not appear in `supported_commands`.

---

## 4. Architecture

### 4.1 Component Overview

```mermaid
graph LR
    subgraph IO["I/O Layer"]
        CH["Channel Reader — AsyncBufReader over virtio fd"]
        CW["Channel Writer — AsyncBufWriter"]
    end

    subgraph Protocol["Protocol Layer"]
        FD["Frame Decoder — newline-delimited JSON-RPC with 0xFF sentinel support"]
        FE[Frame Encoder]
        RPC[JSON-RPC Dispatcher]
    end

    subgraph Security["Security Layer"]
        AL["Allowlist — static match arms only"]
        RL["Rate Limiter — token bucket per command"]
        ST["State Machine — FreezeState enum"]
    end

    subgraph Handlers["Command Handlers"]
        HP[guest-ping]
        HI[guest-info]
        HO[guest-get-osinfo]
        HN[guest-network-get-interfaces]
        HFS[guest-get-fsinfo]
        HFF["guest-fsfreeze-*"]
        HS[guest-shutdown]
    end

    subgraph Kernel["Kernel Interface — FFI shim"]
        KI["ioctl wrapper — open and verify the mountpoint; FIFREEZE FITHAW FITRIM on that descriptor"]
        KS["shutdown wrapper — reboot syscall"]
    end

    subgraph Logging["Structured Logging"]
        LOG["tracing and tracing-subscriber — JSON to stderr"]
    end

    CH --> FD --> RPC
    RPC --> AL
    AL -->|allowed| RL --> ST --> Handlers
    AL -->|denied| FE
    Handlers --> KI
    Handlers --> KS
    Handlers --> FE
    FE --> CW
    Handlers --> LOG
    AL --> LOG
```

### 4.2 State Machine — Freeze State

fsfreeze operations must be serialised. qeminga tracks freeze state explicitly:

```mermaid
stateDiagram-v2
    [*] --> Thawed : no recovery marker
    [*] --> Frozen : recovery marker present

    Thawed --> Freezing : guest-fsfreeze-freeze received
    Freezing --> Frozen : eligible filesystems processed without hard error
    Freezing --> Thawed : hard error, auto-rollback completes
    Freezing --> Thawed : nothing frozen and nothing held (empty or entirely skipped plan)
    Freezing --> Thawing : operation deadline expired or thaw requested; frozen targets recovered

    Frozen --> Thawing : guest-fsfreeze-thaw received
    Frozen --> Thawing : watchdog deadline reached
    Thawed --> Thawing : guest-fsfreeze-thaw recovery drain
    Thawing --> Thawed : FITHAW drain completes; recovery marker removed
    Thawing --> Frozen : unrecoverable thaw failure; retain recovery marker

```

Before a freeze, qeminga builds a mount plan from `/proc/self/mountinfo`. It selects only local, device-backed, freezable filesystems; excludes pseudo and network mounts; and de-duplicates bind mounts by filesystem identity. `guest-fsfreeze-freeze-list` is intersected with this plan. This avoids attempting to freeze mounts that can hang or are never expected to implement `FIFREEZE`.

Mount order is load-bearing: the freeze plan is traversed in reverse mount order so nested mounts are frozen deepest-first; thaw traverses it forward. Before the first `FIFREEZE`, qeminga switches audit output to the freeze-safe ring and creates the recovery marker described in §4.4. If marker creation fails, it performs no freeze ioctl. The walk is owned by a freeze *operation* (§4.4 "Operation deadline"), not by the request that started it: each target's `FIFREEZE` is a tracked blocking task of its own, a completed target's descriptor is published before the next target is authorised, and the operation has a deadline after which no further target is frozen and the completed ones are thawed while a blocked call is still awaited.

A pathname names whatever is mounted there *now*, not the superblock the plan recorded: a mount placed over a planned mountpoint after the plan was built would hide it. Every ioctl therefore goes through a descriptor that the kernel shim opened on one of the target's mountpoints and verified with `fstat(2)` against the planned `(major, minor)`; a mismatch is not the filesystem's answer and is never treated as one. The plan keeps every mountpoint of a superblock (the first names it, the others are its aliases) so a hidden first pathname is retried through an alias, and the descriptors a freeze opened are held until their drain completes, so a thaw in the same process reaches the filesystem that was frozen whatever its pathnames lead to by then. After a restart no descriptor survives: recovery goes by the pathnames and their aliases, and a planned superblock that none of them opens on is reported as unreachable with the recovery state retained, never as thawed.

**Errno handling during freeze:**
- `EOPNOTSUPP` — the filesystem does not implement freeze (e.g. tmpfs, proc). Counted as skipped, not as frozen.
- `EBUSY` — the superblock is already frozen. This is non-fatal (for example, a concurrent freezer may hold it) and does **not** increment the freeze result: only successful `FIFREEZE` calls count as frozen by qeminga. In the default **sole-freezer mode** (`[agent] freeze_ownership_dir` unset), it is retained in the thaw plan by deliberate compatibility policy (its descriptor is held and drained with the operation's own targets), and because nesting depth is unknowable during recovery, a recovery drain ("Thaw scope", below) drains all planned filesystems, including on a host-requested thaw while `Thawed`; a concurrent in-guest freezer is therefore unsupported unless cooperative freeze ownership is configured. In **cooperative multi-freezer mode** (`[agent] freeze_ownership_dir` set, below; OQ-11, #69), `EBUSY` on a freshly acquired claim indicates an unannounced foreign freeze (the fresh claim is released immediately and the target is **not** retained), while `EBUSY` on a pre-existing `qeminga` claim (`AlreadyOwnedBySelf`) is retained for recovery.
- Any other errno, or a target none of whose mountpoints opens on its planned superblock — treated as a hard error. All previously processed filesystems are thawed immediately in forward order through the descriptors the freeze opened; the recovery marker remains until the drain completes.

**Zero-work operations:** an operation that ends with no target frozen, no descriptor held (no `EBUSY` target retained for the drain), nothing uncertain and no worker outstanding has nothing to recover: it removes the marker and settles `Thawed` with the reply `0`, never `Frozen` with a watchdog armed and the gate closed on nothing. This covers an empty plan (no eligible filesystem, or a `guest-fsfreeze-freeze-list` that matches nothing) and a plan every target of which was skipped. `0` alone is not the criterion: an `EBUSY` target, a lost worker, an incomplete drain or a marker that cannot be removed keeps the conservative state, and in the last case the reply is a `GenericError` reporting that the marker could not be removed and stays retained (without disclosing the marker path, §5.9) rather than a `0` that reads as a clean settlement.

**Coverage:** the reply to `guest-fsfreeze-freeze-list` is the number of distinct superblocks, among those the requested mount points name, on which this operation's `FIFREEZE` succeeded, and nothing else (C-12, AC17). A requested mount point names exactly one thing: the superblock the pathname leads to *now*, resolved as the kernel resolves the path, from the root mount along the pathname's components, crossing into whatever `/proc/self/mountinfo` (mount ids and parents) shows attached at each point: a mount stacked on another, a mount moved over a newer one, a mount placed over a plain directory above another mount point are all followed, and the order of the table decides nothing. It never names a superblock whose mount point is hidden, by a mount over it or over any directory above it (that superblock is named by the mount points it is still visible at, if any), so one requested name selects at most one superblock. The table is indexed once per request and each distinct name resolved once, so a request costs the request plus the table, never their product (§5.10). The freeze then opens a selected superblock on the requested name and on nothing else, and the opened directory is verified to be on that superblock: a name that leads elsewhere fails the operation rather than being rescued by an alias, so the coverage a count certifies is the coverage of the names the controller gave. Aliases serve the recovery drain, which reaches and recovers a superblock through every mount point it has, hidden ones included ("Thaw scope", below). A requested path outside the plan, a target the kernel does not freeze (`EOPNOTSUPP`) and a superblock another freezer already holds (`EBUSY`, not this operation's freeze under the single-freezer assumption) are all left out of the count, and two names of one superblock (a bind alias) count it once. A planned target that cannot be reached at all (none of its mount points opens on its superblock) is not a lower count but a failed operation: the completed targets are rolled back and the request is answered with a `GenericError`, so the controller is never left to infer that failure from arithmetic. A backup controller that needs given filesystems protected therefore requests exactly one mount point per required superblock (`guest-get-fsinfo` lists every mount point with an opaque per-superblock identifier in `name`; entries sharing `name` are one superblock) and accepts the result only when the count equals the number requested: any shortfall means a required target is missing, unsupported, unmatched or held by someone else, and the controller fails closed rather than guessing which. The agent does not narrow its own filesystem allowlist for this and discloses nothing beyond the count (or, on error, a fixed host-facing reason, recovery state and counts; §5.9); the rest of the controller protocol (the validity of the interval the freeze protects) is §4.5.

Thaw is not idempotent at the kernel level. Multiple successful `FIFREEZE` calls can require multiple `FITHAW` calls, and a prior agent or another freezer can hold an unknown nesting depth. For each eligible mountpoint, including an `EBUSY` entry retained above, qeminga issues `FITHAW` until it returns an error, counting a filesystem at most once when at least one call succeeds. A drain is complete only when that error is the ioctl's own answer and a documented end: `EINVAL` (the filesystem is not frozen) or `EOPNOTSUPP` (it cannot freeze at all). Any other outcome leaves the target possibly frozen, because Linux keeps a filesystem frozen when its unfreeze fails, and an error from before the ioctl (a mountpoint that cannot be opened, or one that opens on another superblock) means no `FITHAW` was issued at all, whatever its errno: the remaining targets are still drained, then the failure is reported as unrecoverable, with the recovery marker and the frozen gate retained (`Thawing → Frozen`, and the same rule for the rollback of a failed freeze). A thaw received while qeminga believes it is `Thawed` still performs this recovery drain rather than returning a no-op. Discovering the targets and draining them are separate steps: the descriptors this process holds from its freeze are drained, and released, even when the mount table cannot be read (`EMFILE`, which those very descriptors may have caused, is the typical case), so a thaw always does the recovery work it already has the means for; the read failure is then reported as unrecoverable with the marker retained, because filesystems frozen by an earlier instance could not be discovered, and the next attempt completes the recovery.

**Guest target policy (`[agent] freeze_allowed_mountpoints`, #63):** by default (`freeze_allowed_mountpoints` omitted), qeminga accepts any host-supplied mount selection and whole-guest requests cover every eligible local superblock. When the guest sets `[agent] freeze_allowed_mountpoints = [...]` in `/etc/qeminga/config.toml` (a list of canonical absolute mount point paths, empty allowed), the guest policy is enforced **before** mount-table lookup:
- For `guest-fsfreeze-freeze-list` with an explicit `mountpoints` array, every host-supplied name not present verbatim in `freeze_allowed_mountpoints` (including unauthorized bind aliases of an allowed superblock) is discarded before lookup. Mixed selections freeze and count only the authorized subset. When the effective selection is definitively empty (explicit `mountpoints: []`, an allowlist admitting none of the requested names, or `freeze_allowed_mountpoints = []`), admission checks (freeze gate, rate limit, `begin_freeze`) still run, and the request then settles immediately back to `Thawed` with the guest-independent reply `0` without reading `/proc/self/mountinfo`, touching the recovery marker, or issuing any kernel `open`/`FIFREEZE` calls.
- For whole-guest `guest-fsfreeze-freeze` and `guest-fsfreeze-freeze-list` with `mountpoints` omitted, the selection narrows to `freeze_allowed_mountpoints` so unprovisioned superblocks are neither frozen nor counted.
- Tracked thaws drain only the descriptors this process holds. Recovery thaws requested while `Thawed` restrict discovery to superblocks **currently visible** at `freeze_allowed_mountpoints` (at most one visible superblock per configured path, never hidden historical occupants beneath an overmount or unprovisioned superblocks) and never remove any marker — **only** when `Marker::probe()` confirms marker absence via `ENOENT`. Both startup and thaw treat any indeterminate `fstatat` error (anything other than `ENOENT`) pessimistically as a recovery obligation rather than confirmed absence.
- Because v1's `/run/qeminga/frozen` marker carries no target identities or policy version, marker / uncertain-worker recovery (`Frozen` + `ThawScope::Discovery`, or a `Thawed` drain that detects a present or indeterminate marker) drains every eligible superblock under v1's sole-freezer assumption before removing the marker — including hidden historical occupants via aliases and targets removed by a narrowed config — so narrowing `freeze_allowed_mountpoints` across a crash can never strand a previously frozen superblock (per-target ownership in OQ-11 / #69 removes broad discovery once a second freezer is supported). On the wire, however, restricted recovery filters counts (in both success and error replies) strictly to superblocks **currently visible** at `freeze_allowed_mountpoints`: retained handles that disappeared on a fresh rescan or cannot have their current visibility verified because `/proc/self/mountinfo` is unreadable (`EMFILE`, etc.) are still drained for guest recovery while suppressing their wire count and collapsing any target error on them to the fixed host reason until a readable mount table confirms current eligibility. Likewise, recovery failures attributable solely to excluded or unverified targets (whether unreachable, open permission denied, `FITHAW` error, or non-convergence) keep their detailed diagnostics in guest-local audit logs and collapse on the wire to a single fixed host reason (`"recovery did not complete; filesystem may still be frozen"`), while failures on targets verified as currently policy-authorized retain their specific host-safe failure class.

**Thaw scope:** which filesystems a thaw must drain depends on what is known about them. The thaw of a freeze operation this process completed, with no target's outcome unknown, drains exactly what the operation published: the descriptors of the targets it froze and of the `EBUSY` targets it retained, each opened and verified against its superblock at freeze time. No mount table is read for it and no other superblock is touched: one the operation never froze, whether hidden under a mount over its ancestor (`directory_overmount.txt`: A, reachable by no pathname while B covers `/data`, when the request froze C through `/data/nested`) or simply outside a `guest-fsfreeze-freeze-list` request, is not its obligation and cannot hold its thaw, so the marker goes as soon as the held descriptors are drained and the next cycle is admitted. Everything else is a *recovery drain* and discovers its targets through the mount table, every eligible superblock by its pathnames and aliases (with confirmed-marker-absent `Thawed` recovery drains scoped to currently visible `freeze_allowed_mountpoints` when configured, and marker recovery drains filtering wire counts and excluded-only failure reasons to currently visible `freeze_allowed_mountpoints`), as the paragraph above describes: a thaw after a restart (no descriptor survives), a thaw received while `Thawed`, and the thaw left by an operation whose outcome is uncertain (a freeze worker, a recovery drain, a rollback or a thaw's own drain task lost: a target may be frozen with no descriptor to show for it, so the descriptors that remain are no longer evidence of complete ownership). There the conservative rule stands: a planned superblock reached by no pathname is reported unreachable (or fixed `recovery did not complete` for excluded-only failures) and the marker retained. A thaw that leaves a descriptor undrained keeps it, and its scope, for the next attempt (the watchdog's drain included); a completed thaw resets the scope to discovery, so nothing but a settled operation ever narrows a drain.

**Cooperative per-superblock freeze ownership (`[agent] freeze_ownership_dir`, OQ-11, #69):** guests that run an independent in-guest freezer (such as a guest integrity check or local backup holding `FIFREEZE`) must opt into guest-controlled per-superblock ownership by configuring `[agent] freeze_ownership_dir` to a dedicated guest-local runtime `tmpfs` directory (`03770 root:<freezer-group>`, sticky + setgid bits set, dedicated non-root `<freezer-group>` with `rwx`, no permissions for other users, distinct from `state_path`'s directory, and rejected at startup before opening the channel if on a freezable filesystem or — under `hardening = "enforced"` — if `fstatfs(2)` does not report `TMPFS_MAGIC` or those ownership/permission preconditions fail). Because each participant pins its directory descriptor at startup and per-descriptor metadata checks cannot distinguish two different compliant `tmpfs` directories, all participating services must share the **same** directory object for the lifetime of their freezes and recovery: provision it once at boot under trusted parent directories, preserve it across individual service restarts (never recreating it while claims may be live or running a participant in a separate mount namespace with a private copy), and drain all outstanding claims before moving the directory or switching ownership modes. Participation in this shared claim protocol is an explicit prerequisite for protecting a guest-owned freeze, including across crashes and restarts; an integrity checker or backup agent running outside the protocol cannot rely on cooperative mode to preserve its freezes across a crash between claim creation and `EBUSY` cleanup. Every participating freezer runs under its own OS UID in `<freezer-group>` (with `SupplementaryGroups=<freezer-group>` and `UMask=0027` on `qeminga.service` so `0640` claim files inherit `<freezer-group>` and stay group-readable while `/run/qeminga/frozen` stays `0600`) and follows one protocol through a pinned directory descriptor (`O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC`), using only syscalls already allowed by the CVM seccomp profile:
1. **Claim before `FIFREEZE`:** atomically create `<major>-<minor>` via `openat(O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC)`, write `<owner-tag>\n` (`qeminga\n` for qeminga), `fsync` the file, and `fsync` the directory before issuing `FIFREEZE`.
2. **Respect foreign and already-frozen targets:** if `<major>-<minor>` already carries a valid foreign owner tag (`OwnedByOther`), qeminga does not open the target, does not issue `FIFREEZE` or `FITHAW`, does not count it, and does not retain it. If `FIFREEZE` returns `EBUSY` on a freshly acquired claim (an unannounced freezer holds the superblock) and the worker survives, qeminga immediately releases its claim and does not retain the target (if the process crashes before handling `EBUSY`, restart recovery sees the persisted `qeminga` claim and drains that superblock, which is why all protected freezers must participate in the claim protocol). Pre-existing `qeminga` claims (`AlreadyOwnedBySelf`, verified as regular files owned by qeminga's post-drop UID) are preserved on error and retained on `EBUSY` so qeminga still recovers its own work. Fresh claims are released immediately on `EOPNOTSUPP`, unreachable open failure, `NotAuthorized` abort, or hard `FIFREEZE` error (failing closed into `Frozen` if the release itself fails).
3. **Verify once before starting each target's drain, watchdog thaw, rollback, and idle thaw:** tracked thaws, rollbacks, aborted-freeze recovery drains, automatic watchdog thaws, and discovery drains perform a read-only non-blocking per-target ownership check (`O_NONBLOCK` + exact `S_IFMT == S_IFREG` check) once immediately before starting each target's `FITHAW` drain (not between subsequent `FITHAW` calls within that target's drain loop). Once a freezer acquires a valid claim on a superblock, the cooperative protocol requires that claim to remain exclusively held by that owner until its thaw drain reaches a terminal ioctl (`EINVAL` or `EOPNOTSUPP`) and releases the claim (concurrent live ownership handoff during an active drain is not supported). qeminga never starts `FITHAW` unless the entry is currently verified as owned by `qeminga`, retains uncertain handles for retry when current ownership cannot be established, and unlinks `<major>-<minor>` (followed by `fsync` of the directory) **only** after verifying the file is still owned by `qeminga` and `FITHAW` reached `EINVAL` or `EOPNOTSUPP`. A host-requested `guest-fsfreeze-thaw` while `Thawed` with no recovery marker and no `qeminga` or ambiguous ownership entries issues zero `FITHAW` calls and returns `0`, leaving foreign freezes intact.
4. **Restart with marker and ambiguous ownership:** after a crash or restart (including post-drop startup escalation when `qeminga` or ambiguous entries exist without `/run/qeminga/frozen`), recovery scans the ownership directory (opening entries with `O_NONBLOCK` so FIFOs never block recovery) and drains **only** superblocks verified as owned by `qeminga`, never touching foreign-owned or unclaimed superblocks. If directory enumeration itself fails (for example, exceeding the 4096-entry directory limit or hitting a `readdir` error), recovery still walks mounted targets from `/proc/self/mountinfo`, individually verifies each target's claim via direct `openat`, and drains every reachable `qeminga`-owned superblock (alongside any in-process held handles) while reporting the inventory failure. Whenever cooperative recovery runs with `/run/qeminga/frozen` absent (for example, an idle host thaw from `Thawed` encountering `qeminga` claims, ambiguous entries, or a directory-scan error, or a retry after markerless startup escalation), qeminga attempts to create `/run/qeminga/frozen` before draining so incomplete recovery retains an actual on-disk marker alongside `Frozen` state and the watchdog; if creating the marker itself fails, recovery still drains every reachable `qeminga`-owned superblock without touching foreign freezes, settling `Thawed` with the thawed count if the drain completes cleanly with no remaining obligations or ambiguity, or — when recovery remains incomplete — retaining `Frozen` state and the watchdog, reporting `"state frozen, marker unavailable"` instead of falsely claiming a retained marker, and relying on startup's independent ownership-directory probe on restart. Corrupt, empty, symlinked, non-regular (FIFOs, sockets, directories), unreadable, oversized, stray, or spoofed-UID entries, missing `qeminga`-owned superblocks, or ownership I/O errors fail closed: recovery still drains every reachable `qeminga`-owned superblock without touching foreign freezes, retains `/run/qeminga/frozen` (when present or created), uncertain handles, and `Frozen` state (with watchdog armed), and reports only fixed host-safe reasons without paths, device numbers, or foreign owner tags (§5.9). Without `freeze_ownership_dir` configured, the default sole-freezer restriction above continues to apply.

### 4.3 Request Lifecycle

```mermaid
sequenceDiagram
    participant H as Hypervisor
    participant C as Channel (virtio)
    participant D as Dispatcher
    participant A as Allowlist
    participant R as Rate Limiter
    participant X as Handler
    participant K as Kernel

    H->>C: newline-framed JSON-RPC request (0xFF flush sentinel for guest-sync-delimited)
    C->>D: raw bytes (max 64 KiB)
    D->>D: serde_json::from_slice()
    D->>A: CommandRequest { id, method, params }
    alt method not in allowlist
        A-->>D: Err(CommandNotFound)
        D-->>C: JSON-RPC error response
    else method allowed
        A->>R: check rate limit
        alt rate limit exceeded
            R-->>D: Err(RateLimitExceeded)
            D-->>C: JSON-RPC error response
        else within limit
            R->>X: dispatch(params)
            X->>K: syscall / ioctl
            K-->>X: result
            X-->>D: CommandResponse (omitted for guest-shutdown: success-response false)
            D-->>C: JSON-RPC success response (suppressed for guest-shutdown)
        end
    end
```

### 4.4 Freeze Watchdog and Crash Recovery

A per-freeze watchdog runs as a cancellable async task. It ensures that a hypervisor crash or a network partition mid-snapshot does not leave the guest permanently frozen.

**Arming:** the watchdog is armed when the state transitions to `Frozen`. Its deadline is `now + fsfreeze_idle_timeout_secs`.

**Refreshing:** any `guest-fsfreeze-status` request received while `Frozen` resets the deadline to `now + fsfreeze_idle_timeout_secs`. This lets a live backup orchestrator hold the freeze open by polling, while a dead one loses it.

**Hard cap:** the deadline is capped at `arm_time + fsfreeze_max_timeout_secs` regardless of status heartbeats. A legitimately long backup that exceeds `fsfreeze_max_timeout_secs` will be auto-thawed; this is preferable to hanging indefinitely.

**Cancellation and races:** the watchdog waits with `tokio::select!` on its deadline, a refreshed deadline signal, and a cancellation signal. A normal thaw atomically claims the `Thawing` transition and signals cancellation; if the deadline wins, the watchdog claims that transition instead. `spawn_blocking` handles are never treated as cancellable.

**Blocking requirement:** only the `FIFREEZE` and `FITHAW` ioctls run through `spawn_blocking`; the timer, refresh, cancellation, and state transition remain on the async runtime. The watchdog hands its thaw drain to `spawn_blocking` only after it wins the state transition.

**Operation deadline (OQ-8, T6.1):** the watchdog bounds the time spent in `Frozen`, from the moment the freeze walk has completed, and it is re-armed on every entry into that state (after a failed thaw included). The walk itself is bounded separately, because `FIFREEZE` waits for the filesystem's writers and performs its own sync, the call cannot be interrupted, and abandoning its `spawn_blocking` handle would let a late completion freeze a target after the caller had given up. A freeze request therefore starts an *operation* that owns the walk independently of the request and of the channel. Preparation (mount table, marker) and every `FIFREEZE` run as tracked blocking tasks, one target at a time, and a completed target's verified descriptor is published before the next target is authorised. The operation's deadline is immutable, `fsfreeze_operation_timeout_secs` from the moment the request entered `Freezing` (omitted, the key derives `min(60, fsfreeze_max_timeout_secs)`, §8.2); queueing and preparation count against it and heartbeats do not extend it. The abort decision, a pending thaw request or the deadline read from one clock shared by the coordinator and its workers, is taken at every boundary: before each target is authorised, by the worker right before its ioctl, while a worker is awaited (the abort is polled ahead of a completion, so a chain of ready completions cannot postpone a pending abort), and before a successful completion is committed, so a completion arriving after the deadline enters recovery and is never published as `Frozen`. The worker's check is its last opportunity, not a boundary with the syscall: a worker past it is owned, and whatever it returns is recovered. When the abort commits (exactly once): no further target is authorised, the state moves `Freezing → Thawing` (the freeze token is consumed, so a late completion can never publish `Frozen`, and `Phase::Recovering` is published before the reply is sent), the request receives its single reply (a `GenericError` with a fixed cause that never interpolates the configured timeout duration, whether preparation or a `FIFREEZE` is in flight without naming the target, the count frozen so far, and accurate recovery state — reporting pending recovery without claiming a retained marker while preparation is unresolved, and `state thawing, marker retained` once preparation has established the marker; guest-local diagnostics still log the in-flight target and configured timeout, §5.9), and the completed targets are drained on a blocking task of their own, independent of the worker still blocked in `FIFREEZE`. Every authorised worker is awaited to its end: a late success or `EBUSY` is drained through the descriptor it opened, a late error needs no recovery, a lost worker leaves its target uncertain. The operation settles only when no worker is outstanding and every published descriptor has been drained: complete → marker removed, finalisation, `Thawed`; a drain incomplete or the marker not removable → `Frozen`, marker retained, the watchdog armed as on any entry into `Frozen`, the incomplete descriptors kept for it. The operation retires its registration by identity before the terminal state is published, so whoever observes that state finds the slot released, a successor can only be admitted afterwards, and the old operation's cleanup can never touch it; the audit finalisation always completes before `Thawed` admits a new freeze. Until then the marker (once created), the frozen command gate (status answers `frozen`) and the freeze-safe audit mode remain, another freeze is refused, a thaw joins the operation rather than draining anything itself (it requests the abort and is answered at once, conservatively, using fixed `"abort accepted, recovery pending"` wording across the entire unsettled window — preparation, abort transition, recovery draining, and finalisation after marker removal — together with whether preparation or a `FIFREEZE` is in flight without naming the target and the thawed count so far, avoiding stale state or marker claims: it never waits on a drain, which could be blocked, and never reports a complete thaw while a call can still freeze a target; the host learns the outcome from `guest-fsfreeze-status`), and a stop or a terminal channel error waits for the settlement like any other exit (§5.7). Capacity is explicit: one operation at a time, and per operation at most one freeze worker, one recovery drain and the preparation task. The guarantee holds while the coordinator and the relevant kernel calls make progress: an overdue `FIFREEZE` no longer prevents the recovery of the targets completed before it. It is not a promise that a wall-clock deadline makes an unresponsive kernel or device writable: the deadline bounds the agent's reaction, not the completion of the kernel call, and a `FITHAW` that blocks still holds its drain (and the operation) until it returns; isolating several simultaneously stuck thaws from one another is the part of OQ-8 left open. For the same reason the operation deadline's relation to the hard cap (§8.4) bounds when the agent stops authorising work, not the total time a recovery can take.

**Recovery marker:** `state_path` is an atomically-created marker on an unfreezable runtime filesystem (default `/run/qeminga/frozen`). The service manager provisions `/run/qeminga` before startup (§8.4). qeminga opens that directory once at startup, resolving the configured path as the kernel does, checks the device it is on against the freeze plan (§8.2), and keeps the descriptor: the marker is created with `openat(dirfd, ..., O_CREAT|O_EXCL)`, `fsync`ed before the first `FIFREEZE`, and removed with `unlinkat(dirfd, ...)` only after a complete thaw drain, so a later change to the pathname (a symlink, a rename, a mount placed over it) cannot redirect a marker operation to another filesystem. A startup that finds the marker enters `Frozen` recovery mode, defers normal log and pid-file creation, keeps using the in-memory audit buffer, and accepts only the frozen-safe command set until thaw succeeds. A reboot clears the default `/run` marker and resets the kernel freeze state together; an external thaw can still leave a stale marker, which qeminga treats pessimistically because an unnecessary thaw is safer than proceeding while a filesystem might be frozen. This also recovers from `SIGKILL`, a seccomp kill, or a panic during freeze.

### 4.5 Snapshot Controller Contract

A successful freeze reply is not a snapshot barrier of indefinite length, and `"frozen"` from `guest-fsfreeze-status` is not a readiness certificate. This section states what the replies mean and the one protocol a backup controller is supported to build on them (#43 §1); the reference controller in `tests/controller_contract.rs` is the executable form of it.

**What the agent promises.** The reply `N` to `guest-fsfreeze-freeze-list` says that, at the moment the reply was sent, this operation's `FIFREEZE` had succeeded on `N` distinct superblocks among the requested mount points (§4.2 "Coverage"), and that the watchdog lease of §4.4 was running: an idle timeout of `fsfreeze_idle_timeout_secs`, reset by every `guest-fsfreeze-status`, under a hard cap of `fsfreeze_max_timeout_secs` from the moment `Frozen` was published. When either expires the agent thaws on its own; a status heartbeat extends the idle timeout and nothing extends the cap. `guest-fsfreeze-status` answers `frozen` in `Freezing`, `Frozen` and `Thawing` alike (C-7): it is a liveness signal and the heartbeat, not a statement that the required filesystems are protected. The reply `M` to `guest-fsfreeze-thaw` counts the planned superblocks on which at least one `FITHAW` succeeded in that thaw, which under the single-freezer assumption of §4.2 is exactly the set still frozen when the thaw ran.

**The protocol.** One cycle protects one consistency point; a controller runs it as follows.

1. *Discover.* `guest-get-fsinfo` lists only mounts that are both currently visible at their own mount point in the mount tree (reusing the same visibility resolution as `guest-fsfreeze-freeze-list`, omitting rows hidden beneath a stacked, moved, or ancestor overmount; a non-empty mount table with no recognizable `/` root returns a fixed error rather than silently replying `[]`) and valid UTF-8, so every advertised `mountpoint` round-trips byte-exact to its row in `guest-fsfreeze-freeze-list` without lossy `U+FFFD` collisions. A filesystem whose mount point is non-UTF-8 (or covered) is advertised through any visible valid-UTF-8 bind alias; one with no visible valid-UTF-8 mount point is omitted from `guest-get-fsinfo` and cannot be selected by `guest-fsfreeze-freeze-list`. Full-guest `guest-fsfreeze-freeze` stays byte-exact and can still freeze an omitted eligible filesystem when a raw non-UTF-8 directory path still reaches that superblock; if every alias of a planned filesystem is covered by overmounts, `open_target` exhausts its verified opens and the freeze returns an error. Size collection keeps the `/proc/self/mountinfo` descriptor open across the walk, opens each advertised mount point once with a metadata-only descriptor (`O_PATH | O_NOFOLLOW | O_CLOEXEC`, preserving sizes on regular-file bind mounts and avoiding activating an untriggered terminal autofs mount), verifies both superblock device and mount ID (`statx(2)` with `AT_EMPTY_PATH | AT_STATX_DONT_SYNC` and `STATX_MNT_ID` on Linux 5.8+, falling back to a bounded 4 KiB read of `/proc/self/fdinfo/<fd>` on stock Linux 5.4–5.7) against the inventory row, calls `fstatfs(2)` on that descriptor, and polls the open `mountinfo` descriptor with non-blocking `ppoll(POLLPRI)` (latched on first change) before and after each target, omitting sizes if device or mount ID differs, cannot be verified, or the mount namespace changed during the sample (so a racing replacement — including another XFS project-quota bind mount on the same `st_dev`, even after unmount-and-rebind mount-ID recycling, or a FUSE/network mount — never attributes another mount's sizes). Each advertised superblock gets an opaque identifier (`fs-1`, `fs-2`, …) in `name` rather than the raw mount source (so FUSE or network mount sources that may embed credentials, and kernel device numbers, never leave the guest). Each `fs-N` identifier is valid only within that single inventory reply — the map is rebuilt in mount-table order on each call, so removing an earlier mount can assign an old number to a different filesystem — so controllers group visible aliases sharing a `name` within one reply, pick one mount point per required superblock (never requesting an alias twice), and carry provisioned mount paths rather than `fs-N` identifiers across requests. A mount point names the superblock mounted at it now and nothing else (§4.2 "Coverage"): a superblock hidden by a mount over its former mount point is named by the mount points it is still visible at, so one requested name can never count for two superblocks, and a name that leads nowhere counts for none. Under the data-protection profile (§5.9) `guest-get-fsinfo` is disabled and this step does not go through the guest at all: the required mount points are provisioned to the controller by the deployment (the same trusted configuration that chose the profile and the guest's filesystem layout), one per required superblock, and steps 2 to 5 are unchanged. Discovery is a convenience, never a source of trust: a provisioned or discovered mount point that leads nowhere, is hidden, or names an unsupported filesystem is a shortfall in step 2 and the cycle is rejected. **Mount-binding assumption (v1):** if the guest replaces the mount at a required path with another eligible filesystem between provisioning or discovery and the freeze, `guest-fsfreeze-freeze-list` builds a fresh plan and verifies the replacement against that plan, so both freeze and thaw can still return the requested count while the originally required volume stayed writable (reply-local `fs-N` identifiers cannot detect this). For v1, the guest must keep each required mount path bound to its intended volume from provisioning or discovery through the freeze, or invalidate the cycle when the binding changes; tolerating remounts would require guest-validated volume identity or a topology generation.
2. *Freeze.* `guest-fsfreeze-freeze-list` with those mount points, under a client-side timeout of at least `fsfreeze_operation_timeout_secs` plus a margin. An error, a timeout, or a count different from the number requested is a rejection: the controller sends a thaw regardless, waits for `guest-fsfreeze-status` to answer `thawed`, and starts no new cycle before that.
3. *Cut.* The controller sends `guest-fsfreeze-status` at least every third of `fsfreeze_idle_timeout_secs`, measured from the instant the freeze request was *sent* (the agent's lease started no earlier than that, so this is conservative), requires every answer to be `frozen`, and establishes the consistency point of every required volume. The whole cycle, from the freeze request to the thaw reply, must fit inside `fsfreeze_max_timeout_secs` measured the same way; a controller whose cut cannot finish inside that budget stops cutting and proceeds to the thaw.
4. *Thaw.* `guest-fsfreeze-thaw`. An error is a rejection. A count different from the number requested is a rejection: fewer means a required superblock was no longer frozen when the thaw ran (the lease expired, a guest reboot, an external thaw), so the interval was not continuously protected; more means another freezer was at work and the assumption the count rests on does not hold.
5. *Verdict.* The consistency points established in step 3 are quiesced only when steps 2 and 4 both held and the thaw reply arrived inside the budget of step 3: a matching count says the kernel was still frozen when the thaw ran, not that it was this cycle's lease that held it (an agent restart re-arms the cap from its recovery, §4.4), so a reply past the budget is a rejection whatever the count. Copying or uploading an established snapshot happens after step 4 and is not bound by the lease; a verdict, once reached, is not revisited because a later upload ran long.

**Rules the protocol depends on.** Exactly one freeze per cycle: a controller never sends a second freeze to "extend" a lease, and a cycle that needs to be retried is a new cycle whose snapshots are taken again. A result is rejected whenever continuity cannot be established, not only when a failure is observed: a timed-out freeze, a lost connection or an agent restart before the freeze reply arrived, a thaw error, a thaw count that does not match. The thaw count is what ties the verdict to the original operation rather than to "some freeze being active": the watchdog's drain thaws every superblock the operation froze completely (`FITHAW` until the kernel answers "not frozen", §4.2), so once the lease has expired no requested superblock can be counted by the controller's later thaw; an agent restart while frozen changes nothing the kernel holds (the marker puts the new instance into recovery, and the thaw counts the same superblocks), whereas a guest reboot thaws everything and leaves the count at zero; and a second freeze cannot be admitted while an operation is unresolved (§4.4), so a freeze that is under way cannot be replaced under the controller's feet. What the count cannot see is a freeze issued by another party between the expiry and the controller's thaw; that is the single-controller assumption, stated as a limitation and the reason an opt-in operation identity is proposed rather than implied (OQ-9 in `docs/tasks.md`).

**Confidentiality of freeze counts (#63).** Controller provisioning (telling the host backup controller which mount points to request) is distinct from policy enforced by the guest agent. With `[agent] freeze_allowed_mountpoints` unset (the default in both `packaging/config.toml` and `packaging/config-data-protection.toml`), the guest explicitly authorizes the host to learn distinct-superblock coverage counts for host-named mount points and aggregate whole-guest counts even when `[features] information = false` and `fstrim = false` (a zero count stays ambiguous between unmounted, ineligible, and unfreezable, and ordinary file contents are never disclosed; pinned by `default_data_protection_profile_permits_host_named_and_whole_guest_freeze_counts` in `tests/controller_contract.rs`). A TEE deployment that promises to conceal unprovisioned mount-point eligibility from an untrusted host must enforce guest-owned target policy by setting `[agent] freeze_allowed_mountpoints = [...]` in `/etc/qeminga/config.toml` (§4.2, §5.9) so unauthorized mount names and aliases are discarded before mount-table lookup and always return the guest-independent count `0`.

**What a cycle's thaw touches.** The thaw of a cycle drains what its freeze published and nothing else (§4.2 "Thaw scope"): a superblock the cycle never froze, whether hidden under a mount over its ancestor or outside the request, is not its obligation and cannot hold its thaw, so a cycle over a table that hides a filesystem still finalises (marker removed, `Thawed`) and the next cycle is admitted. The drain that discovers every planned superblock through the mount table is the recovery's: after a restart, for a thaw sent to a `Thawed` agent, and after an operation whose outcome is uncertain; there a planned superblock reached by no pathname keeps the marker, and a controller that meets it treats the guest as needing an operator.

**Timing assumptions, stated conservatively.** Heartbeat period at most a third of the idle timeout; cycle budget under the hard cap by a margin covering the freeze walk and the thaw drain (the operation deadline of §4.4 bounds the former; a `FITHAW` that blocks is OQ-8); both measured from the send of the freeze request on the controller's clock. A controller that misses a heartbeat may lose the lease and is told so by the thaw count; a controller that keeps heartbeating past the cap is thawed at the cap and told so by the thaw count. Neither can be mistaken for a quiesced interval.

---

## 5. Security Design Decisions

### 5.1 Static Allowlist via Match Arms

The dispatcher maps each incoming method string through a single static `match` (`Command::from_method`) into an exhaustive `Command` enum, and every subsequent per-command policy check — guest feature enablement (shared with `guest-info`), rate-limit class, session lane (`Command::lane`), reply suppression, sync sentinel, and handler invocation — is an exhaustive `match` on `Command` with no wildcard default, while the frozen-safe gate (`Command::is_frozen_safe`) is derived exhaustively from the four `Kind` lane values (`Kind::Control | Kind::Thaw` vs. `Kind::Freeze | Kind::Ordinary`) so lane assignment and freeze-gate admission always agree. There is **no dynamic dispatch table**, no plugin loader, and no way to register new handlers at runtime. Adding a command requires a source-code change, an explicit policy choice at every exhaustive `match`, a code review, and a new release.

```rust
// Sketch — see src/handlers/mod.rs and src/dispatch.rs for full implementation
let cmd = Command::from_method(req.method.as_str())
    .ok_or_else(|| Error::CommandNotFound(req.method.clone()))?;
if !cmd.is_enabled(&config.authority()) {
    return Err(Error::Disabled(req.method.clone()));
}
limiter.check(cmd.rate_class())?;
if state.is_frozen_for_gate() && !cmd.is_frozen_safe() {
    return Err(Error::Frozen);
}
match cmd {
    Command::Ping                 => handlers::ping::handle(ctx, req),
    Command::Info                 => handlers::info::handle(ctx, req),
    Command::Sync                 => handlers::sync::sync(ctx, req),
    Command::SyncDelimited        => handlers::sync::sync_delimited(ctx, req),
    Command::GetOsInfo            => handlers::osinfo::handle(ctx, req),
    Command::NetworkGetInterfaces => handlers::interfaces::handle(ctx, req),
    Command::GetFsInfo            => handlers::fsinfo::handle(ctx, req),
    Command::FsfreezeStatus       => handlers::fsfreeze::status(ctx, req),
    Command::FsfreezeFreeze       => handlers::fsfreeze::freeze(ctx, req),
    Command::FsfreezeFreezeList   => handlers::fsfreeze::freeze_list(ctx, req),
    Command::FsfreezeThaw         => handlers::fsfreeze::thaw(ctx, req),
    Command::Fstrim               => handlers::fstrim::handle(ctx, req),
    Command::Shutdown             => handlers::shutdown::handle(ctx, req),
    Command::SuspendRam           => handlers::suspend::handle(ctx, req),
}
```

### 5.2 Input Size Limits and Resynchronisation

The frame decoder enforces three hard limits before handing data to the JSON parser:

1. **Frame length:** 65,536 bytes maximum per JSON-RPC message. An oversized frame is not silently dropped — the decoder enters a **discard-until-newline** state, consuming and discarding bytes until the next `\n` frame delimiter is found before resuming normal operation. This prevents the tail of an oversized blob from being parsed as the next command. The `0xFF` sentinel byte in a `guest-sync-delimited` request also forces an exit from the discard state.

2. **JSON nesting depth:** `serde_json` is configured with a maximum nesting depth of **32 levels**. Deeply nested objects are a common amplification vector for recursive-descent parsers.

3. **String field length:** individual JSON string values are capped at **4,096 bytes** via a custom deserialiser visitor, preventing memory exhaustion from a single oversized string that stays within the overall frame limit.

Before an audit record is created, the attacker-controlled method name is projected to at most 64 UTF-8 bytes at a character boundary. Longer names record that prefix, the original byte length, and a fixed-size digest instead of the full value. Audit fields are always JSON-serialised strings, never interpolated into a log format string.

### 5.3 Rate Limiting

Each command class has a per-minute quota enforced by a token-bucket limiter:

| Command class | Quota | Notes |
|---|---|---|
| `guest-ping`, `guest-sync*` | 120 / min | |
| `guest-get-*`, `guest-network-get-interfaces` | 30 / min | |
| `guest-fsfreeze-freeze`, `guest-fsfreeze-freeze-list` | 10 / min | Freeze is rate-limited |
| `guest-fsfreeze-status`, `guest-fsfreeze-thaw` | **unlimited** | **Thaw is never rate-limited.** A frozen filesystem must always be thaw-able; denying a thaw would make the agent's own DoS control the DoS. |
| `guest-fstrim` | 5 / min | |
| `guest-shutdown`, `guest-suspend-ram` | 2 / min | Decorative — a host that can call shutdown can also cut power; rate limit is a last-resort circuit-breaker, not a meaningful defence. |

**While the agent is in `Frozen` state**, only the frozen-safe command set is accepted regardless of rate-limiter state: `guest-fsfreeze-status`, `guest-fsfreeze-thaw`, `guest-ping`, `guest-sync`, `guest-sync-delimited`, and `guest-info`. All other commands are rejected with `{"error": {"class": "GenericError", "desc": "filesystems are frozen; retry after thaw"}}` until the filesystems are thawed. `GenericError` is a valid QAPI error class and accurately states that the command is known but unsafe in the current lifecycle state; qeminga intentionally does not rely on upstream's implementation detail of reporting these commands as absent.

### 5.4 Capability Dropping (Linux)

qeminga starts with the privilege needed to open the channel, then runs as the dedicated `qeminga` system user (UID/GID 600 by convention). Linux clears the effective capability set on a UID transition, so the order is part of the security design:

1. Attempt to open the channel once (the port is root-owned until the udev rule of §8.3 applies) and perform other pre-drop setup. A port that cannot be opened yet (`ENOENT`, or any error other than the terminal `EBUSY` of §8.4) does not hold the process here: the reopen loop of §5.7 retries after the drop, so a missing device never delays the privilege drop, the seccomp filter or the recovery watchdog of §4.4.
2. Set `PR_SET_KEEPCAPS`.
3. Call `setgroups()`, `setresgid()`, and `setresuid()` for the `qeminga` account (`setgroups` retains only `[qeminga-gid]` by default; when `[agent] freeze_ownership_dir` is configured, it preserves at most one additional non-root `<freezer-group>` GID matching the pinned directory and only when already present in the process's inherited supplementary groups from `SupplementaryGroups=`, dropping every other inherited group).
4. Re-raise the final capabilities and the temporary `CAP_SETPCAP` needed to trim the bounding set.
5. Drop every non-final capability from the bounding set, including `CAP_SETPCAP`, then clear all non-final effective, permitted, inheritable, and ambient capabilities.
6. Set `PR_SET_NO_NEW_PRIVS`, then install seccomp.

The final effective and permitted sets contain `CAP_SYS_ADMIN` and `CAP_DAC_READ_SEARCH`, plus `CAP_SYS_BOOT` only when `[features] shutdown = true` (§5.9):

| Capability | Required for |
|---|---|
| `CAP_SYS_ADMIN` | `FIFREEZE`, `FITHAW`, and `FITRIM` ioctls; it must be held in the initial user namespace |
| `CAP_SYS_BOOT` | `reboot(2)` syscall; kept only with `[features] shutdown = true` (dropped from all sets, including the bounding set, in the CVM data-protection profile, §5.9) |
| `CAP_DAC_READ_SEARCH` | Opening protected mountpoint directories for freeze/thaw |

`CAP_DAC_READ_SEARCH` is intentionally retained: `FIFREEZE` requires an fd opened on the mountpoint, and UID 600 would otherwise receive `EACCES` on a mode-0700 mountpoint and roll back the entire freeze. qeminga does not support running this path solely in a non-initial user namespace; startup fails rather than claiming freeze support that the kernel will reject.

Capability sets and the bounding set are per thread, and the drop establishes them for the thread that performs it (the `setresuid` broadcast reaches every thread's UID, the filter of §5.5 is installed for all threads, but `PR_CAPBSET_DROP` acts on the caller only). The ceiling therefore holds process-wide by construction, not by broadcast: **every thread of the process is created after the drop**, by the dropped thread, and inherits its sets. Logging starts before the drop, but only its queue; the audit writer thread (§9.1) is started right after the drop (step 5b of the startup sequence, `Startup::start_audit_writer`), records written before then wait in the bounded delivery queue, and a refusal on the way out starts the writer to report itself. The runtime's threads start after the filter. The privileged tests read `/proc/<pid>/task/*/status` for every thread (the audit writer and the blocking-pool workers among them) under both profiles and require the same UID, capability sets, bounding set, `no_new_privs` and seccomp mode on each; the installed-artifact test does the same under the shipped unit.

> **Important:** `CAP_SYS_ADMIN` is close to retaining root. It covers `mount`, `pivot_root`, `setns`, `bpf` on older kernels, and ioctls across a wide range of kernel subsystems. Running as UID 600 is defence in depth, but G6's "non-root where possible" should not be read as meaningful privilege reduction while `CAP_SYS_ADMIN` is held. The effective narrowing boundary is the seccomp filter (§5.5), not the capability drop.

### 5.5 Seccomp Filter (required under enforced hardening)

When the `seccomp` Cargo feature is compiled in **and** `[features] seccomp = true` is set in `config.toml`, qeminga installs a `SECCOMP_MODE_FILTER` policy at startup. Under the default hardening profile (§8.1) both are required and the installation must succeed in the enforcing mode, or the daemon does not serve the host.

The policy is generated as a separate, target-specific profile for `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`; it is not one hand-maintained list of syscall spellings. Shared logical operations resolve to syscall numbers valid on the target. In particular, portable profiles use `openat`, `newfstatat`/`statx`, `ppoll`, and `epoll_pwait`; x86-64-only legacy aliases such as `open`, `stat`, `lstat`, `poll`, and `epoll_wait` are included only in the x86-64 profile when an observed runtime need requires them.

Each profile covers both the multi-threaded tokio runtime and the agent's allowed commands:

| Surface | Required operations |
|---|---|
| File, metadata, and channel I/O | `read`, `write`, `readv`, `writev`, `close`, `openat`, `fcntl`, `ioctl`, `lseek`, `pread64`, `pwrite64`, `newfstatat`, `statx`, `fstat`, `getdents64`, `readlinkat`, `faccessat`, `faccessat2` (present in every profile; ordinary file writes are governed by guest Unix permissions and systemd confinement rather than seccomp, §5.9) |
| Recovery marker | `openat` with `O_CREAT\|O_EXCL`, `fsync`, and `unlinkat`; systemd creates the parent directory, so qeminga does not need `mkdirat` |
| Runtime and reactor | Memory management; `clone`/`clone3`; robust-list, thread-ID, `rseq`, futex, scheduling, and `prlimit64` support; epoll, eventfd, `pipe2`, and portable polling operations; `socketpair` restricted to `(AF_UNIX, SOCK_STREAM \| SOCK_NONBLOCK \| SOCK_CLOEXEC, 0)`, peerless `recvfrom` (`src_addr == NULL`, `addrlen == NULL`), and peerless `sendto` (`dest_addr == NULL`, `addrlen == 0`) for Tokio/mio signal delivery; signals, clocks, identity queries, and randomness |
| OS and network information (only with `[features] information = true`, §5.9) | `uname` for `guest-get-osinfo`; `statfs`/`fstatfs` for `guest-get-fsinfo`; `socket` restricted to `(AF_NETLINK, SOCK_RAW \| SOCK_CLOEXEC, NETLINK_ROUTE)`, an additional `sendto` rule restricted to `flags == 0` and `addrlen == sizeof(struct sockaddr_nl)` (12 bytes; peerless `sendto` remains in every profile), plus `bind`, `sendmsg`, `recvmsg`, `setsockopt`, and `getsockname` for the netlink exchange of `getifaddrs(3)` used by `guest-network-get-interfaces` (`socket`, the netlink `sendto` rule, and the netlink syscalls are absent when `information = false`) |
| Privileged handlers | `ioctl` restricted by request number to `FIFREEZE` and `FITHAW`, plus `FITRIM` only with `[features] fstrim = true`; `prctl` restricted to `PR_SET_NAME`; `sync` and `reboot` only with `[features] shutdown = true` (§5.9) |

**Remaining local IPC and argument-filtering limits (#67).** Even with these narrowed rules, seccomp-BPF constrains syscall numbers and register-passed scalar arguments, not pointer targets or open descriptors:
- In every profile (including `information = false`), the process can still create unnamed in-process `AF_UNIX` `SOCK_STREAM` socket pairs via `socketpair` and call peerless `sendto`/`recvfrom` (or `write`/`read`) on already-open descriptors such as the signal socketpair or the inherited journald `stderr` stream. `connect`, `accept`, `listen`, `SOCK_DGRAM` `socketpair`, and (when `information = false`) `socket`, `bind`, `sendmsg`, `recvmsg`, and peer-addressed `sendto` are denied.
- Integer arguments (`family`, `type`, `protocol`, `flags`, `addrlen`) are matched as 32-bit `dword` values matching Linux kernel `int`/`socklen_t` parameter truncation on x86-64 and aarch64; pointer arguments checked against `NULL` (`dest_addr` in peerless `sendto`, `src_addr` and `addrlen` in `recvfrom`) are matched as full 64-bit `qword` values so non-null pointers with zero low 32 bits cannot match.
- Seccomp-BPF cannot dereference user-space pointers (`sv` in `socketpair`, buffers, `sockaddr`, `msghdr`, `optval`) or inspect descriptor types or netlink message payloads. When `information = true`, `socket` is limited to `NETLINK_ROUTE` (`SOCK_RAW | SOCK_CLOEXEC`), the inventory `sendto` rule requires `flags == 0` and `addrlen == 12` (`sizeof(struct sockaddr_nl)`), and `CAP_NET_ADMIN` is dropped (§5.4, so the kernel refuses route/link-modifying netlink requests), while read-only `NETLINK_ROUTE` dumps and `sendmsg`/`recvmsg`/`bind`/`setsockopt` remain available on open descriptors.

The production default action kills the process (`kill_process`) for an unlisted syscall. Compatibility builds (`--features seccomp-log` with debug assertions enabled, `seccomp::log_mode` checks `cfg!(feature = "seccomp-log") && cfg!(debug_assertions)`) first exercise the same profile with a logging action, then the enforced profile runs the complete command matrix in CI on both supported architectures and on every dependency update. Under Cargo's standard `release` profile (`debug_assertions = false`), the filter always enforces (`kill_process`) even if `seccomp-log` is enabled, while an independent compile-time guard (`compile_error!` on `cfg!(not(debug_assertions))` in `src/lib.rs`) prevents `test-fakes` from being compiled into builds with debug assertions disabled (note that downstream Cargo profiles that override `debug-assertions` alter both predicates). The filter is installed after capability dropping and `PR_SET_NO_NEW_PRIVS`, so its installation syscall does not need to remain available afterward.

### 5.6 No `unsafe` Outside the Kernel Shim

The `kernel` module is the single location permitted to use `unsafe`. Every non-kernel module carries `#![forbid(unsafe_code)]`; CI rejects any exception outside `src/kernel/`. The kernel module is gated behind `#[cfg(target_os = "linux")]`, narrowly reviewed, and exposes only safe wrappers returning `Result<T, KernelError>`.

### 5.7 Process Failure and Channel Recovery

Release builds use `panic = "abort"` and rely on the service manager to restart the process. A panic or seccomp kill never attempts a best-effort write or thaw from an indeterminate state; the pre-freeze marker forces the restarted process into the conservative recovery path in §4.4. A graceful stop requested while frozen is deferred until thaw only when the unit's `TimeoutStopSec` exceeds `fsfreeze_max_timeout_secs` plus a thaw-drain margin (§8.4); otherwise it intentionally degrades to the forced-stop recovery path. A forced stop leaves the marker in place. Once the stop is honoured, every destructive operation has completed (the stop waits for the thaw, for the commands running, and for an aborted freeze operation to settle, §4.4); the runtime is then shut down under a short bound rather than waited on indefinitely, so an abandoned informational walk (`guest-get-fsinfo` stuck in `statfs(2)` on a dead share, itself limited in number) can never hold the process open. The same rule governs every other way out of the serving loop: a terminal channel error (an `EBUSY` on a reopen, §8.4) ends the serving, since the port is not competed for, but the process exits only once the state is `Thawed`, so a freeze it holds is released by the watchdog (§4.4, the only recovery left once no host can reach the process) and a thaw in flight completes before the runtime is torn down; the terminal error is still reported.

A session keeps three concerns apart: admission, completion and delivery. *Admission* is by lane: every command that may change the guest (a freeze, a trim, a shutdown, a suspend, a walk, an unknown method) runs in one serial lane, one at a time and in request order among themselves, so their side effects happen in the order the host asked for them and a freeze never starts while an earlier operation is still active; the frozen-safe controls (`guest-fsfreeze-status`, `guest-ping`, `guest-sync`, `guest-sync-delimited`, `guest-info`, and a frame that is answered without running anything) run beside the command in progress, at most three at once; and a `guest-fsfreeze-thaw` runs beside a freeze in progress, to reach its operation before the deadline (§4.4), and in the serial lane otherwise. A control, or a thaw while nothing but a freeze runs, is not held back by a serial command waiting ahead of it for the lane: a walk the freeze gate would refuse anyway, queued between a freeze and the thaw meant to abort it, does not delay the thaw. Every command still passes the allowlist, the feature, rate and freeze gates and produces its one audit record; the lane is decided by a side-effect-free parse before the command starts. The session's buffering is bounded end to end. The queue has eight places, each owned by one command from its frame's decoding to its reply's delivery, in request order: a reply keeps its place until the host has taken it, not merely until its handler finished; a frame decoded beyond the places (one read's worth at most) waits for one; and a command that overtakes an earlier one can never use up the place the earlier one needs to start once its lane frees, so later replies cannot wedge the queue behind a waiting command. On top of the places, a reply budget of 64 KiB is a backpressure threshold, not a ceiling: once the undelivered replies reach it nothing more is started, and nothing more is read once the finished replies reach it either, while the replies of the commands already started, and a single reply larger than the budget, are still kept whole. A peer that stops reading therefore stops being read, and the memory it can pin is the budget plus the replies of the commands that had a place when it was reached; the bounds hold back new work only, never the completion of what runs. The price is explicit: a thaw sent behind seven unanswered commands is read only once the freeze reply is out, at the latest at the operation deadline. *Completion*: every command that started is polled until it finishes, whatever the writer or a stop are doing, so a handler's continuation after its kernel work (publishing `Thawed`, finalising the audit) never waits for the host to read an earlier reply. *Delivery*: one writer emits the replies strictly in request order whatever order the commands finish in, so requests without an `id` keep their correlation and a `guest-sync-delimited` reply follows every earlier reply, which the host discards up to the sentinel (a resynchronisation therefore waits for a pending freeze reply, at most until the operation deadline); a write the host is slow to accept is resumed, never restarted, and stalls nothing but the replies behind it. A stop the state allows (`Thawed`) drains the session: nothing more is read or started, the commands running are finished, never dropped (a blocking kernel call cannot be cancelled by dropping its handler), and the session then ends, abandoning a reply the host is not accepting; if a command that was running froze the guest meanwhile, the stop is withdrawn until the thaw (C-21). Channel EOF or HUP lets the commands received finish (their side effects and audit records complete before the session ends) and discards any partial frame before the next session. Once the reactor has latched hangup closed readiness (`WRITE_CLOSED` on writes, or `READ_CLOSED` on a non-closed virtio port), the old registration terminates the departed session *before* calling `write(2)` or `read(2)`, so an undelivered reply cannot leak to a newly reconnected peer and unread bytes cannot be concatenated onto the old decoder's partial frame. Whenever the guest observes a disconnect during a session — via `VirtioHostDisconnected` at EOF, Tokio's latched `READ_CLOSED` returning EOF before `read(2)` (even if every subsequent port probe already observes `HostState::Ready`), a `BrokenPipe` write error, accepted work outliving a direct EOF, or cached closed/error readiness (`READ_CLOSED`, `WRITE_CLOSED`, `ERROR`) still present on the old reactor registration right before deregistration — the internal session outcome preserves `NeedsBoundary`. When Linux `virtio_console` reports an open port whose host side is not yet connected or has disconnected (`POLLIN | POLLHUP` without `POLLOUT`, `POLLERR`, `POLLNVAL`, or `POLLRDHUP`), the agent abandons undelivered replies for the departed session, deregisters the old reactor registration while retaining the underlying descriptor together with its input-queue boundary state (`NeedsBoundary`) — so `guest_connected` stays asserted instead of emitting `VSERPORT_CHANGE (open=false)` and racing libvirt's asynchronous host-side connect — drains unread stale driver bytes while disconnected until EOF/`EAGAIN` proves an empty receive queue (`Clean`), polls readiness with `ppoll(2)` under bounded backoff (`10 ms` doubling to `500 ms`, honouring deferred stops once `Thawed`), and establishes a fresh reactor registration once the host is ready with a `Clean` input boundary so latched `EPOLLHUP` closed-readiness never spins an idle port. For any disconnect the guest observes, ordinary dispatch does not resume over an un-emptied receive queue: if a non-empty drain read sees the peer already `Ready` (ambiguous ownership between departed and replacement peers), if the host reconnects before a retained `NeedsBoundary` descriptor (including one whose session ended after an observed disconnect or latched `READ_CLOSED`) is drained to empty, or if the 64 KiB drain cap is hit without observing an empty queue before reconnect, the agent resets the transport (closes and reopens the channel) and lets the replacement client retry its handshake cleanly. This empty-queue guarantee is explicitly scoped to disconnects the guest observes: Linux `virtio_console` exposes only the current `host_connected` bit without a session epoch and leaves unread receive buffers intact across host reconnects, so the port cannot distinguish successive host clients that connect, queue a complete frame, disconnect, and reconnect again entirely between two guest probes (for example during a `wait_for_virtio_host` sleep after an earlier empty drain); if hard isolation between successive clients across unobserved reconnects were required, the protocol would need a way to identify the current host session before admitting ordinary commands. Only when a session ends on a direct `read(2)` EOF with no latched `READ_CLOSED` and no observed disconnect (`Clean`) and the post-session probe already sees `HostState::Ready` does the agent keep the descriptor open with a fresh reactor registration, pacing repeated empty EOFs under the same `10 ms` to `500 ms` bound. On a hot-unplugged port (bare `POLLHUP`), a closed pty or socket peer (`POLLERR`/`POLLRDHUP`/`POLLOUT | POLLHUP`), or any other I/O error, the agent closes the descriptor and retries opening the configured channel with bounded backoff (`1 s` doubling to `30 s`); the same loop performs the first open when the pre-drop attempt of §5.4 found no device. Reconnection never resets `FreezeState`, cancels a watchdog, clears the recovery marker, or enables the normal audit sink while frozen. Recovery-mode startup (§4.4) does not wait for the channel: the watchdog is armed as soon as the runtime starts, so an abandoned freeze is bounded even if the host never connects. A newly connected peer starts with a clean decoder and should use `guest-sync-delimited` to establish stream synchronisation.

### 5.8 Supply-Chain Controls

`Cargo.lock` is committed and release/CI builds use `--locked`. CI runs `cargo deny` for advisory, license, source, and duplicate-dependency policy, and runs `cargo audit` both on pull requests and on a scheduled job because advisories can arrive without a source change. A dependency update also triggers the enforced seccomp command-matrix test described in §5.5.

### 5.9 Authority Follows the Configuration; Residual Authority

**Packaged profiles compared (#43 §5, #65).** Every command family that is not needed for snapshot coordination is a runtime switch in `[features]`: `fstrim` (D2), `suspend_ram` (D1), `shutdown` (`guest-shutdown`), and `information` (`guest-get-osinfo`, `guest-network-get-interfaces`, `guest-get-fsinfo`). The two packaged configurations establish distinct host-facing surfaces and post-startup process authority:

| Aspect | Packaged CVM / data-protection profile (`packaging/config-data-protection.toml`, CVM installation default) | Packaged general-VM / lifecycle profile (`packaging/config.toml`, TOML schema default) |
|---|---|---|
| Accepted host commands | `guest-fsfreeze-status`, `guest-fsfreeze-freeze`, `guest-fsfreeze-freeze-list`, `guest-fsfreeze-thaw`, `guest-ping`, `guest-sync`, `guest-sync-delimited`, `guest-info` | All CVM commands plus `guest-shutdown`, `guest-fstrim`, `guest-get-osinfo`, `guest-network-get-interfaces`, `guest-get-fsinfo` (`guest-suspend-ram` remains opt-in) |
| Post-drop UID/GID and capabilities (`src/kernel/caps.rs`) | Executor (`qeminga`, UID/GID `600`): `CapEff`, `CapPrm`, and `CapBnd` hold `CAP_SYS_ADMIN` and `CAP_DAC_READ_SEARCH` (`CAP_SYS_BOOT` absent from all five sets); `CapInh` and `CapAmb` are empty. Host-facing parser (`qeminga-parser`, UID/GID `601`): all five sets (`CapEff`, `CapPrm`, `CapBnd`, `CapInh`, `CapAmb`) are empty | Executor (`qeminga`, UID/GID `600`): `CapEff`, `CapPrm`, and `CapBnd` hold `CAP_SYS_ADMIN`, `CAP_SYS_BOOT`, and `CAP_DAC_READ_SEARCH`; `CapInh` and `CapAmb` are empty. Host-facing parser (`qeminga-parser`, UID/GID `601`): all five sets (`CapEff`, `CapPrm`, `CapBnd`, `CapInh`, `CapAmb`) are empty |
| Seccomp filter differences (`src/seccomp.rs`) | Executor — Omits `reboot`, `sync`, `uname`, `statfs`, `fstatfs`, `socket`, `bind`, `getsockname`, `setsockopt`, the inventory `sendto` rule, and `FITRIM`; restricts `sendmsg`/`recvmsg` to `IPC_FD` (`3`), keeps `readlinkat` (sysfs channel verification), `wait4` (parser reaping), `FIFREEZE`/`FITHAW`, file I/O (`openat`/`read`/`write`/`unlinkat`/…), `socketpair(AF_UNIX, SOCK_STREAM \| SOCK_NONBLOCK \| SOCK_CLOEXEC, 0)`, peerless `recvfrom` (`src_addr == NULL`, `addrlen == NULL`), and peerless `sendto` (`dest_addr == NULL`, `addrlen == 0`). Parser (`parser_profile`, identical in both profiles) — denies filesystem-path opens, socket creation, and ioctls; channel/IPC rules allow ordinary descriptor I/O (`read`/`write`/`readv`/`writev`/`close`/`fcntl`), `ppoll`, and `sendmsg`/`recvmsg` restricted to `IPC_FD` (`3`), alongside single-threaded runtime/event-loop/memory/signal/clock/randomness syscalls such as `epoll_create1`, `eventfd2`, `getrandom`, and `prlimit64` (see `PARSER_COMMON` and `parser_rules` in [`src/seccomp.rs`](../src/seccomp.rs) for the complete per-architecture allowlist) | Executor — Adds `reboot`, `sync`, `uname`, `statfs`, `fstatfs`, `socket(AF_NETLINK, SOCK_RAW \| SOCK_CLOEXEC, NETLINK_ROUTE)`, an inventory `sendto` rule (`flags == 0`, `addrlen == 12`), `bind`, `getsockname`, unrestricted `sendmsg`/`recvmsg` for netlink, `setsockopt`, and `FITRIM`. Parser (`parser_profile`) is unchanged |
| Authority of a compromised parser vs. executor process (with installed, enforcing seccomp filters) | **Parser (`qeminga-parser`, UID/GID 601):** owns the verified host virtio-serial channel (inherited across `execve` as fd 4 on healthy startup, with clean host disconnect/drain resuming on the same descriptor, or received via `SCM_RIGHTS` over `IPC_FD` (`3`) on a deferred open or when the transport requires a fresh open), `/dev/null` on fds `0`/`1`/`2`, and `IPC_FD` (`3`) (closing its transient readiness pipe on fd 5 before serving); holds zero capabilities and a seccomp filter that denies filesystem-path opens, socket creation, and ioctls while limiting socket messaging to `IPC_FD` (`3`), so it can only perform ordinary descriptor I/O on the host channel and submit closed typed binary opcodes to the executor. **Executor (`qeminga`, UID/GID 600):** never parses host JSON and closes its copy of the host channel immediately after `fork` (healthy startup) or `SCM_RIGHTS` handoff (deferred open or fresh reopen); retains `FIFREEZE`/`FITHAW`, guest-file reads reachable by UID 600 + `CAP_DAC_READ_SEARCH`, ordinary writes confined by UID/GID 600 Unix permissions and unit confinement (under the shipped unit, confined to `/run/qeminga` on mounts present at service start), `socketpair` (`AF_UNIX`/`SOCK_STREAM`), `IPC_FD`-only `sendmsg`/`recvmsg`, and peerless `sendto`/`recvfrom`; cannot call `execve`, `reboot`, `FITRIM`, `socket`, `bind`, `connect`, `accept`, `listen`, or peer-addressed `sendto` | **Parser (`qeminga-parser`, UID/GID 601):** identical zero-capability sandbox as CVM (denying filesystem opens, socket creation, and ioctls; `sendmsg`/`recvmsg` limited to `IPC_FD` (`3`)). **Executor (`qeminga`, UID/GID 600):** same as CVM plus `CAP_SYS_BOOT`/`reboot`/`sync`, `FITRIM`, `uname`/`statfs`/`fstatfs`, `socket(AF_NETLINK, SOCK_RAW \| SOCK_CLOEXEC, NETLINK_ROUTE)`, inventory `sendto` (`flags == 0`, `addrlen == 12`), and `bind`/`getsockname`/`sendmsg`/`recvmsg`/`setsockopt` |

**CVM installation default vs. TOML schema defaults.** Installing `packaging/config-data-protection.toml` is what selects the data-protection profile for a CVM. An empty or partial `config.toml` is also valid, and omitted `[features] information`, `fstrim`, and `shutdown` keys default to `true` in the TOML parser even under `[agent] hardening = "enforced"` (`src/config.rs`, matching `packaging/config.toml`). A CVM operator authoring a custom or stripped-down `config.toml` must therefore set `shutdown = false`, `information = false`, and `fstrim = false` explicitly; omitting them exposes inventory and `guest-fstrim` and retains `CAP_SYS_BOOT`/`reboot(2)`.

**The data-protection profile (#43 §5).** **Confidential VM (CVM) installations ship `packaging/config-data-protection.toml` as the default configuration**, disabling inventory (`information = false`), block discard (`fstrim = false`), `shutdown = false`, and `suspend_ram = false` together: `guest-fstrim` remains an explicit guest opt-in because its reply independently lists eligible mount paths even when `information = false` (though its per-path open-failure errors emit fixed reasons without alternate aliases or device numbers). Even when `information = true` is explicitly enabled, `guest-get-fsinfo` lists only mounts that are visible in the mount tree and have valid UTF-8 mount points (erroring on a non-empty mount table with no recognizable `/` root, preferring visible UTF-8 bind aliases, omitting non-representable mounts so every advertised path round-trips byte-exact to its row without lossy `U+FFFD` collisions, verifying both device and mount ID via `statx(STATX_MNT_ID)` with `/proc/self/fdinfo/<fd>` fallback on Linux 5.4–5.7 on a metadata-only `O_PATH` descriptor before `fstatfs(2)`, and discarding sizes if the open `/proc/self/mountinfo` descriptor reports a mount-namespace change via `ppoll(POLLPRI)`), never emits raw mount sources (which can embed credentials in FUSE or network mount helpers), and reports an opaque per-superblock identifier (`fs-1`, `fs-2`, …) valid within that single reply and shared by all visible valid-UTF-8 aliases of a superblock (§4.5). CVM installations that leave `[agent] freeze_ownership_dir` unset remain under the single-freezer assumption of §4.2; guests requiring a second cooperating in-guest freezer opt into `[agent] freeze_ownership_dir` and its deployment preconditions (§4.2, `packaging/README.md`, OQ-11), with all ownership errors and ambiguities emitting only fixed host-safe reasons without paths, device numbers, or foreign owner tags. A disabled command answers `CommandNotFound` with the upstream `has been disabled` description (C-2), before the freeze gate and without a handler running, and is listed with `"enabled": false` by `guest-info` (§3.1). The static command ceiling of §5.1 is unchanged: a profile can only narrow it.

**The controller under this profile.** §4.5's protocol starts by discovering mount points with `guest-get-fsinfo`, which this profile disables. The supported workflow is provisioning: the deployment that installs the profile also tells its backup controller the required mount points (a fixed guest image has a fixed layout; a provisioned guest knows the mount points it created), one per required superblock, and the controller runs steps 2 to 5 of §4.5 on them. Nothing in those steps needs the information commands: the freeze count says whether every provisioned mount point named a superblock that was frozen, the thaw count whether each was still frozen, and a provisioned mount point that leads nowhere, is hidden by a mount over it, or names an unsupported filesystem is a shortfall and a rejection, exactly as a discovered one would be. Controller provisioning does not by itself restrict which names the agent accepts: with `[agent] freeze_allowed_mountpoints` unset (the default of `packaging/config-data-protection.toml`), the guest authorizes the host to learn distinct-superblock coverage counts for host-named mount paths and whole-guest aggregate counts (§4.5 "Confidentiality of freeze counts"). A TEE deployment promising to conceal unprovisioned mount-point eligibility from the host must additionally set `[agent] freeze_allowed_mountpoints = [...]` in `/etc/qeminga/config.toml` (§4.2) alongside `information = false` and `fstrim = false`, so unauthorized selections and aliases are rejected before lookup with the guest-independent count `0`, whole-guest and omitted-list freezes stay within the allowlist, `Thawed` recovery drains never touch unprovisioned mounts, and marker recovery drains every eligible target before removing the marker (or every `qeminga`-owned superblock when `[agent] freeze_ownership_dir` is also set — surviving config narrowing across a crash without touching foreign-owned allowlisted targets, while requiring confirmed `ENOENT` marker absence before an idle cooperative thaw fast-paths `0`) while reporting only the current policy's count on the wire and collapsing failures on excluded or unverified targets to `RecoveryIncomplete`. As in §4.5, v1 assumes the guest keeps each required mount path bound to its intended volume from provisioning through the freeze, or invalidates the cycle when the binding changes: replacing a required path with another eligible filesystem still yields a matching freeze/thaw count unless the deployment prevents or invalidates remounts (tolerating remounts would require guest-validated volume identity or a topology generation). `a_cycle_under_the_data_protection_profile_needs_no_discovery` and `cvm_freeze_allowed_mountpoints_conceals_unprovisioned_layout_and_recovers_owned_freezes` (`tests/controller_contract.rs`) run the reference controller in both modes.

**Lifecycle errors uphold the count-only boundary (#53, T6.9).** Error replies from `guest-fsfreeze-freeze`, `guest-fsfreeze-freeze-list` and `guest-fsfreeze-thaw` — including freeze-plan or marker failures, hard errors, rollbacks, an in-flight abort or joining thaw, and recovery thaw — use a host-facing representation that carries only the QAPI error class (`GenericError`), a fixed reason (without interpolating configured timeout durations), the accurate recovery state (`state thawed`, fixed `abort accepted, recovery pending` throughout the unsettled window for joining thaws and while preparation is unresolved before a marker is established, `state thawing, marker retained` on a post-preparation freeze abort, `state frozen, marker retained`, or `state frozen, marker unavailable` when markerless cooperative recovery remains incomplete and `/run/qeminga/frozen` could not be created), and target counts. Guest mount names (whether primary or bind alias), alternate paths tried, device `(major, minor)` numbers, configured marker paths, and configured operation timeouts stay in guest-local diagnostics (`tracing` logs) and are never placed into wire `error.desc`. This applies unconditionally across profiles so disabling inventory never leaks guest paths through lifecycle failures. Likewise, when `guest-fstrim` is enabled, per-path open-failure errors emit fixed reasons without alternate aliases or device numbers while logging the full diagnostic locally.

**Authority is derived, not merely hidden.** Before the first host request is accepted, the configuration yields the process's *authority* (`Config::authority`): with `shutdown` off the capability drop of §5.4 keeps only `CAP_SYS_ADMIN` and `CAP_DAC_READ_SEARCH` (`CAP_SYS_BOOT` is trimmed from the bounding set like every other non-final capability, so it cannot be regained) and the seccomp profile of §5.5 omits `reboot` and `sync`; with `information` off the profile omits `uname`, `statfs`/`fstatfs`, the netlink syscalls and `socket` altogether; with `fstrim` off `FITRIM` is not an allowed `ioctl`. The filter is installed before the runtime starts and the configuration is read from the guest, so no host traffic can widen the profile, and a profile change between two starts strands nothing: the recovery marker, the thaw drain and the watchdog use only what every profile keeps.

**Two-process parser/executor authority and residual authority, stated honestly (#65, #66, #67, #77, #78).** Production startup (`SystemStartup`) splits the daemon into two processes (`docs/isolation-design.md`): an unprivileged, zero-capability host-facing parser (`qeminga-parser`, UID/GID `601`, spawned via `fork` + `execve` with `/dev/null` on fds `0`/`1`/`2`, `PR_SET_PDEATHSIG(SIGKILL)`, `RLIMIT_NOFILE <= 64`, and `seccomp::parser_profile`) and the privileged policy/kernel executor (`qeminga`, UID/GID `600`, `seccomp::executor_profile`) connected over a single `AF_UNIX` `SOCK_SEQPACKET` pair pinned to `IPC_FD = 3`. Operators deciding what other workloads or secrets can share a guest with `qeminga` must account for the authority that remains in each process after startup:

- **Separated host channel and guest-file reads:** The executor (`qeminga`, UID/GID `600`) retains `CAP_SYS_ADMIN` (required for `FIFREEZE`/`FITHAW`, and `FITRIM` when enabled; §5.4 notes its breadth), `CAP_DAC_READ_SEARCH` (which bypasses discretionary read and directory-search permission checks), and file-read syscalls (`openat`, `read`, `pread64`, `readv`, `readlinkat`, `getdents64`). When the configured virtio-serial port is already available at startup, the daemon opens and verifies it (`fstat(S_ISCHR)` + sysfs `subsystem == "virtio-ports"` + exact `name`, closing any non-matching descriptor without handoff) as root before `fork`, the parser inherits that verified descriptor across `execve` as **fd 4** (alongside a transient readiness pipe write end on **fd 5**, written once after seccomp installation and closed before serving requests), and the executor **immediately closes its own copy** after `fork`. When a host controller disconnects while the virtio port stays open and drains cleanly, the parser resumes the next session on the same descriptor; on a deferred initial open or when the transport requires a fresh open (`RequestChannelReopen`), the dropped UID `600` executor opens and verifies the new descriptor, transfers it to the parser via `SCM_RIGHTS` over `IPC_FD` (`3`), and immediately closes its own copy — never parsing host JSON and never performing host-channel I/O. Conversely, the parser (`qeminga-parser`, UID/GID `601`) holds the writable host channel and handles host framing and wire replies, but has zero capabilities and a `parser_profile` seccomp filter that denies filesystem-path opens (`openat`/`getdents64`), socket creation (`socket`/`socketpair`/`connect`/`accept`/`listen`), ioctls (`ioctl`), and process execution (`execve`/`clone`), restricting `sendmsg`/`recvmsg` to `IPC_FD` (`3`) alongside ordinary descriptor I/O on the channel so it communicates with the executor solely through closed typed binary opcodes (`src/ipc.rs`). **Verification status (#79):** at `2c48ac3`, both native privileged CI jobs (`x86_64` and `aarch64`, `tests/privileged_isolation.rs`, `seccomp-log` and `enforced` builds, 39/39 privileged tests per pass) passed all seven named checks of `docs/isolation-design.md` §6 (with targeted scale/fault subchecks using controlled harnesses — for example, Check 6 exercises the >1 MiB mixed-outcome `guest-fstrim` bound with `FakeKernel`, while its deployed process pair runs with `fstrim = false` for freeze-list and inventory traffic), complemented by unprivileged PTY coverage (`tests/e2e_isolation.rs`) and separate disposable-guest libvirt runs (`scripts/ci/libvirt-tcg-guest.sh`, `x86_64`/`aarch64` TCG and hosted `x86_64` KVM) that inspect the installed unit, both processes, and their descriptors; canonical CI job/run IDs are recorded in `docs/isolation-design.md` §7. Passing §6 on both architectures remains a release requirement. In the enforced CVM profile, guest files, kernel authority, freeze state, and executor-authored guest-local audit records remain isolated from a compromised parser, while the parser still owns host-facing wire replies, raw frame drops before IPC, and untrusted `ReportParseRejection` observations (`docs/isolation-design.md` §3.4).
- **Ordinary file writes are limited by Unix permissions and service confinement, not seccomp:** The protocol exposes no general-purpose file-write command (`guest-file-*` are statically denied, so the host cannot choose destination paths or arbitrary file contents); ordinary freeze/thaw operations maintain the guest-configured recovery marker, and optional `guest-suspend-ram` writes the selected power state to `/sys/power/state`. The parser has no filesystem syscalls at all; inside the executor, every profile keeps `openat`, `write`, `writev`, `pwrite64`, `fsync`, and `unlinkat` (needed for stderr logging, the recovery marker, optional cooperative freeze-ownership claims, and optional `/sys/power/state`). Seccomp therefore does not block ordinary file writes or unlinks in the executor; those writes are constrained instead by guest Unix permissions (UID/GID `600` `qeminga`, with `CAP_DAC_OVERRIDE` dropped) and the shipped systemd unit's read-only mount namespace (§8.4: `ProtectSystem=strict`, `ProtectHome=read-only`, `PrivateTmp=no`, `ReadWritePaths=-/run/qeminga`, `ProtectKernelTunables=yes`, `BindReadOnlyPaths=/sys /dev`, `ReadOnlyPaths=/run`, `SystemCallFilter=~@mount`, and `UMask=0077`). Together, these confine ordinary file writes on mounts present at service start to `/run/qeminga` (and `/sys/power/state` only when both guest-installed `tmpfiles.d/qeminga-suspend.conf` and a guest `ReadWritePaths=/sys/power/state` drop-in are present) — failing writes and unlinks on `/tmp`, `/var/tmp`, `/dev/shm`, `/home`, and other pre-start mounts with `EROFS` even where UID `600` holds Unix write permission — while leaving the residual writable objects inventoried in `packaging/README.md` (the `0600 qeminga:qeminga` channel device opened on startup/reopen and handed off to `qeminga-parser`, inherited `stderr` journald stream in the executor only, world-writable `/dev` character devices, `/proc/self/*` attributes, and filesystems mounted later in the guest's system-manager mount namespace after the service starts, which propagate into the service's mount namespace with their original mount flags: a read-write guest mount stays read-write subject to UID/GID `600` Unix permissions, while a read-only guest mount stays read-only).
- **IP socket creation, local IPC, and optional netlink are distinct (and what the filters actually check):**
  - *IP socket creation:* Under an installed, enforcing seccomp filter, `socket(2)` never permits `AF_INET` or `AF_INET6` (nor `AF_UNIX`), and `connect`/`accept`/`listen` are absent in both processes; after the filters are installed neither process can create IP sockets.
  - *Optional route-netlink (`information = true` only, executor only):* `socket(2)` is restricted to `(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)` alongside an additional inventory `sendto` rule restricted to `flags == 0` and `addrlen == 12` (`sizeof(struct sockaddr_nl)`), plus `bind`, `getsockname`, `sendmsg`, `recvmsg`, and `setsockopt` for `getifaddrs(3)` (with `CAP_NET_ADMIN` dropped, §5.4). When `information = false` (the CVM profile), `socket(2)`, `bind`, `getsockname`, `setsockopt`, and the inventory `sendto` rule are absent from the executor filter, and `sendmsg`/`recvmsg` are restricted to `arg0 == IPC_FD` (`3`).
  - *Local IPC (`socketpair`, `IPC_FD`, peerless `sendto`/`recvfrom`):* Both the parser and the CVM executor restrict `sendmsg`/`recvmsg` to `arg0 == IPC_FD` (`3`) (verified as `AF_UNIX`/`SOCK_SEQPACKET` before seccomp installation). Every executor profile — including `information = false` — keeps `socketpair` restricted to `(AF_UNIX, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0)`, peerless `recvfrom` (`src_addr == NULL`, `addrlen == NULL`), and peerless `sendto` (`dest_addr == NULL`, `addrlen == 0`) for the Tokio/mio signal driver, while denying `SOCK_DGRAM` `socketpair`, `connect`, `accept`, `listen`, and (when `information = false`) peer-addressed `sendto`. Seccomp-BPF still cannot dereference user-space pointers or inspect already-open descriptors such as the signal socketpair or inherited journald `stderr` (§5.5).
- **What the sandbox actually establishes today:** Across every configuration — including `[agent] hardening = "unenforced-development-only"` — the static RPC allowlist refuses `guest-exec*`, `guest-file-*`, and disabled optional commands, and the executor independently enforces policy, rate limits, freeze state, and authoritative `command_received` auditing. Process-level syscall denials require an **installed, enforcing seccomp filter** (mandatory at startup under `[agent] hardening = "enforced"`, §8.1; the filter may be absent or logging-only under the development-only opt-out): under that enforcing filter, no profile permits `execve`/`execveat` (process execution), IP socket creation (`AF_INET`/`AF_INET6`), `connect`/`accept`/`listen`, or a reboot (`CAP_SYS_BOOT`, `reboot`, `sync`), block-discard (`FITRIM`), or route-netlink (`socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, NETLINK_ROUTE)`) surface the guest did not opt into.

**Parser-to-executor isolation design and verification status (OQ-10, #68, #77, #78, #79).** [`docs/isolation-design.md`](isolation-design.md) documents the two-process privilege separation implemented in #77 (`bea7685`) and #78 (`3d1e0e3`) (`qeminga-parser` UID/GID `601` talking typed non-JSON opcodes over `AF_UNIX` `SOCK_SEQPACKET` to the privileged `qeminga` UID/GID `600` executor, with descriptor-level virtio-serial channel verification — inherited as fd 4 on healthy startup with clean host disconnect/drain resuming on the same descriptor, or passed via `SCM_RIGHTS` over `IPC_FD` (`3`) on a deferred open or when the transport requires a fresh open) and verified in #79 (`2c48ac3`) across both `x86_64` and `aarch64` (all seven named §6 checks in the native privileged suite with targeted harness subchecks, plus separate disposable-guest TCG and hosted `x86_64` KVM runs inspecting the installed unit and live processes; see `docs/isolation-design.md` §7 for the canonical evidence table). Every release must continue to pass §6 on both architectures, and the guarantee remains bounded by `docs/isolation-design.md` §3.4 (host-facing wire replies and untrusted parse-rejection observations originate from the parser, while guest operations and guest-local `command_received` audit records are owned exclusively by the executor).

### 5.10 Resource Bounds and the Failure Model

Every input, queue, worker and reply the host can drive has an explicit limit; past it the agent drops, refuses or fails with an error, never grows (#43 §6). The table is the inventory; each row is enforced in code and pinned by a test.

| Bound | Value | Past it |
|---|---|---|
| Frame length (§5.2) | 64 KiB | discard until the next newline; one audit record |
| JSON nesting depth, string length (§5.2) | 32 levels, 4096 bytes | the frame is rejected with `GenericError` |
| Audit method field (§5.2) | 64 bytes verbatim | prefix, length and digest |
| Audit records per frame (§9) | exactly one | n/a |
| Freeze-safe ring (§9.1) | 64 KiB | oldest records evicted, counted, reported after thaw |
| Audit delivery queue (§9.1) | 256 KiB of records; at most one loss gap (a count per reason) between two records, so the entries are bounded with the bytes | newest records dropped, counted, reported where the gap is |
| Session places (§5.7) | 8 commands from decoding to delivery | nothing more is read |
| `guest-fsfreeze-freeze-list` mount points (§4.2) | the frame: no count of its own | the mount table is indexed once per request and each distinct name resolved once, in work proportional to its length, then targets are selected by device: the request plus the table, never their product, whatever the duplicates; a name leading nowhere is left out of the count |
| Controls beside the command in progress (§5.7) | 3 | a fourth control keeps the place it holds and waits for a control lane |
| Undelivered replies (§5.7) | 64 KiB backpressure threshold | nothing more is started or read; started commands finish and their replies are kept whole |
| Rate limits (§5.3) | 120/30/10/5/2 per minute per class | `GenericError`; status and thaw never limited |
| Freeze operations (§4.4) | 1, with 1 freeze worker, 1 recovery drain, 1 preparation task | a second freeze is refused; a thaw joins |
| Freeze walk (§4.4) | `fsfreeze_operation_timeout_secs` | aborted; completed targets recovered on independent capacity |
| `Frozen` state (§4.4) | idle and hard-cap watchdog | thawed by the agent |
| `FITHAW` drain per target (§4.2) | 1024 calls | reported unrecoverable; a marker that was set is retained (a recovery drain from `Thawed` stays `Thawed`, OQ-3) |
| Recovery requests | serialised behind the drain in progress, at most the session's 8 places | a further thaw waits unread; each is answered from the kernel's own state, so a drained target costs one call |
| `guest-get-fsinfo` walks (OQ-5) | 2 alive at once, 10 s each | refused at once; a stuck walk fails its command |
| Mount table read (§4.2) | 32 MiB | the read fails; freeze, thaw and fsinfo report it |
| `guest-get-fsinfo` reply | 1 MiB, the line as sent (value, `{"return":…,"id":…}` envelope and newline) | `GenericError` naming the bound; never truncated |
| `guest-network-get-interfaces` reply | 256 KiB, the line as sent | `GenericError` naming the bound; never truncated |
| `guest-fstrim` reply | 1 MiB, the line as sent (value, `{"return":…,"id":…}` envelope and newline) | `GenericError` reporting successful `FITRIM` discards (`trimmed_targets`) and failures (`failed_targets`, including targets that failed to open before `FITRIM`) separately; never truncated; session stays usable; guest-local `fstrim_failed` fields capped at 1024 bytes plus one fixed-size `fstrim_reply_too_large` summary |
| `guest-get-osinfo` reply | 512 KiB, the line as sent | `GenericError` naming the bound; never truncated; session stays usable |
| `os-release` read | 64 KiB | kernel fields only, the read failure logged |
| Virtio-serial host-wait poll (§5.7) | 10 ms doubling to 500 ms | n/a: keeps the open virtio-serial port advertised while waiting for the host without busy-spinning; each session starts with a clean decoder |
| Reopen backoff (§5.7) | 1 s doubling to 30 s | n/a: a reconnect storm is paced by the agent, and each session starts with a clean decoder and nothing retained |
| Retained validity records (§4.5) | none: the contract needs no state in the agent | n/a |
| Runtime shutdown (§5.7) | 5 s for an abandoned informational walk | the runtime is torn down |
| `guest-shutdown` audit delivery (§9.1) | 2 s | `reboot(2)` proceeds |

**The failure model, stated honestly.** Recovery (the watchdog's drain, the coordinator's settlement, the marker's finalisation) depends on nothing the host does: it runs on the agent's own tasks, performs no sink I/O synchronously (a record goes to the delivery queue or the ring under the router's lock, §9.1), and needs no reply delivered. It does depend on the runtime being scheduled and on the kernel calls it issues (`FITHAW`, `unlinkat`) making progress; a `FITHAW` that never returns holds its drain (OQ-8), and no wall-clock deadline can make an unresponsive device writable. Replies are delivered in request order to a peer that reads them; no protocol can deliver a reply to a peer that refuses to receive it, and the agent does not try to: a host that stops reading is stopped being read, its commands already started finish, and the memory it can pin is the threshold above plus the replies of the commands that had a place. The bounds hold back new work only, never the completion of what runs.

---

## 6. Module Structure

```
qeminga/
├── Cargo.toml
├── Cargo.lock               # committed; release and CI builds use --locked
├── docs/
│   └── design.md          ← this file
└── src/
    ├── main.rs            # entry point: parse config, drop caps, start async runtime
    ├── config.rs          # configuration schema, channel, recovery marker, and limits
    ├── channel.rs         # open, read/write, EOF/HUP recovery for virtio-serial fd
    ├── framing.rs         # newline-delimited frame decoder/encoder; 0xFF sentinel handling
    ├── audit.rs           # structured sink and byte-bounded freeze-safe ring
    ├── proto.rs           # JSON-RPC types (Request, Response, Error)
    ├── dispatch.rs        # static allowlist match + rate limiter
    ├── state.rs           # FreezeState enum + Mutex-guarded singleton
    ├── watchdog.rs        # cancellable async timer and blocking thaw handoff
    ├── freeze_op.rs       # freeze operation coordinator: deadline, abort, late completions
    ├── ownership.rs       # opt-in cooperative per-superblock freeze ownership store (OQ-11)
    ├── seccomp.rs         # target-specific seccomp policy construction
    ├── handlers/
    │   ├── mod.rs
    │   ├── ping.rs
    │   ├── info.rs
    │   ├── osinfo.rs
    │   ├── interfaces.rs  # guest-network-get-interfaces
    │   ├── fsinfo.rs
    │   ├── fsfreeze.rs    # freeze, freeze-list, thaw, status, fstrim
    │   ├── suspend.rs     # opt-in guest-suspend-ram
    │   └── shutdown.rs
    └── kernel/
        ├── mod.rs         # safe wrappers, re-exports
        ├── ioctl.rs       # unsafe: FIFREEZE/FITHAW/FITRIM via nix
        ├── shutdown.rs    # unsafe: reboot(2) via nix
        ├── async_fd.rs    # unsafe: owned channel fd registered with the Tokio reactor
        ├── statx.rs       # unsafe: statx(2) mount-ID query for fsinfo
        └── caps.rs        # capability dropping via caps crate
```

---

## 7. Key Dependencies

Versions are those in `Cargo.lock` at release 0.1.0 (see C-4 in `docs/tasks.md`); `Cargo.lock` is authoritative.

| Crate | Version | Purpose |
|---|---|---|
| `tokio` | 1.53 | Async runtime — **multi-threaded** (`Builder::new_multi_thread`, min 2 worker threads). It hosts the cancellable watchdog and keeps the reactor alive while `FIFREEZE`, `FITHAW`, and `FITRIM` run on `spawn_blocking`. |
| `serde` / `serde_json` | 1.x | JSON serialisation |
| `toml` | 1.x | Configuration file parsing |
| `nix` | 0.31 | Safe-ish wrappers for Linux syscalls and ioctls |
| `caps` | 0.5 | Linux capability dropping |
| `tracing` | 0.1 | Structured logging |
| `tracing-subscriber` | 0.3 | Log formatting (JSON output) |
| `thiserror` | 2.x | Error type derivation |
| `governor` | 0.10 | Token-bucket rate limiter |
| `sha2` | 0.10 | Digest of over-long method names in audit records (§5.2) |
| `seccompiler` | 0.5 | Target-specific seccomp BPF filter (optional feature) |

---

## 8. Configuration

### 8.1 Cargo Features vs. Runtime Config

There are two independent switches for optional behaviour:

| Layer | Mechanism | Effect |
|---|---|---|
| **Compile-time** | `cargo build --features <name>` | Includes the code in the binary. A binary without a feature cannot enable it at runtime. |
| **Runtime** | `[features]` in `config.toml` | Enables the compiled-in code. Setting a key whose feature was not compiled in is a warning under development hardening and a startup refusal under enforced hardening (below). |

The `seccomp` feature and `suspend_ram` feature both follow this two-level pattern. `fstrim` is always compiled in (no Cargo feature gate) but can be disabled at runtime.

**Hardening profile (#43 §4).** `[agent] hardening` says whether the advertised sandbox is required. The default, `"enforced"`, is the production profile: the daemon refuses to serve the host, with exit status 78 (`EX_CONFIG`) and one line saying why, whenever the seccomp filter is disabled in the configuration, not compiled into the binary, would only log (a `seccomp-log` debug build), was not installed or could not be installed (a kernel or container policy that refuses it), or the capability drop did not run (not started as root), and whenever a test-kernel substitution is requested (`QEMINGA_TEST_FAKE_KERNEL`), whether or not the build could honour it. The configuration check and the build check run right after the configuration is loaded, before the recovery marker is even opened, so a refusal leaves a marker of a previous instance exactly as it was: the next start that can provide the profile enters recovery from it. The drop's and the installer's outcomes are known only after logging is up, in the ring when a marker is present; such a refusal is still reported, since every way out of the startup flushes the ring and settles delivery (§9.1), so a restart loop under `Restart=always` always says why. The only other value, `"unenforced-development-only"`, allows all of the above with warnings (a filter the kernel refuses is a warning and the daemon runs without it), for an unprivileged run or a faked kernel on a development host; it is never for production packaging, and any other spelling is a configuration error, so a configuration cannot fall open by a typo. Release artifacts cannot carry the test-kernel substitution at all: the `test-fakes` feature is a compile error outside a debug build.

### 8.2 Configuration File

qeminga reads a TOML configuration file (default: `/etc/qeminga/config.toml`):

```toml
[agent]
config_version          = 1        # config schema; not the guest-info agent version
channel_path            = "/dev/virtio-ports/org.qemu.guest_agent.0"
log_level               = "info"   # trace | debug | info | warn | error
state_path              = "/run/qeminga/frozen"
fsfreeze_idle_timeout_secs = 30    # auto-thaw if no guest-fsfreeze-status heartbeat received
fsfreeze_max_timeout_secs  = 300   # hard cap; thaw even if heartbeats are arriving
hardening               = "enforced"  # production: refuse to serve without the sandbox (§8.1)
# fsfreeze_operation_timeout_secs = 60  # freeze-walk deadline; omitted: min(60, fsfreeze_max_timeout_secs)
# freeze_allowed_mountpoints = ["/var/lib/data"]  # optional guest-enforced freeze allowlist (§4.2, §4.5, #63)
# freeze_ownership_dir  = "/run/qeminga-freeze-owners"  # opt-in cooperative multi-freezer dir (OQ-11; omitted: sole-freezer mode)

[rate_limits]
ping_sync_per_min          = 120
get_commands_per_min       = 30
fsfreeze_freeze_per_min    = 10
fstrim_per_min             = 5
shutdown_per_min           = 2

[features]
# Runtime half of the two-level feature flag (compile-time half: --features)
suspend_ram = false   # opt-in: can disrupt security monitoring
fstrim      = true    # opt-out: discard unused blocks
seccomp     = true    # required under hardening = "enforced"
shutdown    = true    # opt-out: guest-shutdown; off, CAP_SYS_BOOT and reboot(2) are given up too (§5.9)
information = true    # opt-out: guest-get-osinfo, guest-network-get-interfaces, guest-get-fsinfo (§5.9)
```

`config_version` versions the configuration schema. The agent version returned by `guest-info` is build metadata and cannot be supplied by a runtime configuration file. `state_path` must be on an unfreezable runtime filesystem: startup opens the marker's directory (following `..` components and symlinks as the kernel does) and rejects it when the filesystem that directory is on is in the freeze plan; the pathname's prefix alone is never what is judged. Before handing any channel descriptor to `qeminga-parser`, the executor verifies the opened descriptor (`fstat(S_ISCHR)`, `/sys/dev/char/<major>:<minor>/subsystem` == `"virtio-ports"`, and `/sys/dev/char/<major>:<minor>/name` == `"<port>\n"`): by default `<port>` is derived from the basename of `channel_path` (`org.qemu.guest_agent.0` for the default path); deployments pointing `channel_path` at a raw device node or symlink with a different basename (for example `/dev/vport0p1`) must set `[agent] channel_port_name = "org.qemu.guest_agent.0"` explicitly. The block above (`packaging/config.toml`) shows every key's default for a general-VM lifecycle profile; confidential VM (CVM) installations install `packaging/config-data-protection.toml` instead (§5.9), which turns `information`, `fstrim`, `shutdown`, and `suspend_ram` off together (`fstrim` remains an explicit guest choice because its reply lists eligible mount paths even when `information = false`).

### 8.3 Device Node Permissions

The virtio-serial channel is a **single-open device**: only one process can hold it at a time. This is the primary OS-level isolation between the agent and any other local process. The following udev rule must be installed (e.g. `/etc/udev/rules.d/99-qeminga.rules`):

```
SUBSYSTEM=="virtio-ports", ATTR{name}=="org.qemu.guest_agent.0", \
    OWNER="qeminga", GROUP="qeminga", MODE="0600"
```

The daemon's first open attempt runs while still root (before privilege drop, §5.4), so an already-present port can succeed at startup even under its default `root:root` `0600` ownership; once privileges are dropped, the privileged executor runs as UID/GID `600` (`qeminga`) and cannot perform a deferred initial open or reopen the port when the transport requires a fresh open (`RequestChannelReopen`) under `root:root` `0600` ownership. This rule transfers ownership to `qeminga` so the dropped executor can open and verify the backing character device whenever a fresh open is needed and pass that single descriptor to the unprivileged host-facing parser (`qeminga-parser`, UID/GID `601`, zero capabilities) — inherited across `execve` as fd 4 on healthy startup (with clean host disconnect/drain resuming on the same descriptor), or transferred via `SCM_RIGHTS` over `IPC_FD` (`3`) on a deferred open or transport-reset fresh open — closing its own copy immediately (leaving `qeminga-parser` unable to open the device path directly). Both `qeminga` (`600:600`) and `qeminga-parser` (`601:601`) have no login shell and are provisioned by `packaging/sysusers.d/qeminga.conf`. The residual exposure is that a process running as `qeminga` or as root can still open the channel and speak directly to QEMU. This rule protects against unprivileged co-tenants, not a root process.

### 8.4 Packaging and Service Conflict

qeminga and `qemu-guest-agent` must never run together: both contend for the single-open channel and can race responses even if both start successfully. A distribution package declares a package conflict where supported, and the qeminga system unit uses `Conflicts=qemu-guest-agent.service` plus explicit ordering after that unit. Installation stops and disables the upstream service before enabling qeminga; a migration does not share or multiplex the existing channel.

The shipped systemd unit deliberately does not bind to the virtio-port device unit: a service held by `BindsTo=`/`After=` on a missing device would never reach the recovery of §4.4 after a crash while frozen, so the daemon makes one privileged open attempt and its reopen loop (§5.7) retries once the device appears. The unit starts before ordinary multi-user workloads. `/run/qeminga` is created at boot by a `tmpfiles.d` rule and re-provisioned by privileged `ExecStartPre` lines before every start, owned by the `qeminga` account (not through `RuntimeDirectory=`, which with no `User=` re-applies root ownership before every `ExecStart` and would leave the dropped daemon unable to create or remove its marker). This lets the recovery marker use `openat(..., O_CREAT|O_EXCL)` without a runtime `mkdirat`. For the default `fsfreeze_max_timeout_secs = 300`, it sets `TimeoutStopSec=330s`; any change to the hard cap must keep `TimeoutStopSec` greater than that cap plus a thaw-drain margin, or service-stop deferral deliberately falls back to marker recovery (§5.7). `fsfreeze_operation_timeout_secs` (§4.4) is validated to be at most the hard cap, so the same figure bounds the deferral of a stop received during a freeze walk.

At startup, an `EBUSY` opening the channel is a terminal, explicit `channel_already_open` error, not an in-process retry. This makes a boot-time single-open race with a leftover agent, debugger, or local process visible to the operator instead of presenting as a healthy but unreachable agent. An `EBUSY` on a later reopen is terminal for the channel in the same way, but while a filesystem may be frozen the process stays until it is thawed (§5.7).

The unit confines ordinary filesystem writes to `/run/qeminga` via `ProtectSystem=strict`, `ProtectHome=read-only`, `ReadWritePaths=-/run/qeminga`, `ProtectKernelTunables=yes`, `BindReadOnlyPaths=/sys /dev`, `ReadOnlyPaths=/run`, `SystemCallFilter=~@mount`, and `UMask=0077` (#66). `ProtectSystem=strict` and `ProtectHome=read-only` apply `MNT_READONLY` at the mount layer rather than `SB_RDONLY` on superblocks, so `FIFREEZE`/`FITHAW`/`FITRIM` on `O_RDONLY | O_DIRECTORY` descriptors keep working on root and separate `/home` mounts while ordinary files outside `/run/qeminga` — including files writable to UID `600` under Unix permissions — fail with `EROFS`; `BindReadOnlyPaths=/sys /dev` and `ReadOnlyPaths=/run` ensure `/sys`, `/run`, `/dev` itself, and every filesystem already mounted beneath `/dev` (such as `/dev/shm` and `/dev/mqueue`) are genuinely read-only even on systemd releases (such as v255) where `MountAPIVFS` otherwise leaves them writable, while Linux `MNT_READONLY` still permits `O_RDWR` open and I/O on existing character devices; the leading `-` on `ReadWritePaths=-/run/qeminga` lets `ExecStartPre=+` provision an absent marker directory before `ExecStart`'s confined namespace runs while preserving any existing marker across restarts; and `SystemCallFilter=~@mount` prevents remounting them even while `CAP_SYS_ADMIN` is held. `PrivateTmp=no` and unset `PrivateDevices` stay deliberate so `/tmp`/`/var/tmp` do not receive writable private tmpfs overmounts and `/dev/virtio-ports/org.qemu.guest_agent.0` stays reachable for post-drop reopen. Moving `[agent] state_path` or opting into `suspend_ram` requires a companion unit drop-in (`ExecStartPre=` + `ReadWritePaths=` + `ReadWritePaths=-<custom-dir>` for a custom marker — whose every ancestor component must remain root-owned and non-writable by `qeminga` or untrusted users for the entire lifetime of the path, such as directly under `/run`, because `ExecStartPre=+`, systemd's `ReadWritePaths` namespace setup, and `Marker::open` each resolve the pathname independently — or `ReadWritePaths=/sys/power/state` alongside `tmpfiles.d/qeminga-suspend.conf` for suspend); residual writable locations (world-writable `/dev` character devices, `/proc/self/` attributes, and filesystems mounted later in the guest's system-manager mount namespace after the service starts, which propagate into the service namespace with their original mount flags) are inventoried in `packaging/README.md`.

### 8.5 Supported Platform Matrix

| Dimension | Supported baseline |
|---|---|
| Operating system | Linux only |
| Architectures | `x86_64-unknown-linux-gnu` and `aarch64-unknown-linux-gnu`, each with its own seccomp profile and CI coverage |
| Kernel | Linux 5.4 or newer with seccomp-BPF and the requested filesystem ioctls available |
| Service manager | systemd 245 or newer for the shipped unit hardening (`ProtectSystem=strict`, `ProtectHome=read-only`, `ReadWritePaths=`, `ReadOnlyPaths=`, `BindReadOnlyPaths=`, `ProtectKernelTunables=yes`, `SystemCallFilter=~@mount`, `ProtectClock=yes`) |
| Execution context | A systemd-managed VM in the initial user namespace; unprivileged containers are unsupported for freeze/trim |
| Runtime state | systemd creates `/run/qeminga` for the recovery marker before the daemon starts; qeminga never creates this directory after seccomp is installed |
| Freeze coverage | ext4 and XFS are required interoperability targets; other local filesystems are eligible only when their `FIFREEZE` behavior is tested |
| Excluded mounts | Pseudo and network filesystems; duplicate bind mounts are de-duplicated by filesystem identity |

---

## 9. Audit Log Format

Outside a freeze window, every received command is written as a structured JSON line to `stderr`, captured by the service manager (e.g., `systemd`):

```json
{
  "timestamp": "2026-08-16T20:00:00.000Z",
  "level": "INFO",
  "event": "command_received",
  "method": "guest-fsfreeze-freeze",
  "id": 42,
  "disposition": "allowed",
  "freeze_state_before": "thawed"
}
```

Denied commands use `"disposition": "denied"` and include `"reason"`.

The `id` field preserves the protocol's signed 64-bit integer; `42` is only an illustrative value. For a method longer than 64 UTF-8 bytes, the record uses `method_prefix`, `method_len_bytes`, and `method_digest` instead of the raw `method`.

### 9.1 Logging During Freeze — Hazard and Mitigation

**G7 (auditability) and G2 (fsfreeze) are in direct conflict.** After `FIFREEZE`, writes to a frozen superblock block indefinitely in `D` state:

- journald captures `stderr` → writes to `/var/log/journal` (on a frozen filesystem) → journald blocks → its socket buffer fills → the agent's next `tracing` write blocks → the agent can no longer read from the virtio channel → `guest-fsfreeze-thaw` is never received → the guest is permanently frozen. The watchdog task is in the same process and shares the same blocked write path.

**Mitigation:** entering `Freezing` synchronously swaps the normal sink for a **64 KiB byte-bounded in-memory ring buffer** before the recovery marker is written. Log records are written to this buffer without I/O; the bounded method projection in §5.2 prevents one field from defeating the byte limit. No descriptor that might reach a frozen filesystem is written until the state is `Thawed`.

While frozen, records accumulate in the ring. On overflow, the oldest records are discarded and a loss counter is retained. The thaw transition explicitly triggers a flush to the normal sink, beginning with the loss count if nonzero; a background flusher may continue draining only while `Thawed`. Recovery-marker startup follows the same rule and delays normal log and pid-file creation until thaw. Reads from the already-open virtio channel remain safe, which is why the frozen-safe command set can still receive a thaw request.

**No sink I/O on the agent's own paths (#43 §3).** The sink is written by one dedicated writer thread and by nothing else; the thread is started after the privilege drop (§5.4), and until then records wait in the queue. Outside a freeze window a record is placed in a byte-bounded delivery queue (256 KiB) and the caller returns; entering the ring and flushing it back only move records between the ring and the queue (the ring's loss record first, then its records in order, behind whatever was queued before the window), so the thaw's finalisation, the coordinator's settlement and the watchdog's drain never wait for journald, and the terminal state and the marker are finalised whether or not a single record has been delivered. While the mode is the ring the writer thread parks even with records queued from before the window, so nothing is written between the first `FIFREEZE` and the thaw; a write already in flight when the window opened completes on that thread alone. A sink that stops reading therefore blocks the writer thread and nothing else; records that arrive while the queue is full are dropped rather than the daemon held, and records the sink refuses are dropped too. Every loss is accounted for where it happened: a loss record (`audit_records_lost`, with `lost` and a `reason` of `ring_overflow`, `sink_backpressure` or `sink_error`) is delivered at the position of the gap, and a loss record the sink refuses is kept until the sink accepts something again, without spinning on a dead sink. A gap holds a count per reason and adjacent losses merge into one gap whatever their reasons, so the queue never holds more than one gap between two records and its entries, not only its bytes, are bounded by what the byte budget admits: a freeze window overflowing behind a full queue adds to the gap already there rather than appending two markers per window. The writer owns the item it is delivering: it is taken out of the queue for the write and stays counted (its bytes, its losses) until delivered or put back, so a loss recorded while a gap's records are on their way to the sink starts a new gap behind it and is never written off with the old one; reported plus unreported losses always equal the losses that happened. Delivery is in order, the queue being FIFO. `guest-shutdown` gives its own audit record a bounded chance (2 s) to be delivered before `reboot(2)`; a blocked sink delays the shutdown by that much and no more, and the shutdown path touches no descriptor itself (the writer thread may be blocked in a write to stderr, holding the process's stderr lock, so nothing on that path flushes stderr). The daemon's exit paths, a refusal after logging started and the end of serving alike, flush the ring and give delivery the same grace: a refusal that came after recovery logging started (§4.4) is reported on the way out rather than left in a ring nothing will drain, and the global subscriber's handle, which lives as long as the process, is never relied on for a last-handle drain.

---

## 10. Decisions

| # | Decision |
|---|---|
| D1 | `guest-suspend-ram` is **opt-in**: disabled by default. Enable via `[features] suspend_ram = true` in `config.toml`. |
| D2 | `guest-fstrim` is **included**: enabled by default; can be disabled via `[features] fstrim = false` in `config.toml`. |
| D8 | `guest-shutdown` and the information commands are runtime switches (`[features] shutdown`, `information`, both on by default) so a data-protection deployment can turn them off; the capability set and the seccomp profile follow the switches (§5.9). |
| D3 | The threat model for the configuration file is **out of scope**: if the host can overwrite `/etc/qeminga/config.toml` it can replace the agent binary entirely. OS-level file permissions are the appropriate control. |
| D4 | A freeze watchdog is **required** and is fully specified in §4.4. The idle timeout defaults to 30 seconds and the hard cap to 300 seconds; both are configurable in `config.toml`. |
| D5 | A pre-freeze recovery marker is mandatory. It is created before any `FIFREEZE`, retained through failures, and forces a conservative frozen-only recovery mode after an unexpected process exit. |
| D6 | qeminga supports Linux 5.4+ on x86-64 and arm64 in the initial user namespace. Seccomp policies and CI are architecture-specific. |
| D7 | `CAP_DAC_READ_SEARCH` is retained with `CAP_SYS_ADMIN` and `CAP_SYS_BOOT` so a protected local mountpoint cannot silently make the entire snapshot path fail. |

---

## 11. Improvements Over Upstream `qemu-ga` Beyond Rust

qeminga is a deliberately constrained replacement for the general-purpose upstream agent, not a feature-for-feature successor. The following are design and implementation improvements independent of the choice of programming language; they describe qeminga's security and operational contract rather than claiming that every upstream deployment lacks equivalent local hardening.

| Area | qeminga improvement | Operational effect |
|---|---|---|
| Command exposure | A source-reviewed, default-deny command subset replaces the broad, configurable general-purpose RPC surface. Denied execution, file-I/O, credential, and topology-mutation commands cannot be enabled by runtime configuration. | Reduces the host-to-guest control surface to lifecycle and snapshot operations. |
| Host-input containment | Fixed frame, nesting, string, and audit-field bounds are paired with deterministic newline and `0xFF` resynchronisation. | Malformed or oversized channel input cannot permanently desynchronise the protocol or grow audit work without bound. |
| Privilege containment | Dedicated-account execution, a bounded capability set, `PR_SET_NO_NEW_PRIVS`, and target-specific seccomp policies are normative and verified with an installed-filter command matrix. | Limits the damage of a parser or handler defect after the channel is opened. |
| Freeze liveness and recovery | An idle-plus-hard-cap watchdog bounds abandoned snapshots (upstream Linux has no freeze timeout); a pre-freeze marker on an unfreezable, startup-validated path drives conservative restart recovery. | Avoids indefinite freezes after a host failure, and guarantees the recovery marker itself can never block on a frozen filesystem. |
| Freeze-window auditability | A byte-bounded in-memory audit ring defers sink I/O, records loss on overflow, and flushes after thaw. | Preserves useful audit evidence without allowing journald or another frozen filesystem to deadlock the thaw path. |
| Deployment guardrails | Single-open startup failures are explicit, the upstream service is conflicted, and systemd creates the marker directory and couples stop timing to the freeze bound. | Turns common migration and boot-time availability failures into observable configuration errors. |

---

## 12. Acceptance Criteria

| ID | Criterion |
|---|---|
| AC1 | `guest-exec` and all other denied commands return `{"error": {"class": "CommandNotFound", ...}}`. |
| AC2 | `guest-fsfreeze-freeze` followed by `guest-fsfreeze-thaw` succeeds on a real Linux ext4 or xfs filesystem. |
| AC3 | After the UID transition, `CapEff`, `CapPrm`, and `CapBnd` contain exactly `CAP_SYS_ADMIN` and `CAP_DAC_READ_SEARCH`, plus `CAP_SYS_BOOT` only when `[features] shutdown = true` (with `shutdown = false`, `CAP_SYS_BOOT` is dropped from all five sets including `CapBnd`), while `CapInh` and `CapAmb` are empty; no other capability can be regained from the bounding set. |
| AC4 | An oversized (> 64 KiB) frame is rejected, the decoder re-syncs to the next newline, and the subsequent valid command is handled correctly (no permanent desync). |
| AC5 | A flood of 1000 `guest-ping` requests within one second is rate-limited; the daemon continues serving subsequent valid requests. |
| AC6 | `Cargo.lock` is committed; `cargo audit` and `cargo deny` report zero policy violations in CI and `cargo audit` also runs on a schedule. |
| AC7 | `cargo clippy -- -D warnings` produces zero warnings. |
| AC8 | All unit tests pass under `cargo test`. |
| AC9 | While `Frozen`, every command outside the frozen-safe set is rejected with `GenericError` without touching a filesystem; `guest-fsfreeze-thaw` is accepted regardless of rate-limiter state. |
| AC10 | Freeze → `SIGKILL` the agent → restart: the pre-freeze marker puts the agent in recovery mode, it refuses non-thaw commands, and a subsequent `guest-fsfreeze-thaw` successfully drains and thaws the filesystems. |
| AC11 | Freeze watchdog: if `guest-fsfreeze-status` heartbeats stop for `fsfreeze_idle_timeout_secs`, the filesystems are automatically thawed; if heartbeats continue past `fsfreeze_max_timeout_secs`, the filesystems are thawed regardless. |
| AC12 | `guest-shutdown` does not emit a JSON-RPC success response on the channel; the VM exits cleanly. |
| AC13 | Under sustained logging volume with a filled journald pipe, a freeze/thaw cycle completes without a write to a frozen filesystem; any ring overflow is reported after thaw. |
| AC14 | The frame decoder survives a `cargo fuzz` corpus for at least one hour with no panic, hang, or unbounded allocation, including oversized-frame discard and resynchronisation cases. |
| AC15 | With seccomp **installed**, the full allowed-command matrix passes on x86-64 and arm64 in CI, including a freeze/thaw cycle that creates the marker with `openat(O_CREAT|O_EXCL)`, `fsync`s it, and removes it with `unlinkat`, and after every dependency update. |
| AC16 | Against real libvirt, `virsh domfsfreeze`, `virsh domfsthaw`, `virsh domifaddr --source agent`, and `virsh shutdown --mode agent` succeed. |
| AC17 | Freeze succeeds with tmpfs and bind mounts present and can open a mode-0700 local mountpoint; unsupported or duplicate mounts do not turn the operation into a hard failure, and an `EBUSY` mount does not inflate qeminga's freeze count. |
| AC18 | Channel EOF/reopen during a freeze preserves the recovery marker and frozen state; after reconnection, a thaw request completes successfully. |
| AC19 | `guest-info` returns `version` and `supported_commands` with `name`, `enabled`, and `success-response`; disabled optional commands remain listed as disabled, `guest-shutdown` and `guest-suspend-ram` report `success-response: false`, and denied commands are absent. |
| AC20 | Freeze operation deadline (§4.4): with one target frozen and the next target's `FIFREEZE` blocked past `fsfreeze_operation_timeout_secs`, the frozen target is thawed through its descriptor while the call is still blocked, no further target is authorised, the request fails with `GenericError`, status keeps answering `frozen` and the marker stays until the blocked call returns; a late success is thawed through its own descriptor and never published as `Frozen`; a thaw, a stop or a terminal channel error during the operation joins or waits for it instead of draining or exiting on its own; and through the production channel loop a thaw sent while the freeze reply is pending reaches the operation, status is served while a recovery drain is blocked, and replies keep request order. Evidence is a gated kernel double and a manual clock; no real blocked `FIFREEZE` is reproduced. |
| AC21 | A freeze operation that ends with nothing frozen and nothing held (an empty plan, a `guest-fsfreeze-freeze-list` matching nothing, a plan every target of which was skipped) replies `0`, removes its marker and settles `Thawed` with no watchdog armed; an `EBUSY` target, an uncertain result or a marker that cannot be removed keeps `Frozen` with the marker, the last reported as an error. The count of `guest-fsfreeze-freeze-list` names the distinct requested superblocks this operation froze and nothing else, so a controller requesting one mount point per required superblock and demanding `count == requested` fails closed on a missing, unsupported, unmatched or busy target (§4.2 "Coverage"). |
| AC22 | The snapshot controller contract (§4.5): a controller following the protocol accepts a cycle as quiesced only when the freeze covered every required superblock and the thaw found every one of them still frozen; a lease expiring before or during the cut or between two volumes, a delayed or aborted freeze reply, a crash before the reply, a guest reboot, an external thaw, an uncovered request (a required mount point that leads nowhere, one under an ancestor a mount covers, or one whose name a hidden superblock also carries: a name selects the superblock the pathname leads to by the mount graph, never two, and the freeze opens it on that name only) and a thaw reply arriving past the cycle budget (whatever its count: a restarted agent's recovery re-arms the cap) are all rejected, an agent restart while frozen is not, and a verdict is never revisited because a later upload ran long. The single-controller assumption behind the thaw count is stated and its limit is pinned by a test. |
| AC23 | With the audit sink blocked throughout (never drained during the assertion), a freeze/thaw cycle finalises its marker and publishes `Thawed`, `guest-fsfreeze-status` and `guest-ping` answer, and a further freeze/thaw cycle completes; records are delivered in order once the sink moves, with losses (queue full, sink error, ring overflow) reported by a loss record at the position of the gap. No sink write ever happens on a caller's thread, under the router's lock, or while the ring is in use. |
| AC26 | Every bound of §5.10 is enforced and tested: sustained malformed and denied traffic with the audit sink blocked keeps the delivery queue within its capacity (excess dropped and counted) while the dispatcher keeps answering; repeated thaws behind a blocked drain are held to the session's places and each answered from the kernel's state; a mount table or an interface list whose reply would exceed its bound is an explicit error, never a truncated list; a slow or non-reading host and a blocked log sink do not prevent autonomous recovery. |
| AC25 | With `[features] shutdown`, `information` and `fstrim` off, the daemon runs with `CapEff`, `CapPrm`, and `CapBnd` containing exactly `CAP_SYS_ADMIN` and `CAP_DAC_READ_SEARCH` and with `CapInh` and `CapAmb` empty (`CAP_SYS_BOOT` absent from all five sets), under a profile without `reboot`, `sync`, `uname`, `statfs`, the netlink syscalls or `socket`, and with `FITRIM` not an allowed ioctl; the disabled commands answer `CommandNotFound` "has been disabled" in every state and `guest-info` lists them disabled; freeze, thaw, status and the controls work and recovery is unaffected; no host request changes the profile. |
| AC24 | Under the default `[agent] hardening = "enforced"`, startup is refused with `EX_CONFIG` and a recovery marker untouched when the seccomp filter is disabled, not compiled in, logging-only or not installed, when the capability drop did not run, or when a test-kernel substitution is requested; the installed artifact under the shipped unit runs as uid 600 with exactly the AC3 capability sets, `NoNewPrivs` set and `Seccomp` in filter mode, refuses a denied command, freezes and thaws a real filesystem, and refuses a test-kernel request; a release build cannot carry the substitution. |
| AC27 | CVM disclosure boundaries (§5.9, §4.4, §4.5): the documented CVM installation defaults to `packaging/config-data-protection.toml` (disabling inventory and `guest-fstrim` together, with explicit guidance on `guest-fstrim`'s mount-path replies, the v1 single-freezer assumption of §4.2, and the v1 mount-binding assumption of §§4.5/5.9); when `guest-get-fsinfo` is enabled, it lists only mounts visible in the mount tree with valid UTF-8 mount points (erroring on a non-empty mount table lacking a `/` root, preferring visible UTF-8 bind aliases, omitting non-representable mounts while full-guest freeze stays byte-exact for still-reachable raw non-UTF-8 directory paths, opening targets with metadata-only `O_PATH`, verifying both device and mount ID via `statx(STATX_MNT_ID)` with bounded `/proc/self/fdinfo/<fd>` fallback on Linux 5.4–5.7 before `fstatfs(2)`, and discarding sizes if the open `/proc/self/mountinfo` descriptor reports a namespace change via `ppoll(POLLPRI)`) and emits an opaque per-superblock `fs-N` identifier scoped to that single reply (never publishing raw mount sources or device numbers); error replies from `guest-fsfreeze-freeze`, `guest-fsfreeze-freeze-list` and `guest-fsfreeze-thaw` (including an in-flight abort or join, rollback, marker failure and recovery thaw) carry only `GenericError`, a fixed reason (without configured timeout durations), accurate recovery state (using fixed `abort accepted, recovery pending` wording without stale state or marker claims across the unsettled join window and during unresolved preparation) and counts, keeping mount names, alternate paths, device numbers, marker paths and configured timeouts in guest-local diagnostics only; and `guest-fstrim` open-failure errors likewise emit fixed reasons without alternate aliases or device numbers. |
