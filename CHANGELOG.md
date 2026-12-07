# Changelog

All notable changes to qeminga. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/); versions follow
semantic versioning.

## [Unreleased]

### Security

- `serde_json` 1.0.151 → 1.0.157 in `Cargo.lock` and `fuzz/Cargo.lock` for
  RUSTSEC-2026-0649 (`RawValue` deserialization from `Map` skips JSON
  validation) and RUSTSEC-2026-0650 (`Value` parsing stack overflow via
  `$serde_json::private::RawValue`).
- `pin-project-lite` 0.2.17 → 0.2.19 in `Cargo.lock` and `fuzz/Cargo.lock`
  (replacing yanked 0.2.17 with 0.2.19's macro-parsing and drop-guarantee
  fixes).
- CVM first-release disclosure boundaries and single-freezer guidance
  (design §4.2, §4.4, §4.5, §5.9, AC27, T6.9, #53):
  - `packaging/README.md` now installs `packaging/config-data-protection.toml`
    as the CVM installation default (disabling inventory and `guest-fstrim`
    together), documents that `guest-fstrim` replies independently list
    eligible mount paths even when `information = false`, and states the v1
    single-freezer (`OQ-11`) and mount-binding (§§4.5, 5.9) assumptions
    explicitly. `packaging/config-data-protection.toml` is bundled in the
    release candidate manifest.
  - `guest-get-fsinfo` lists only mounts that are both visible in the mount
    tree (reusing `FreezePlan::restrict_to`'s visibility resolution and
    returning an explicit error on a non-empty mount table lacking a `/`
    root) and valid UTF-8 (preferring visible UTF-8 bind aliases and
    omitting non-representable mounts so every advertised `mountpoint`
    round-trips byte-exact without lossy `U+FFFD` collisions, while
    full-guest freeze stays byte-exact for still-reachable raw non-UTF-8
    directory paths), keeps `/proc/self/mountinfo` open across the walk,
    opens each target once with a metadata-only
    `O_PATH | O_NOFOLLOW | O_CLOEXEC` descriptor, verifies both superblock
    device and mount ID (`statx(STATX_MNT_ID)` on Linux 5.8+, falling back
    to a bounded 4 KiB read of `/proc/self/fdinfo/<fd>` on Linux 5.4–5.7)
    before calling `fstatfs(2)` (preserving sizes on regular-file bind
    mounts and avoiding automount activation), checks `ppoll(POLLPRI)`
    (latched on first change) before and after each target so racing
    replacements — including unmount-and-rebind mount-ID recycling — omit
    sizes, and emits an opaque per-superblock `fs-N` identifier valid
    within that single reply instead of raw mount sources or device
    numbers.
  - All freeze/thaw lifecycle errors (`guest-fsfreeze-freeze`,
    `guest-fsfreeze-freeze-list`, `guest-fsfreeze-thaw`, including in-flight
    abort/join, rollback, marker failure, and recovery thaw) emit only
    `GenericError`, a fixed reason (without configured timeout durations),
    accurate recovery state (using fixed `abort accepted, recovery pending`
    wording without stale state or marker claims across the unsettled join
    window and during unresolved preparation), and target counts; mount
    names, alternate paths, device numbers, marker paths, and configured
    timeouts remain in guest-local diagnostics only. `guest-fstrim`
    similarly keeps alternate aliases and device numbers out of per-path
    open-failure wire errors.
- `rustix` 1.1.4 → 1.1.6 in `Cargo.lock` for RUSTSEC-2026-0486 (xattr
  zero-length buffer soundness; dev-dependency-only via `tempfile`/`proptest`).
- tokio 1.53.1 → 1.53.3 in `Cargo.lock` and `fuzz/Cargo.lock` for
  RUSTSEC-2026-0386 (`AsyncFd::new` and related constructors violate I/O
  safety). The channel no longer calls the deprecated constructors:
  `kernel::async_fd::OwnedAsyncFd` registers the channel's `OwnedFd` with
  the `unsafe` `AsyncFd::register` (tokio's own recommended pattern for an
  owned descriptor; no safe constructor exists) and keeps its contract by
  construction, owning the descriptor and never handing out `&mut` access to
  it. The `unsafe` stays in `src/kernel/` (design §5.6).

### Added

- Nightly AI maintenance workflow (`.github/workflows/ai-maintenance.yml`,
  `.github/actions/ai-maintenance/`, T6.12): a coding agent (Claude Code,
  OpenAI Codex or the Antigravity CLI, with room for more providers)
  follows the instructions in the `AI_MAINTENANCE_PROMPT` secret, using
  API keys from the ordered `AI_KEY_POOL` secret and falling back to the
  next key or provider when one is exhausted (`ordered` and `round-robin`
  routing; model and optional reasoning effort as one setting,
  `"<model> [effort]"`, per pool entry or per provider). Its changes are
  opened as a pull request, then review feedback from trusted authors is
  addressed in rounds until the pull request has been quiet for 90
  minutes. Each attempt runs in its own container with only its own key,
  on a fresh copy of the checkout, out of reach of the runner's files and
  credentials; CLIs are installed in containers without keys; the agent job
  uses no cache, container output can't issue workflow commands, and the
  raw prompt and attempt files stay owner-only and are removed when the
  run ends. The
  agent's work leaves its job only as a patch, checked byte for byte (file
  names included) for pool keys and refused if it touches
  `.github/workflows/`, and a job with
  write access but no keys publishes it. Developer tooling only, with no change to
  the daemon.
- GitHub-hosted `x86_64` libvirt KVM smoke lane
  (`.github/workflows/libvirt-kvm-hosted.yml`, T6.11, #53 in part): on
  GitHub-hosted `ubuntu-24.04` runners, enables `/dev/kvm` for the
  unprivileged `runner` user via the `99-kvm4all.rules` udev workaround
  (`OPTIONS+="static_node=kvm"`, with mode checks both fail-fast before
  package installation and inside `preflight` afterwards), reuses
  `scripts/ci/libvirt-kvm-smoke.sh` in unprivileged `qemu:///session`
  mode (no `sudo` during the run, no `libvirt-daemon-system`), proves
  hardware KVM acceleration (`info kvm` enabled, `-accel kvm`, no TCG
  fallback), installs the SHA-256-anchored release candidate inside a
  pinned Ubuntu 24.04 guest, runs `scripts/e2e-libvirt.sh` (AC16), shuts
  down via the agent, and records `suite: "libvirt-kvm-smoke-v1"` with
  `accelerator: "kvm"` (emitting a structured failure `result.json` even
  when an early `/dev/kvm` or setup step fails before `run` starts).

- libvirt TCG smoke lane (`.github/workflows/libvirt-tcg.yml`, #53 in
  part): on GitHub-hosted runners, natively on x86-64 and aarch64, the
  release candidate built in the same run is installed with the shipped
  packaging in a disposable Ubuntu 24.04 guest under real libvirt with
  QEMU's TCG accelerator, its production state is checked from inside
  the guest, `scripts/e2e-libvirt.sh` runs against it and the guest is
  shut down through the agent; `result.json` records `accelerator: tcg`.
  Smoke evidence, not a KVM run or a release qualification.

- Freeze operation deadline (`[agent] fsfreeze_operation_timeout_secs`;
  omitted it derives `min(60, fsfreeze_max_timeout_secs)`, an explicit
  value must be at most the hard cap): a `guest-fsfreeze-freeze` whose
  walk is still inside `FIFREEZE` when the deadline expires is aborted;
  the targets frozen so far are thawed through their descriptors while
  the blocked call is still awaited, the request fails with a
  `GenericError` carrying a fixed cause, recovery state and counts (with
  the in-flight target and configured timeout duration logged locally in
  guest diagnostics), and once preparation has created the marker, the
  marker, the frozen gate and the freeze-safe audit mode stay until the
  operation settles (design §4.4 "Operation deadline", §5.9, OQ-8
  freeze-walk part, #39, #53).

### Added

- Design §4.5, the snapshot controller contract: what the freeze, status
  and thaw replies mean, the one supported protocol for the interval a
  freeze protects (one mount point per required superblock, one freeze
  per cycle under a client timeout, heartbeats and a cycle budget under
  the hard cap, one thaw, quiesced only when the freeze count and the
  thaw count both equal the number requested), its assumptions and
  their limit; the reference controller in `tests/controller_contract.rs`
  exercises it against the production coordinator and watchdog (#43 §1);
  a thaw reply past the budget is rejected whatever its count. The
  scripted kernel can model the freeze nesting depth per superblock
  (`FakeKernel::track_freeze_depth`), and a harness can end a dead
  instance's tasks as a crash would (`Context::abort_tasks`, hidden from
  the documented API; the daemon never calls it).

- `guest-get-fsinfo` and `guest-network-get-interfaces` refuse a reply
  whose line on the wire (envelope included) would exceed 1 MiB and
  256 KiB respectively, with an explicit error naming the bound instead
  of a truncated list; design §5.10 inventories
  every bound the host can drive and states the failure model (#43 §6).
- The data-protection profile (#43 §5): `[features] shutdown` and
  `[features] information` (both on by default) switch `guest-shutdown`
  and the information commands off like `fstrim`; a disabled command
  answers `CommandNotFound` "has been disabled" and `guest-info` lists
  it disabled. The capability set and the seccomp profile follow the
  switches: without `shutdown` the daemon gives up `CAP_SYS_BOOT`,
  `reboot` and `sync`; without `information` `uname`, `statfs`, the
  netlink syscalls and `socket`; without `fstrim` the `FITRIM` ioctl.
  `packaging/config-data-protection.toml` is the profile with all of them
  off; design §5.9 records the residual authority.
- `[agent] hardening = "enforced"` (the default): the daemon refuses to
  serve the host (exit 78, one line, the recovery marker untouched)
  unless it was started as root with the seccomp filter compiled in,
  enabled and installed in its enforcing mode (an installer the kernel
  refuses is that refusal, not an `EX_OSERR` exit), and refuses a
  test-kernel request; a refusal after recovery logging started is still
  reported on the way out; `"unenforced-development-only"` is the one opt-out, for a
  development host. A release build cannot carry the `test-fakes`
  feature. **Deployments built without `--features seccomp` stop
  starting until rebuilt with it** (#43 §4; recovery procedure in
  `packaging/README.md`).

### Fixed

- Virtio-serial startup and host-disconnect race under fast KVM guests
  (`src/channel.rs`, `src/kernel/async_fd.rs`, design §5.7, §5.10): once the
  reactor latches hangup closed readiness (`WRITE_CLOSED` on writes, or
  `READ_CLOSED` on a non-closed virtio port), the old registration ends the
  departed session *before* calling `write(2)` or `read(2)` so undelivered
  replies cannot leak to a reconnected peer and the new peer's first request
  cannot join onto an old partial frame; when Linux `virtio_console` reports
  an open port whose host side is not yet connected or has disconnected
  (`POLLIN | POLLHUP` without `POLLOUT`, `POLLERR`, `POLLNVAL`, or
  `POLLRDHUP`), `qeminga` abandons undelivered replies for the departed
  session while letting accepted commands finish, deregisters the old Tokio
  reactor registration while retaining the underlying descriptor together
  with its input-queue boundary state (preventing `VSERPORT_CHANGE
  (open=false)` from racing `libvirtd`), drains unread stale driver bytes
  while disconnected until EOF/`EAGAIN` proves an empty receive queue
  (resetting the port via close-and-reopen whenever ambiguous drain bytes or
  a reconnect occurs before a clean boundary is established), polls
  readiness with `ppoll(2)` under bounded backoff (`10 ms` doubling to
  `500 ms`), and opens each connected session on a fresh reactor
  registration and fresh `FrameDecoder` (avoiding sticky `EPOLLHUP`
  closed-readiness spins on idle ports and keeping idle fast reconnects open
  under bounded empty-EOF pacing). Hot-unplugged ports (bare `POLLHUP`),
  closed PTY/socket peers, and other I/O errors still close and reopen with
  the `1 s` to `30 s` reopen backoff.
- The thaw of a freeze operation this process completed drains the
  descriptors the operation published (its frozen targets and the
  `EBUSY` ones it retained) and nothing else, reading no mount table: a
  superblock the operation never froze, one hidden under a mount over
  its ancestor or one outside a `guest-fsfreeze-freeze-list` request,
  cannot hold the thaw. Before, every thaw discovered every eligible
  superblock through the table and reported a planned one reached by no
  pathname as unrecoverable, so after a freeze through a directory
  overmount the marker and the frozen gate stayed while a filesystem
  that was never frozen remained hidden. Recovery drains (after a
  restart, from `Thawed`, or after an operation or a thaw that lost a
  worker or a drain) keep the table-wide discovery and the conservative
  rule (design §4.2 "Thaw scope"; #43, external review).
- `guest-fsfreeze-freeze-list`: a mount table whose root carries its own
  id as its parent id (valid per proc_pid_mountinfo(5)) resolved no
  requested name, so the request froze nothing and replied `0`; such a
  root is now walked from (#43, external review).
- `guest-fsfreeze-freeze-list`: a requested mount point selects the
  superblock its pathname leads to now, resolved as the kernel resolves
  the path (from the root mount along the components, by mount ids and
  parents), never a superblock whose mount point is hidden by a mount
  over it or over any directory above it, and the freeze opens a
  selected superblock on the requested name only, so a name that leads
  elsewhere fails the operation instead of an alias standing in. Before,
  a name carried by two targets (one of them hidden) selected both, so
  the count could equal the number requested while a requested
  filesystem was never frozen; a controller relying on the count (design
  §4.2 "Coverage", §4.5) would have accepted that (#43 §1, external
  review).
  superblock mounted at that path now, never a superblock whose former
  mount point has been hidden by a mount over it. Before, a name carried
  by two targets (one of them hidden) selected both, so the count could
  equal the number requested while a requested filesystem was never
  frozen; a controller relying on the count (design §4.2 "Coverage",
  §4.5) would have accepted that (#43 §1, external review).
- Audit delivery is off every recovery and finalisation path (#43 §3):
  the sink is written by one dedicated writer thread through a bounded
  256 KiB delivery queue, so a journald that stops reading blocks that
  thread and nothing else; a thaw finalises its marker and publishes
  `Thawed` whether or not a record has been delivered. The writer parks
  while the freeze-safe ring is in use. Records dropped at a full queue
  or refused by the sink are counted and reported, like the ring's
  overflow, by an `audit_records_lost` record delivered where the gap
  is, now with a `reason` (`ring_overflow`, `sink_backpressure`,
  `sink_error`); the ring's own overflow is reported as a marker, so a
  full queue cannot lose the report. `guest-shutdown` waits at most 2 s
  for its own record before `reboot(2)` and no longer flushes stderr
  itself (the writer thread may hold the stderr lock while blocked in a
  write). The daemon's exit paths flush the ring and give delivery the
  same bounded grace, so a refusal after recovery logging started is
  reported on the way out. Losses merge into one gap per position with
  a count per reason, so the queue's entries are bounded like its bytes.
  The writer thread is started after the privilege drop (records written
  before then wait in the queue), so every thread of the process is
  created under the dropped ceiling; the privileged tests check every
  thread.
- A freeze that froze nothing and holds nothing (an empty plan, a
  `guest-fsfreeze-freeze-list` matching no mount point, or a plan every
  target of which was skipped) settles `Thawed` with its marker removed
  and replies `0`, instead of `Frozen` with the watchdog armed and the
  gate closed on nothing. An `EBUSY` target, an uncertain result or a
  marker that cannot be removed still keep the conservative state; the
  last is now reported as an error rather than a `0` (#43 §2).

### Changed

- CI runs the test matrix and the privileged suite (loop-mounted ext4 and
  xfs, the capability drop, the enforced seccomp command matrix, SIGKILL
  and watchdog recovery) natively on aarch64 (`ubuntu-24.04-arm`) as well
  as x86-64; each leg proves its architecture first, and the aarch64
  privileged run is the execution evidence for the aarch64 seccomp profile
  (AC15, #51). The aarch64 cross-compile check is retained.
- CI skips every job that builds for a change touching only Markdown that
  no check reads (`scripts/ci/docs-only.sh`; `docs/design.md` and
  `packaging/README.md` are parsed by tests and count as code), so a
  documentation pull request no longer waits on the mutants shards.
- A `guest-fsfreeze-thaw` received while a freeze walk is under way aborts
  the walk and is answered at once with the recovery pending, instead of
  being refused.
- The channel session admits commands by lane: one command that may
  change the guest at a time, in request order among themselves; up to
  three frozen-safe controls beside it (status is served while a
  recovery drain is blocked) and a thaw beside a running freeze (it
  reaches the operation before the deadline, even behind a queued walk).
  The queue has eight places owned from decoding to delivery in request
  order (an overtaking control never takes the place of the command it
  overtook) and a 64 KiB backpressure threshold on undelivered replies,
  so a peer that stops reading stops being read; replies stay in request order; a reply the host is
  slow to read stalls neither the commands behind it nor a stop; a stop
  finishes the commands running before the session ends, and so does a
  lost peer.
- The freeze walk runs one tracked blocking task per target, publishing
  each completed descriptor before the next target is authorised; a late
  completion is drained through its own descriptor and is never published
  as `Frozen`.

## [0.1.0] - 2026-09-03

First release: the complete command set of `docs/design.md`.

### Added

- CI: coverage over the unprivileged suites with `cargo llvm-cov`, an
  85 % floor on production lines (inline test modules and the scripted
  kernel double excluded), and CI,
  tests and coverage badges rendered by `scripts/ci/badge.sh` and
  published to the `badges` branch by a separate job.
- Protocol core: QGA wire types with a strict map-only request parser
  (unknown and duplicate keys rejected, `i64` ids), newline framing with a
  64 KiB frame bound, discard-until-newline and `0xFF` resynchronisation,
  and pre-parse bounds on JSON depth (32) and string length (4096 bytes).
- Static allowlist dispatcher (`match` arms only) with the runtime feature
  gate, per-class token-bucket rate limiting (120/30/10/5/2 per minute,
  thaw and status unlimited), and the frozen gate.
- Handlers: `guest-ping`, `guest-info`, `guest-sync`, `guest-sync-delimited`,
  `guest-get-osinfo`, `guest-network-get-interfaces`, `guest-get-fsinfo`
  (sizes skipped on network, FUSE and autofs mounts; the walk bounded at
  10 s and at most two walks alive at once, so a share whose server is
  gone cannot pile up stuck threads),
  `guest-fsfreeze-status/freeze/freeze-list/thaw`, `guest-fstrim` (reports
  the minimum extent the kernel applied, not the requested one),
  `guest-shutdown` (`sync(2)` then `reboot(2)`: a hard shutdown, no
  service is stopped; no success reply), and the opt-in
  `guest-suspend-ram` (no success reply, as upstream: the host watches the
  QMP `SUSPEND`/`WAKEUP` events).
- Freeze lifecycle: mount plan from `/proc/self/mountinfo`, parsed as
  bytes so a mount point that is not UTF-8 is kept byte-exact (ext4/xfs on
  `/dev` nodes, bind mounts de-duplicated with every mount point of a
  superblock kept as an alias, reverse mount order); every `FIFREEZE`,
  `FITHAW` and `FITRIM` goes through a descriptor opened on one of the
  target's mount points and verified with `fstat(2)` against the planned
  device, so a mount placed over a planned mountpoint is never frozen or
  thawed in its place (a hidden first pathname is retried through an
  alias, the descriptors a freeze opened are held until their drain
  completes, and a superblock no pathname leads to is reported unreachable
  with the recovery state retained); recovery marker created with
  `O_EXCL` + `fsync` before the first `FIFREEZE`, in a directory opened
  once at startup and judged by its device against the plan (never by the
  pathname, which sees neither `..` nor a symlinked parent); thaw drains
  each target until its first error (bounded at 1024 calls) and counts it
  complete only on the kernel's own "not frozen" answer (`EINVAL`, or
  `EOPNOTSUPP` for a filesystem that cannot freeze): a denied or failed
  `FITHAW`, an error from before the ioctl whatever its errno, or a drain
  that never converges keeps the marker and the state `Frozen`,
  a failed freeze rolls back every processed target before reporting the
  first one it could not thaw, the audit flush of a thaw completes before
  the state is published as thawed, watchdog with idle timeout and hard cap
  (deadlines take priority over heartbeats), and recovery mode after a
  crash, armed before and independently of the channel.
- Audit: one structured JSON record per command, method projection with a
  SHA-256 digest for over-long names, and a 64 KiB freeze-safe ring with a
  loss record on overflow.
- Privilege containment: capability drop to `CAP_SYS_ADMIN`, `CAP_SYS_BOOT`,
  `CAP_DAC_READ_SEARCH` under the `qeminga` account with
  `PR_SET_NO_NEW_PRIVS`, and per-architecture seccomp profiles (x86-64,
  aarch64) with `ioctl` restricted to `FIFREEZE`/`FITHAW`/`FITRIM`.
- Channel handling: non-blocking virtio-serial I/O, EOF/HUP reconnect with
  bounded backoff, `EBUSY` as the terminal `channel_already_open` error,
  deferred `SIGTERM` while frozen (and, once thawed, honoured even while a
  reply is stuck on a host that has stopped reading); the runtime is shut
  down under a 5 s bound once the loop has stopped, so an abandoned
  `statfs` cannot hold the exit.
- Packaging: systemd unit (not bound to the port's device unit, so a crash
  while frozen is recovered whether or not the port is there), udev rule,
  sysusers entry, example config.
- Tests: property tests, fuzz targets, an unprivileged end-to-end suite
  over a pty, privileged tests on loop-mounted filesystems, and a manual
  libvirt interoperability script.

### Known gaps

- `guest-shutdown` has hard semantics (`sync(2)` + `reboot(2)`); an orderly
  service-manager shutdown needs `CAP_KILL` or D-Bus and is an open design
  decision (`docs/tasks.md` OQ-1).

- The privileged and seccomp matrix jobs run on x86-64 only; the aarch64
  profile is compiled and checked but not executed.
- The libvirt interoperability script has not yet been run against a real
  host; see `docs/tasks.md` §7.
