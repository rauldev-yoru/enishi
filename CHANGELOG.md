# Changelog

All notable changes to enishi are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/).

## [Unreleased] — 0.1.3

### Security

- **Signed releases (D24).** Every release asset is signed with minisign in CI; `enishi
  update` (newest / `--version`) refuses an asset unless its `.minisig` verifies with the
  release public key compiled into enishi (`RWQuJJSeRb5Gq8KjiXLc45qe1mo2fGgjTDJNcZj0yHBBZ0EdmvvG/tcH`)
  and its trusted comment names that asset and version (no downgrade / cross-platform
  swaps). `SHA256SUMS` stays as transport integrity. Before, a tampered asset with a
  rewritten `SHA256SUMS` was installed.
- `update --from-file PATH` needs `PATH.minisig` (Windows: also the `enishiw` companion's);
  `--allow-unsigned` installs a dev build only after a local confirmation (terminal prompt /
  Windows dialog), is refused for remote (`-d`, peer) and `exec` callers, and is audited.
- `enishi install` verifies a `.minisig` found next to the binary (the installers download
  it) and refuses a bad one.

### Fixed

- **A killed updater can no longer leave a device without a daemon.** On 2026-12-01
  Microsoft Defender quarantined the Windows updater seconds after an rc update finished;
  killed a little earlier (after stopping the daemon), it would have left the PC with no
  daemon. `update.json` is now also a recovery journal (updater pid, backups written before
  the stop), and an interrupted update is completed or rolled back automatically: Linux via
  the updater unit's `ExecStopPost=… update --recover`; Windows via a watchdog trigger on the
  logon task (repeats every minute, a no-op while the daemon runs) plus the daemon's start
  hook, which settles the record (new version kept if it answers, else the backups put
  back). Verified by killing the updater after stop, after swap, during the health check
  and during the rollback on Linux and Windows (design §7 "Update robustness").
- `enishi trust approve` (and `grant`/`reload` that leave changes pending) run inside a
  remote peer's session no longer says "Confirm in the enishi dialog on this desktop…": the
  CLI checks its own ancestry against the daemon's pid (from the IPC connection) and says
  that approval needs a person at the device.
- **Split brain after a heartbeat timeout (#1).** A daemon whose own link dropped could
  fail every redial (`no answer in 3000 ms`) for as long as the peer stayed up, while
  the peer kept its link online — fixed only by a restart. Cause: iroh#4639/#4600 (a new
  connection is pinned to the remote's selected path while any connection with it is
  open). Now 3 failed dials in a row while the peer is still talking trigger a
  **relink**: every connection with that peer, its incoming ones included, is closed
  with code 5 `relink` and both sides redial (at most once per peer per 30 s, backing off
  to 10 min while relinks do not bring the link back). Resumable sessions detach and
  resume across it (D36).
- **Missed heartbeats while the peer is talking (D37).** A heartbeat timeout no longer
  marks the peer offline when its own requests keep arriving (e.g. a bulk upload delays
  our pong); up to 3 misses in a row are tolerated and logged. A silent (sleeping)
  peer still goes offline at the first miss.

### Changed

- iroh 1.4.1 → 1.7.0 (noq 1.7.0) for the relay back-pressure fixes; post-quantum key
  exchange is on by default and still connects to 0.1.3-rc.2 peers (D38).

- **The updater is the staged release asset itself** (`enishi-x86_64-unknown-linux-gnu`,
  Windows `enishiw-x86_64-pc-windows-msvc.exe` — the published, signed hash), not a renamed
  copy of the running binary (`enishi-updater.exe`); the staging dir is emptied after every
  update (success, failure, rollback, recovery) and leftovers of older versions are deleted.
- Windows: stopping the daemon for an update or `install` ends the task and waits up to
  10 s for it to exit; it is terminated only if still running after that.
- Windows: the logon task has a second trigger, a 1-minute watchdog (`IgnoreNew`). A daemon
  stopped with `schtasks /End` comes back within a minute; disable the task to keep it off.
- **Windows: `enishiw.exe` is built by CI** (second bin target with the GUI subsystem) and
  published as `enishiw-x86_64-pc-windows-msvc.exe`, signed and in `SHA256SUMS`; `install`
  takes the `enishiw…exe` next to the CLI instead of patching the PE header locally (one
  stable, reputable hash instead of one per device). `install` refuses without it
  (`cargo build` produces both).
- `install.sh` / `install.ps1` download the signatures (and `enishiw` on Windows);
  `install.sh` verifies with `minisign` when available. The first download's trust root is
  still GitHub + TLS (documented in design §6.5).
- New workspace tool `enishi-sign` (keygen/sign; CI and tests only).

## [0.1.2] — 2026-11-16

### Fixed

- **#12** `schtasks /End` + `/Run` (or any quick stop/start) could leave a device with **no
  daemon**: `/End` returns before the old daemon exits, the new one found it still holding
  the IPC pipe, said "already running" and exited. `enishi up` now waits (≤ 10 s) for an
  instance that holds the endpoint without answering, and only reports "already running"
  for one that keeps answering for 3 s.
- **#13** A link drop (device asleep, Wi-Fi change) killed the remote service process of a
  published stdio/MCP service (`enishi mcp`, transparent MCP, `enishi run`) and the shim
  respawned it on reconnect, losing its state — Playwright MCP `--extension` lost the
  agent's tab and opened a new "Welcome" tab each time. Sessions are now **resumable**
  (design D18): the serving device keeps the process for `detach_ttl`, buffers its output
  and the caller reattaches the same process when the link is back; no handshake replay.

### Added

- `enishi restart [--name N]`: restarts the installed daemon (Linux `systemctl --user
  restart`; Windows: stop the task, wait for the installed `enishiw.exe` — by exact path —
  to exit, kill it by path after 10 s, run the task) and waits until it answers, printing
  its version. Exit 1 when not installed; `-d <device>` is refused with an `exec` hint.
- `detach_ttl` (per `[services.*]` of kind stdio/mcp, and in `[device]` as the default and
  for transparent MCP sessions): how long a session's process outlives a lost link,
  default `10m`, max `24h`, `0` = killed with the link as before.
- Audit events `detach`, `resume`, `expire`, `lost` (fields `event`, `detail`).
- `enishi mcp`: while the link is down, requests in flight wait up to 30 s for their reply
  (delivered after the resume, exactly once); new requests fail fast; cached methods and
  `ping` are answered.

### Notes

- Resuming needs both devices on 0.1.2; with an older peer sessions behave as in 0.1.1.
- A session ends as before (process tree killed) when the TTL expires, when the 8 MiB
  replay buffer overflows while detached, or when the caller goes away (closed client,
  caller daemon stopped). `exec` sessions are not resumable.
- `enishi up` against a healthy instance now takes 3 s to report "already running".

## [0.1.1] — 2026-11-16

### Fixed

- **#11** Updating a device through enishi (`enishi -d pc exec -- irm …/install.ps1 | iex`,
  or `enishi install` from an `exec`) could leave it with **no daemon**: the installer ran
  inside the daemon's job object (Windows) / the unit's cgroup (Linux), so stopping the old
  daemon killed it half-way. Updates now run in a detached updater outside the daemon's
  lifetime (systemd-run transient unit; Windows job breakaway, else a one-shot scheduled
  task) that rolls back to the old binary if anything fails after the stop. `enishi install`
  run from inside the installed daemon hands over to it automatically, and `exec` children
  may now break away from their job object on purpose.

### Added

- `enishi update [--version vX.Y.Z | --from-file PATH] [--check] [--status]`: downloads the
  release asset for this OS (newest, pre-releases included, like the install scripts),
  verifies it against `SHA256SUMS` and `--version`, then stop → swap → start → health check
  (the daemon must answer with the new version), with rollback. Phases are recorded in
  `update.json` / `update.log` next to the config.
- Remote update: `enishi -d <device> update [...]` asks the device's daemon to update
  itself, follows it through the restart (link down → back online) and prints the phase
  timeline and result (`--timeout`, default 180 s; `--no-wait`; `--status`).
- `update` grant (`[grants.<peer>] update = true`, `enishi grant <peer> --update`), default
  deny and **not** implied by `exec`; remote update requests are written to the audit log.

### Notes

- A config that sets `update = …` in a grant is rejected by 0.1.0 (unknown field); update the
  device before granting it.
- Talking to a 0.1.0 peer, `enishi -d <peer> update` fails (unknown request): update that
  device once by hand (`enishi update` there, or the install one-liner outside enishi).
- `--push` (sending the caller's binary to the device) is not implemented yet.

## [0.1.0] — 2026-11-16

First stable release: a P2P link between your own devices (Linux ↔ Windows, x86_64), with
stdio services, MCP servers and TCP ports published across it, built for devices that sleep.

### Link and presence

- Identity by key (`enishi id`), encrypted QUIC over [iroh](https://github.com/n0-computer/iroh)
  with NAT traversal and relay fallback; direct/Tailscale addresses are used as hints.
- `enishi up` daemon: one warm connection per peer and direction, heartbeat presence
  (`online` / `offline`, last seen, RTT in `enishi status`), short capped reconnect backoff,
  a **hello on resume** after sleep (wall-clock jump detection) so links come back in seconds.
- Calls to an offline peer fail in milliseconds (exit `255`) instead of hanging.
- Clean shutdown closes every link with reason `shutdown` so peers mark it offline at once,
  and the daemon exits within ~0.5 s.

### Pairing

- `enishi pair invite` / `enishi pair join <code>`: single-use, expiring invite codes that
  write both configs (peer id, address hints) and reload both daemons. Invite hints carry only
  the device's own addresses on its fixed `listen_port` (Tailscale, LAN, IPv6 ULA/global).
- `enishi reload` applies config edits (peers, grants, services, forwards) without restart.

### Exec

- `enishi -d <device> exec -- <cmd>` runs native commands both directions through the
  platform shell (PowerShell / `cmd` on Windows with UTF-8 output, `sh`/`bash` on Unix) or `--raw`;
  streams stdout/stderr/stdin, `--cwd`, `--env`, `--timeout` (exit `124`, process tree
  killed), propagates the exit code. Windows NTSTATUS exit codes (e.g. `0x40010004`,
  `0xC000013A`) are also explained in plain words on stderr and in the logs.
- Default deny: `exec` must be granted per peer (`[grants.<peer>] exec = true`); every
  session is written to an audit log on the serving side.

### Services, `run` and MCP

- Published stdio services (`[services.<name>] command = [...]`), double-gated by the
  service's `allow` list and the peer's grant; extra arguments only with `allow_args`.
- `enishi service add|list|remove|import`, `enishi grant`: comment-preserving config edits
  and reload — no hand-editing TOML. `enishi service import mcp <file>` imports an agent's MCP
  config (pluggable importer registry).
- `enishi -d <device> run <service>` pipes stdio to a remote service (`253` no such service,
  `254` not allowed); `enishi services` lists what a peer offers.
- `enishi mcp <device>/<service>`: an always-alive local MCP shim. It answers instantly while
  the peer is away (cached `initialize` / `tools/list`, clean `peer offline` errors) and
  replays the handshake when the peer returns, without blocking the client meanwhile. The
  replay waits up to 60 s for slow cold starts (`startup_timeout` per service or
  `--startup-timeout`).
- Transparent mode `enishi mcp -d <device> -- npx -y <pkg> <args>` keeps agent configs
  recognizable as the original MCP (own `mcp` grant); `enishi mcp config ... --for <agent>`
  prints ready-to-paste snippets.

### TCP forwarding

- `enishi service add <name> --tcp host:port` + `enishi -d <device> forward <name> [port]`
  (or `[forwards.*]`) tunnel
  each TCP connection as a stream inside the existing link; the consumer picks any local port.

### Install, logs and release

- `enishi install` / `uninstall`: per-user service (systemd `--user` unit with linger on
  Linux; logon task running a windowless `enishiw.exe` in the user's session on Windows),
  lock-safe upgrades, PATH setup.
- Firewall step built into install: one UAC prompt on Windows for a scoped, Private-only UDP
  rule (`--no-firewall` skips); on Linux firewalld/ufw are detected and the exact `sudo`
  command is offered interactively. `enishi firewall --check` is read-only.
- Daemon log file and `enishi logs [-f]`.
- One-command installers (`install.sh`, `install.ps1`) that verify `SHA256SUMS`; release
  workflow publishes Linux gnu and Windows msvc binaries.

### Known limitations

- Non-ASCII text piped to **stdin** of PowerShell on Windows is decoded with the OEM code
  page before enishi's UTF-8 prelude runs (output is fine).
- Legacy `cmd` tools (`chcp` messages, `findstr` with non-ASCII) still do not speak UTF-8.
- Pairing can end half-done if one side saved the peer but the other failed to write its
  config; remove the leftover peer and pair again.
- Pairing over relay only (no direct address reachable) and several simultaneous invites
  are untested.
- x86_64 Linux and Windows only; macOS, ARM and phones are not supported yet.

[0.1.2]: https://github.com/rauldev-yoru/enishi/releases/tag/v0.1.2
[0.1.1]: https://github.com/rauldev-yoru/enishi/releases/tag/v0.1.1
[0.1.0]: https://github.com/rauldev-yoru/enishi/releases/tag/v0.1.0
