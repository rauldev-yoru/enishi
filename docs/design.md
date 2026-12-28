# enishi — Design (v0.1 draft)

Status: v0.1 design — decisions D1–D5 resolved (see §10). Implemented so far: config + identity
(`enishi id`) and the daemon base (`enishi up`, presence, `enishi status`). The rest is
design; the proof of concept (`link-poc`) measured results are in the README.

## 1. Goal

One small native binary, `enishi`, installed on each of your devices. Once two devices
are paired they share a private, encrypted, peer-to-peer **link**, and over that link:

- you (or an agent) can **run native commands** on the other device from a terminal;
- each device can **publish stdio services** (MCP servers, CLIs) that the other side
  consumes as if they were local;
- devices that **sleep or go offline** are handled natively: presence, instant
  `peer offline`, automatic reconnect.

v0.1 scope: **Linux ↔ Windows**, both directions. macOS / Android come later on the same
design (nothing below is Windows- or Linux-specific except the service-host details).

Non-goals for v0.1: GUI, file sync, generic L3 VPN, HTTP transports, browser/computer-use
features (those are services built *on top*, see layers).

## 2. Layers

Each layer only depends on the one below. Upper layers are optional.

```
L4  integrations   agent configs (Hermes, Claude Code, OpenClaw…), installers
L3  services       exec, MCP shim, published stdio services, (later: fs, clipboard, wake…)
L2  link           daemon: peers, presence, sessions, reconnect, wake hello, ACL
L1  transport      iroh (QUIC, NAT traversal, relay); direct addrs / Tailscale as hints
```

- **L1** is a dependency (iroh), not our code. Swappable in theory; we don't plan to.
- **L2** is the core of enishi: the daemon (`enishi up`) owns the connections. Every
  other command talks to the *local* daemon over local IPC, so calls are fast (warm
  connection) and never block on network setup.
- **L3** services are all the same primitive underneath: *a bidirectional byte stream
  to a process on the peer*. `exec` and `mcp` are just two front-ends over it.
- **L4** is documentation + generators (`enishi integrate hermes` could print the YAML).

## 3. CLI

Principle: the same binary is a **daemon**, a **terminal tool** and an **MCP server
launcher**. Everything a human can do from a terminal, an agent can do too.

### 3.1 Device selection

Every command that targets a peer accepts a device, falling back to the configured
default peer:

```
enishi exec ls                          # default device
enishi -d windows-home exec dir         # explicit device (-d / --device)
```

Device names are user data, not CLI grammar: `-d <name>` keeps the grammar fixed (no
clashes with real flags, working shell completion). Decided in D1.

### 3.2 Commands

| Command | What it does |
|---|---|
| `enishi up [--log-file [PATH]]` | Run the daemon (foreground). `--log-file` also writes a size-rotated log (default `enishi.log` in the config dir); the installed unit / task runs `up --log-file`. If another instance holds the IPC endpoint, `up` waits up to 10 s for it to go away when it does not answer (shutting down), and says "already running" only for an instance that keeps answering for 3 s (#12, §5.1). |
| `enishi install [--prefix DIR] [--name N] [--no-start] [--no-firewall]` / `enishi uninstall [--name N] [--purge --yes] [--no-firewall]` | Per-user install: binary, autostart (systemd user unit / logon task), start; reverse it (§7). |
| `enishi [-d dev] update [--version vX.Y.Z \| --from-file PATH] [--check] [--status] [--timeout S]` | Update the installed enishi through a detached, rollback-safe updater (§7, D17); with `-d`, ask that device to update itself (its `update` grant, D16) and follow it until it is back. |
| `enishi restart [--name N]` | Restart the installed daemon (0.1.2, #12): Linux `systemctl --user restart`; Windows stop the task, wait (≤ 10 s) until the installed `enishiw.exe` — matched by its exact path — has exited, else kill it by path, run the task, then wait until the daemon answers over IPC and print its version. Not installed → exit 1. Acts on this machine only (`-d` → use `enishi -d <dev> exec -- enishi restart`). |
| `enishi logs [-n N] [-f]` | Print / follow the daemon log file. |
| `enishi firewall [--name N] [--remove \| --check]` | Windows: Private-only inbound rule for enishi (self-elevates: one UAC prompt; `--check` is read-only). |
| `enishi id` | Print this device's public id. |
| `enishi pair invite` / `enishi pair join <code>` | One-time pairing (see §6). |
| `enishi reload` | Re-read `enishi.toml` into the running daemon (peers, grants, services). Widened trust stays pending (D20). |
| `enishi trust` / `enishi trust approve` | List trust changes in `enishi.toml` that are not active / activate them after a local confirmation (§6.4, D20). |
| `enishi status [-d dev]` | Peers, presence (`online`, `asleep/offline`, last seen), latency. |
| `enishi exec [-d dev] [opts] -- <cmd> [args…]` | Run a native command on the peer; stdin/stdout/stderr streamed, exit code propagated. |
| `enishi shell [-d dev]` | Interactive shell on the peer (PTY / ConPTY). v0.2. |
| `enishi run [-d dev] <service> [-- args]` | Pipe local stdio to a published service (raw). |
| `enishi mcp [dev/]<service> [-- extra args]` | Same as `run`, MCP-aware: cached `initialize`/`tools/list`, offline errors, handshake replay. This is what agents put in their config. |
| `enishi mcp [-d dev] [--cwd D] [--env K=V] -- <command> [args…]` | Transparent mode: run any MCP server command on the peer through the same shim (needs the `mcp` grant, §3.5). |
| `enishi mcp config <dev/service \| -d dev -- cmd…> --for hermes\|claude\|openclaw\|json` | Print a ready-to-paste config snippet for that agent. |
| `enishi services [-d dev]` | List services the peer publishes to us. |
| `enishi forward [-d dev] <service> [local_port] [--bind ip]` | Forward a local TCP port to the peer's `tcp` service until Ctrl-C (§3.6). |
| `enishi service add <name> [--mcp\|--stdio\|--tcp host:port] [--allow peer]… [--allow-args] [--cwd D] [--env K=V]… [--force] [-- cmd…]` | Publish a local service (edits `enishi.toml`, then reloads the daemon). |
| `enishi service list` / `enishi service remove <name>` | Local published services (name, kind, args, allow, command/target) / unpublish. |
| `enishi service import <format> <file> [--allow peer]… [--only a,b] [--dry-run] [--force]` | Publish services from another tool's config; formats are pluggable (`mcp` today, §3.7). |
| `enishi grant <peer> [--exec\|--no-exec] [--mcp\|--no-mcp] [--update\|--no-update] [--service S]… [--revoke-service S]…` | Show or change `[grants.<peer>]`; granting a service also adds the peer to its `allow` (§3.7). |
| `enishi wake [-d dev]` | Wake-on-LAN through another online peer on the same LAN. v0.2. |

### 3.3 `exec` details

```
enishi -d windows-home exec -- Get-ChildItem C:\Users           # default shell on Windows: PowerShell
enishi -d windows-home exec --shell cmd -- dir
enishi -d windows-home exec --raw -- C:\tools\foo.exe --flag      # no shell, direct process
enishi -d server exec --cwd ~/projects -- git status              # from Windows to Linux
echo data | enishi exec -- wc -c                                  # stdin is streamed
```

- Exit code of the remote process becomes `enishi`'s exit code; enishi's own errors use
  reserved codes (e.g. `255 peer offline`, `254 not allowed`, `253 no such service`,
  `252 daemon not running`; `2` usage errors such as an unknown device).
- A Windows NTSTATUS-style exit code (≥ `0x40000000`, e.g. a process killed at shutdown,
  interrupted or crashed) is still propagated as-is, but stderr, the shim and the session
  logs also name it: `enishi: remote process exited with 0x40010004
  (DBG_TERMINATE_PROCESS: terminated (shutdown/kill))`; unknown ones print in hex.
- `--timeout`, `--cwd`, `--env K=V`, `--shell <pwsh|powershell|cmd|bash|sh>`, `--raw`.
- stdout and stderr are kept separate (two streams), unlike the PoC.

As implemented (v0.1 step 3):

- Shell mode joins the command words with spaces into one command line: Windows →
  `pwsh` if on PATH else `powershell`, both `-NoProfile -NoLogo -NonInteractive -Command
  <line>`; `--shell cmd` → `cmd /d /s /c "<line>"` run by an outer `cmd /d /v:on /s /c
  "chcp.com 65001 >nul 2>&1 & cmd.exe /d /s /c !ENISHI_CMD_LINE!"` (both by
  `%SystemRoot%\System32` path; the line, quoted, travels in `ENISHI_CMD_LINE` and is
  passed verbatim). The outer cmd switches the session's hidden console to UTF-8 so
  built-ins and console programs stop emitting the OEM code page (cp850 garbled accents
  and lost `€`); a single `chcp 65001 & <line>` does not work because cmd caches the code
  page per parsed line. Cost ≈30 ms per call (two extra short processes). Legacy tools that ignore the console code page (e.g. `findstr`
  matching non-ASCII) are unaffected. unix → `$SHELL` (else
  `/bin/sh`) `-c <line>`. `--raw` spawns argv directly (`--raw` and `--shell` conflict).
- If the *default* shell is not found at spawn, the command runs once more with the
  platform's built-in shell — `pwsh` → Windows PowerShell 5.1, a `$SHELL` path →
  `/bin/sh` — and the device logs a warning with the original error. Reason: `pwsh` is
  "on PATH" through its Store App Execution Alias even when the package lost `pwsh.exe`
  (seen after a broken 7.6.9 → 7.7.1 Store update), and every default `exec` then failed
  with 127 while Windows PowerShell was right there. `--raw` and an explicit `--shell` are
  never replaced: the caller asked for that program.
- `--cwd` must exist on the device (a leading `~` is the device user's home); `--env`
  adds to the daemon's environment. Windows children get `CREATE_NO_WINDOW`.
- Process tree: unix → own process group, killed with `SIGKILL` to the group; Windows →
  job object, terminated as a whole. The tree is killed on `--timeout`, when the caller
  goes away (CLI killed, link lost) and when the session is dropped.
- After the process exits, output from background children still holding the pipes is
  forwarded until it is quiet for 500 ms, then the tree is killed. The session ends when
  the exit status is known **and** both pipes reached EOF (or went quiet): the exit code
  has to wait for the process to be reaped, and EOF normally arrives with the exit, so
  there is no teardown wait to shave (the `exec in` log line records `eof=` and
  `reaped=` separately to show it).
- More reserved codes, shell-style: `124` timeout (tree killed), `126` cannot execute
  (e.g. bad `--cwd`), `127` command not found (raw mode). A remote process may of course
  exit with any of these itself.
- Presence decides offline: if the daemon has no live link the CLI gets `255` at once
  (≈3 ms measured) — nothing is dialed on the call path.

- Windows text encoding: cmd and PowerShell output are forced to UTF-8 (cmd via an outer
  `chcp 65001` + fresh cmd; PowerShell via a UTF-8 prelude). Known v0.1 gap: non-ASCII
  **stdin** piped into PowerShell is decoded with the OEM code page.

### 3.4 Agent usage (MCP)

```yaml
mcp_servers:
  pc_files:
    command: enishi
    args: [mcp, windows-home/fs]
```

Extra args after `--` are forwarded to the remote MCP server **only if** the service
definition allows it (`allow_args`), so an agent can't turn a published MCP into
arbitrary execution.

enishi ships **no MCP servers and no service-specific logic**: a service is any stdio
program the publishing user declares, and the shim only speaks MCP framing
(newline-delimited JSON-RPC 2.0) and the handshake. As implemented (v0.1 step 5,
crate `enishi-mcp`, ported from the PoC):

- The remote is opened lazily (first client message) as an ordinary `run` session through
  the local daemon; the remote server's stderr is copied to the shim's stderr (agents log
  it). A remote that is lost (peer offline, process exited) is re-opened on the next
  message, which respawns the service.
- Online: pure pass-through. The results of `initialize`, `tools/list`, `prompts/list`,
  `resources/list` and `resources/templates/list` (requests without `cursor`) are cached
  on disk per device + service (+ hash of extra args): `$ENISHI_CACHE_DIR`, else
  `$XDG_CACHE_HOME/enishi` / `~/.cache/enishi` (Linux) or `%LOCALAPPDATA%\enishi\cache`
  (Windows), file `mcp/<device>/<service>.json`.
- Offline (peer offline, service refused, or **local daemon not running**): those methods
  are answered from the cache, `ping` with `{}`, every other request gets an immediate
  JSON-RPC error `-32000` naming the reason; notifications and client responses are
  dropped. A one-line state change goes to stderr (`offline: … (answering from cache)`,
  with a `start it with enishi up` hint when the daemon is down). `initialize` with no
  cache is an error, never a fabricated answer.
- When a remote is opened and the client is already past `initialize` (mid-session
  reconnect, or initialized from cache), the shim first replays the client's
  `initialize` with an internal id (`enishi-replay-N`) plus `notifications/initialized`;
  a client `notifications/initialized` that arrives right then is not duplicated. The
  replay waits up to the **startup timeout** — `enishi mcp --startup-timeout`, else the
  service's `startup_timeout` (fetched with `ServiceDetails`), else 60 s — since a cold
  `npx` right after a reboot can take tens of seconds. It never blocks the client: while
  it runs, cached methods and `ping` are answered at once, other requests are held up
  to 3 s (a quick replay stays invisible) and then fail with "the service is starting".
  A replay that times out or errors drops the session; the next request starts over.
- Resumable sessions (0.1.2, §5.1, D18): when the link drops, the session is *detached*
  in the daemons and the same remote process continues after the reconnect — the shim
  keeps its remote, no handshake replay. While detached, requests already in flight wait
  for their reply (replayed from the peer's buffer after the resume) up to 30 s after the
  loss, then fail (a reply that arrives later is dropped, never delivered twice); new
  requests fail at once like offline (cached methods and `ping` answered). Only when the
  resume fails (TTL expired, peer restarted, process died) does the session end and the
  shim fall back to respawn + handshake replay as below.
- Requests in flight when the remote is lost get an error at once. On stdin EOF the shim
  waits up to 10 s for replies still in flight, then closes the service's stdin.
- Batches (MCP 2025-03-26) are handled element by element.

### 3.5 MCP transparent mode and config snippets

```
enishi mcp -d pc -- npx -y @modelcontextprotocol/server-filesystem C:\Users\me\Projects
enishi mcp config pc/fs --for claude
enishi mcp config -d pc --for hermes -- npx -y @modelcontextprotocol/server-filesystem C:\Users\me
```

- Transparent mode sends `SessionKind::Mcp(ExecRequest)` (argv, `--cwd`, `--env`) and the
  peer spawns it **raw** (no shell, no timeout) after `authorize_mcp`; then it is exactly
  a service session and the shim is the same: cache, offline answers, handshake replay.
  Cache file: `mcp/<device>/cmd~<fnv1a hex of argv + cwd + env>.json`.
- Peer side: `[grants.<peer>] mcp = true` (default false). Same shape as `exec`
  (`McpPolicy` = the `ExecPolicy` enum, `{ allow = [...] }` rules parse but are denied
  until enforced) with a single `authorize_mcp` check. `exec = true` does **not** imply
  `mcp` and vice versa (D13).
- A session the peer refuses (no grant, unknown service) is **not** treated as an outage:
  the shim answers with an error naming the refusal instead of serving the cache.
- Programs are resolved on the peer like any raw spawn; on Windows that includes
  `PATHEXT` so `npx`, `uvx`, `pnpm` (`.cmd` shims) work as written in MCP docs (D12).
- `enishi mcp config` prints the agent's own format: Hermes → `mcp_servers:` YAML;
  Claude (Desktop/Code, Cursor) → `{"mcpServers": {…}}`; OpenClaw → `{"mcp":
  {"servers": {…}}}`; `json` → just the `{command, args, env}` entry. The command is the
  absolute path of the running `enishi` (agents often start with a minimal `PATH`); a
  non-default `--config`/`ENISHI_CONFIG` is pinned in `env`. The entry name is
  `<device>-<service>`, or `<device>-<package>` in transparent mode
  (`pc-server-filesystem`); `--name` overrides it.

### 3.6 TCP forwarding

```
pc$     enishi service add web --tcp localhost:3000 --allow server   # publish
pc$     enishi grant server --service web
server$ enishi -d pc forward web            # listens on 127.0.0.1:3000 (the target's port)
server$ enishi -d pc forward web 8080 --bind 0.0.0.0
```

- A `kind = "tcp"` service has `target = "host:port"` instead of a command; it is
  double-gated exactly like other services (D9) and `enishi services` reports its port.
- `forward` asks the **local daemon** to listen (`IpcRequest::Forward`); the listener lives
  as long as the CLI's IPC connection (Ctrl-C stops it). Default local port = the
  service's target port (asks the peer, so it must be online; pass a port otherwise);
  default bind = `127.0.0.1`.
- Every accepted TCP connection becomes one bi-stream on the warm `enishi/stream/1`
  connection: header `SessionKind::Tcp {service}`; the peer authorizes, connects to
  `target` (2.5 s bound) **before** acking (so "connection refused" comes back as an
  ack error), then raw bytes both ways. Finishing one QUIC direction is a TCP
  half-close (`shutdown(Write)`) on the other side; an error resets both.
- Peer offline (or refusal): the connection is accepted and closed at once (fast fail,
  ≈ ms), with a note on the CLI's stderr / daemon log; the listener keeps going and works
  again as soon as the peer is back — no restart.
- Declared forwards, started by the daemon and re-synced on `enishi reload` (changed
  entries restart, unchanged ones keep running):

  ```toml
  [forwards.web]
  peer = "pc"              # default: default_peer
  service = "web"
  local_port = 3000        # required here (the peer may be offline at startup)
  bind = "127.0.0.1"       # default
  ```
- Both ends log one line per connection (`forward out` ack/end/bytes, `forward in`
  connect/end/bytes) and append an audit entry (as a service session).

### 3.7 Managing the config from the CLI

`service add|remove`, `service import` and `grant` edit the local `enishi.toml` with
`toml_edit` (comments, order and formatting kept), validate the result as a full config
before writing, and then ask the running daemon to reload (if it is not running the edit
is kept and the command says so). Duplicates are refused unless `--force`.

- `grant <peer> --service S` writes **both** D9 gates: `S` into `[grants.<peer>]
  services` and the peer into `[services.S] allow`; `--revoke-service` removes both. D9
  still holds in the file; the CLI just makes the common case one command (D10).
- `service import <format> <file>`: importers implement a small trait in `enishi-core`
  (`Importer { format, description, parse(text) -> ImportSet {services, skipped} }`) and are
  registered by the binary, so the generic layer knows no format. The only format today
  is `mcp`, implemented in `enishi-mcp`: the de-facto `mcpServers` JSON (Claude
  Desktop/Code, Cursor, …; VS Code's top-level `servers` and OpenClaw's `mcp.servers`
  too) → `{name: {command, args, env, cwd?}}`, imported as `kind = "mcp"`. Entries with
  a `url` or any `type` other than `stdio` (`http`, `sse`, …) are skipped with a note (remote/HTTP servers are not
  stdio). Names are sanitized to `[A-Za-z0-9._-]`. Unknown format → error listing the
  available ones (D11).

## 4. Configuration

One file per device: `~/.config/enishi/enishi.toml` (Linux) /
`%APPDATA%\enishi\enishi.toml` (Windows). Keys live next to it (`identity.key`,
permissions 0600 / user-only ACL).

```toml
[device]
name = "server"
default_peer = "windows-home"
listen_port = 7801            # optional; fixed port helps direct dialing / firewall rules

[peers.windows-home]
id = "0df46624…"              # filled by `enishi pair`
addrs = ["100.71.180.5:7802"] # optional hints (Tailscale/LAN); discovery otherwise

# What this device publishes, and to whom
[services.fs]
command = ["node", "C:/…/server-filesystem/dist/index.js", "C:/Users/me/Projects"]
kind = "mcp"                  # mcp | stdio (default) | tcp (with target = "host:port")
allow = ["server"]            # peer names
allow_args = false
startup_timeout = "90s"       # optional (mcp/stdio): 90, "90s", "2m"; shim replay wait
detach_ttl = "10m"            # optional (mcp/stdio, 0.1.2): keep the process this long after
                              # the link drops so the session resumes (D18); 0 = old behaviour
cwd = "~"                     # optional; default: the daemon's
env = { NODE_ENV = "production" }   # optional

[grants.server]               # what peer "server" may do on this device
exec = true                   # run arbitrary commands (off by default)
mcp = false                   # start arbitrary MCP commands (transparent mode, §3.5)
update = false                # update enishi here (`enishi -d <this> update`, D16; 0.1.1+)
services = ["fs", "ps"]
```

The config location can be overridden with the global `--config <path>` flag or the
`ENISHI_CONFIG` environment variable; the key and the daemon's IPC endpoint then live next
to that file, so several instances can run on one host (integration tests, multiple
identities). `identity.key` (32 raw bytes) is created on first use (`enishi id` or
`enishi up`); the daemon refuses a key readable by other users on unix.

Rule: **everything is denied unless granted**, per peer. `exec` is the most powerful grant
and is opt-in.

Services (D9): a peer may open service `S` only if **`S.allow` lists the peer AND
`[grants.<peer>] services` contains `S`** — the service says who may use it, the grant says
what the peer may use; both default to empty. Extra args are refused unless
`allow_args = true`. Refusals: `253` no such service, `254` not allowed (missing from
either list, or args given without `allow_args`). `exec = true` does not imply any
service. The command is spawned as argv (never through a shell) via the exec spawn path
(own process group / job object, `CREATE_NO_WINDOW`, tree killed when the caller goes
away); no timeout. `enishi services` lists exactly the services the asking peer may open
(name, kind, allow_args).

`exec` is modelled as a policy, not a plain bool, so command allowlists can be added
later without breaking configs (D5):

```toml
exec = true                                   # v0.1: allow all
exec = false                                  # v0.1: deny (default)
# later, same key:
exec = { allow = ["git *", "Get-ChildItem *"], deny = ["Remove-Item *"] }
```

In code: `enum ExecPolicy { Deny, AllowAll, Rules(..) }` with every exec request going
through one `authorize_exec(peer, request)` check, so adding `Rules` only touches that
function.

## 5. Protocol (L2/L3)

iroh connection per peer pair, kept warm by the daemon. ALPNs:

- `enishi/ctl/1` — control: hello (device name, version, capabilities, service catalog
  hash), heartbeat, presence, catalog fetch, wake hints.
- `enishi/pair/1` — one-time pairing (§6.1); the only ALPN unknown devices may use.
- `enishi/stream/1` — one QUIC bidirectional stream per session. A session starts with a
  small header frame `{kind: exec|service, target, args, cwd, env, pty}`, the peer answers
  `{ok}` or `{err, code, message}` (ack within a bounded timeout — PoC lesson), then raw
  stdio frames multiplexed as `{stdin|stdout|stderr|exit|signal}`.

`enishi/stream/1` as implemented (v0.1 step 3): every daemon keeps a second warm
connection per peer with this ALPN, dialed right after the ctl hello and dropped with it
(a close of either marks the peer offline). One bi-stream per session:

1. caller → `SessionKind::Exec(ExecRequest {command, shell, raw, cwd, env, timeout_secs})`
   or `SessionKind::Service {name, args}` (v0.1 step 5), `SessionKind::Mcp(ExecRequest)`
   (transparent MCP, §3.5) or `SessionKind::Tcp {service}` (one forwarded TCP
   connection, §3.6: raw bytes after the ack, no `ExecFrame`s);
2. peer → `SessionAck::Ok` or `SessionAck::Err {code, message}` within **3 s**, after
   authorizing (`authorize_exec` / `authorize_service`) and spawning (so spawn errors come
   back as acks). A service session runs the service's argv + allowed args, raw, with its
   `cwd`/`env`, and from then on is identical to exec;
3. caller → `ExecFrame::Stdin(bytes)…`, `StdinEof` (then finishes its send side);
   peer → `Stdout(bytes)` / `Stderr(bytes)` (≤ 64 KiB each) and exactly one terminal
   `Exit {code}` or `Error {code, message}` (e.g. `124` timeout).
4. The caller resets/stops the stream when its CLI goes away → the peer kills the tree.
   `signal` frames are not implemented yet.

Both ends log one timing line per session (`exec out` / `service out`: ack / first byte /
end / bytes; `exec in` / `service in`: spawn / first output / pipes EOF / reaped / exit /
out+err bytes) and append an audit line.

Framing: length-prefixed **postcard** frames (D3); the PoC used raw bytes + newline
header.

Presence (validated in PoC): heartbeat ~1.5 s, offline after a missed heartbeat (since
0.1.3-rc.3 only when the peer is silent too, D37 §5.2), short capped backoff, and a **hello on resume** sent by the device that slept (detected via wall
clock jump) so reconnect takes seconds instead of a backoff cycle.

`enishi/ctl/1` as implemented (v0.1 step 2): each daemon dials every configured peer and
keeps its own warm connection, so a pair of devices holds one ctl connection per
direction and each side measures presence independently. Every exchange is one
request frame + one response frame on a fresh bi-stream: `Hello {device, version,
instance, resume}` first, then `Ping {seq}` / `Pong {seq}` every 1.5 s (1.5 s timeout;
rtt = ping round trip). Unknown ids are rejected right after the TLS handshake. A
connection close from the peer marks it offline at once; a silent peer after one missed
heartbeat (a peer whose own ctl requests keep arriving after up to 3 tolerated misses,
D37). A stopping daemon closes every peer connection (both directions) with code 4
`shutdown` first — the peer logs `closed by peer: shutdown (code 4)` within a ms — then
gives the endpoint at most 500 ms to drain instead of the full QUIC draining period
(3 PTO; with a peer offline the pending dials alone kept the old 2 s close timeout).
Retry backoff 250 ms doubling to 1.5 s; 3 failed dials in a row while the peer is
talking trigger a relink (close code 5, D36, §5.2). Receiving a hello: offline → skip the backoff;
online but a different `instance` (peer restarted) → drop and redial; online with
`resume = true` → probe with an immediate heartbeat. A daemon that sees its wall clock
jump > 5 s on a 1 s tick drops its links and redials at once with `resume = true`.
`Services` / `Services(Vec<ServiceInfo {name, kind, allow_args}>)` (v0.1 step 5) is the
catalog fetch: the receiver answers with the services the sender may open; the caller
sends it on its own ctl connection, so only an online peer can be asked (`255` otherwise).
`ServiceDetails {name}` / `ServiceDetails(Option<ServiceDetails {info, startup_timeout_ms}>)`
(0.1.0) fetches one service's settings the same way (`None`: not visible to the sender);
a peer older than 0.1.0 cannot decode it and drops the stream, which callers treat as
"no details" (defaults apply).

The CLI talks to the local daemon with the same framing: one `IpcRequest` / `IpcResponse`
per connection (`Status {device}`, `PairInvite`, `PairJoin`, `Reload`,
`Services {device}`, `ServiceDetails {device, service}`), except `Forward {device, service, bind, port}` (answers `Forwarding
{device, service, local}` then streams `Note`s until the CLI closes) and
`Exec {device, request}`, `Run {device, service, args}` and `Open {device, header}` (a
generic session carrier, used for transparent MCP):
the daemon answers `ExecStarted` (or `Error {code, message}`) and the connection then
carries the same `ExecFrame`s as the peer stream, relayed both ways. The CLI keeps the connection open
after stdin EOF; closing it means "caller gone". Since 0.1.3 privileged requests are
preceded by an `Auth {token, confirmed}` frame and checked (§6.4, D19); `TrustStatus` /
`TrustApprove {digest}` → `Trust {pending, digest}` drive D20.

### 5.1 Resumable sessions (0.1.2, D18)

Problem (#13): a stdio/MCP service session died with the link — the peer killed the
process tree as soon as the stream broke (e.g. the PC slept), and the shim respawned it on
reconnect. For stateful servers that loses everything; Playwright MCP `--extension` lost
the agent's tab and opened a new extension "Welcome" tab on every reconnect.

Protocol (appended variants, so 0.1.1 peers decode everything they did before):

1. A caller that knows the peer is ≥ 0.1.2 opens `SessionKind::Resumable(Box<inner>)` for
   `Service` and `Mcp` sessions. The peer answers `SessionAck::Resumable {id, token,
   ttl_ms}` (128-bit random token, compared in constant time) when the session's
   `detach_ttl` > 0, else plain `Ok`. Older peers get the plain header
   (`open_session_or`), i.e. the old behaviour. Since 0.1.3 the wrapped kind is a
   non-recursive `ResumableKind` (`Exec | Service | Mcp | Tcp`, same variant indexes as
   `SessionKind`), so the bytes are identical to 0.1.2's `Resumable(Box<SessionKind>)`
   for every legitimate header — mixed 0.1.2/0.1.3 pairs interoperate — while a nested
   `Resumable` (the red team's ~10 KB frame that overflowed the stack and aborted the
   daemon) is now an unknown-variant decode error: the stream is closed, the daemon
   stays up. All frames are also decoded strictly (trailing bytes after the message are
   refused). **Exec sessions are never resumable**:
   they stay killed when the caller is gone — leaving an arbitrary command running
   unattended on a device that lost its caller is a policy change, not a transport one,
   and `exec` already has `timeout`/exit semantics built on that.
2. Both directions are numbered: output frames (`Stdout`/`Stderr`/`Exit`/`Error`) from 0
   on the peer, input frames (`Stdin`/`StdinEof`) on the caller. `ExecFrame::Ack {seq}`
   flows both ways (every 16 frames / 250 ms): the peer drops acknowledged output from its
   replay buffer, the caller drops acknowledged input from its re-send queue (≤ 8 MiB;
   stdin is back-pressured beyond it).
3. On link loss the **serving side detaches** instead of killing: the process keeps
   running, its output goes on into a bounded ring buffer (default 8 MiB,
   `ENISHI_DETACH_BUFFER_BYTES` for tests) and its stdin is paused. The caller daemon keeps
   the local client (`enishi run` / `enishi mcp` / transparent MCP) connected, tells it
   `ExecFrame::Detached {message}` and retries `SessionKind::Resume {id, token, seq,
   cancel: false}` (every 250 ms once the peer is online) until `ttl + 3 s`.
4. On `Resume` the peer reattaches the same process, answers
   `SessionAck::Reattached {input}` (input frames it received) and replays its output
   from `seq` (frames the caller delivered). The caller re-sends its unacknowledged input
   after `input` — so a line written while the link was silently dead is neither lost nor
   duplicated — and tells the client `ExecFrame::Resumed`.
5. The session ends, process tree killed as before (job object / process group), when:
   the TTL expires while detached (`expire`); the buffer overflows while detached (`lost`:
   the output would be incomplete); the caller is gone — local client closed while
   attached, `Resume {cancel: true}` from a caller whose client left while detached, or a
   connection closed with code 3/4 (peer removed / caller daemon shutting down: it can
   never resume). A process that exits while detached stays resumable until its last
   frames are acknowledged or the TTL expires, so the exit code is not lost.
6. Resume fails (`Err`: unknown id — expired, peer restarted, process died — or bad
   token) → the caller ends the session as before (`255`), and the consumer falls back:
   the MCP shim respawns and replays the handshake; `enishi run` exits 255.

In-flight MCP requests (decided): their replies come from the replay buffer after a
resume, so a request is executed exactly once and answered once. The shim waits at most
30 s after the loss for them, then answers with an error (the request may have run) and
drops the late reply. Requests made while detached fail fast instead of queueing — an
agent must not hang for the whole TTL. Notifications sent while detached are queued.

`detach_ttl`: per service, else `[device] detach_ttl` (also used for transparent MCP
sessions), default 10 min, max 24 h, `0` = off. Audit: the caller logs `detach` (reason)
and `resume` (re-sent input frames); the peer logs `detach`, `resume` (replayed frames,
time detached), `expire` and `lost` (`event` + `detail` fields), plus the usual end line.

### 5.2 Link self-heal (0.1.3, D36–D38)

Problem (#1): after a heartbeat timeout during a bulk upload, the server marked the PC
offline for 1h38m while the PC kept its own link online. Every server redial timed
out (`no answer in 3000 ms`), even though the PC's pings kept arriving and the PC
accepted fresh dials from other keys. Only restarting the server daemon fixed it.

Cause (upstream, iroh ≤ 1.7.0: [iroh#4639](https://github.com/n0-computer/iroh/issues/4639),
[iroh#4600](https://github.com/n0-computer/iroh/issues/4600)): while any connection to a
remote is open, a new `connect()` sends its handshake only to that remote's
`selected_path` (without the path's local IP). iroh clears `selected_path` only when the
last connection to the remote closes. enishi always holds the peer's own incoming
`ctl`/`stream` pair, so when our pair drops, our redial can stay pinned to a dead path
for as long as the peer is up. D6 does not prevent the trigger either: the two
connections share one path, and over a relay one relay queue (iroh ≤ 1.5 stalled every
relay send when that queue was full).

- **Heartbeat liveness (D37).** A missed heartbeat marks the peer offline only if the
  peer is silent too: no inbound ctl request from it within the alive window (3 s). While
  its own requests keep arriving, up to 3 consecutive misses are tolerated before going
  offline anyway. A sleeping peer sends nothing, so sleep detection is unchanged. During
  tolerated misses, calls still go out (maybe slowly) instead of failing fast with `255`.
- **Relink (D36).** When our dial fails 3 times in a row while the peer is alive (same
  window), the daemon closes every connection with that peer, its incoming ones
  included, with close code 5 `relink`, then redials at once. This drops iroh's
  `selected_path` on both sides, and the peer sees `closed by peer: relink (code 5)` and
  redials as usual. Sessions on the closed connections detach and resume (D18). At most
  one relink per peer per 30 s, logged at INFO. A relink that does not bring the link back
  (no successful dial before the next one) doubles that interval, up to 10 min, so a peer
  we can hear but not reach (one-way reachability) is not cut every 30 s; a successful
  dial resets it.
- **iroh 1.7.0 (D38)**, for the relay back-pressure fixes (1.4.2, 1.6.0). 1.7 enables
  post-quantum key exchange by default, so a mixed pair (0.1.3-rc.2 ↔ rc.3) must keep
  connecting: rollout updates the PC first.

As implemented (0.1.3-rc.3):

- **Alive.** The daemon tracks the time of the peer's last ctl request on the peer's
  own connection (`Ping`, `Hello`, `Services`, …), apart from `last_seen`, which our
  own pongs also refresh.
- **D37, narrower window (deviation).** A missed heartbeat is tolerated only if a ctl
  request from the peer arrived *after the missed ping went out* (so within its 1.5 s
  timeout, inside the 3 s alive window), not merely within the last 3 s. With a plain
  3 s window a peer that froze right after its last ping is still "alive" at our first
  miss, so sleep detection would slip by one heartbeat cycle (~3 s, up to ~6 s instead
  of ~1.5–3 s). The 4th miss in a row goes offline anyway. Each tolerated miss is
  logged at INFO (`heartbeat timeout (1500 ms) tolerated n/3: the peer is still
  talking`) and shown as the peer's `last error` in `status`; a pong after it logs
  `heartbeat back after n tolerated miss(es)`.
- **D36 details.** Only failures while the peer is alive count; a failure while it is
  silent resets the streak (a sleeping peer is not a pinned path, and a fresh wake must
  not relink at once). The relink marks the peer in the detach registry, closes our
  ctl/stream (if any) and every incoming connection whose `remote_id` is the peer with
  code 5 `relink`, waits 100 ms so the endpoint drops them (and the selected path with
  the last one), then redials without backoff. A local close of the peer's connections
  within 2 s of that mark counts as a link loss for the sessions it was serving, so
  they detach and resume (D18); a local close otherwise (shutdown, peer removed) still
  kills them. On the peer, code 5 is not a "caller gone" code, so its sessions detach
  too — also on 0.1.2/rc.2 peers, which treat any code but 3/4 that way.
- **No path reset in iroh 1.7.0.** `Endpoint::remote_info` (1.5.0) is a read-only
  snapshot of the remote's addresses; nothing clears `selected_path` short of closing
  the last connection, so closing the connections stays the mechanism.

Reproduction (rootless netns, `unshare -rn`, two daemons on 7811/7812, A configured
with B at `10.9.0.2:7812` and `10.9.0.3:7812`): once both pairs are up, read A's
selected path to B from iroh's `iroh::_events::path::selected` debug event (remote R),
make the kernel pick another source address for R
(`ip route replace local R dev lo table local src 10.9.0.9`) and drop UDP from
10.9.0.9 to port 7812 with nft. Established paths keep working (they send with an
explicit local IP); a new `connect()` sends its Initial only to R without a local IP,
from 10.9.0.9, and is dropped. Then A's own pair is dropped while B's stays up: A's wall
clock jumps 10 s through an `LD_PRELOAD` shim over `clock_gettime(CLOCK_REALTIME)`, so
A takes the resume path (drops its pair, redials). Measured:

| build | result after A's pair dropped |
|---|---|
| rc.2 (iroh 1.4.1) | A `offline … last seen 0.6s ago` for the whole 46 s run, 11 × `no answer in 3000 ms`, while B stayed online and B→A `exec` worked — the #1 signature |
| iroh 1.7.0 without D36 | same: 46 s pinned, 11 failures |
| rc.3 | relink 10.7 s after the drop (3 × 3 s dial timeouts + backoff), B saw `closed by peer: relink (code 5)` and both were online 0.1 s later; 4/4 runs (one with an rc.2 B) |

A stdio service session B→A (`detach_ttl = 60s`) kept the same process across the
relink: detached for 0.2–0.3 s, resumed, no input lost or repeated, with an rc.3 or an
rc.2 peer.

Bulk transfer (200 MB pushed A→B through `exec --raw -- sha256sum` stdin, netns, A→B
direction delayed by 2.5 s for 3 s by netem 1.5 s into the push): rc.2 went offline on
both sides at the first miss and the push failed (`link lost`, 9/9 runs); rc.3 tolerated
2 misses on the sending side and the push completed with the right digest in ~9.8 s in
8 of 10 runs (2 went offline at the first miss). The receiving side still went
offline in every run: the stall delays both the peer's pongs and our pings to it, so
to it we are silent too, and once it drops its pair it stops pinging — which is also
why rc.3 sometimes goes offline at the first miss. Under a sustained queue above 1.5 s
(6 Mbit/s netem) rc.3 goes offline at the 4th miss (~13 s) instead of the 1st (~4 s).
Sleep (`kill -STOP` 8 s, 6 rounds): offline detected after 1.7–2.8 s with rc.3 (rc.2:
1.9–2.5 s), back online 3–60 ms after `CONT` with a resume hello; no tolerated misses.

Limits: relink only helps the side that runs rc.3 — a pinned rc.2 side stays pinned;
the peer of a relink loses its warm connections for ~0.1 s (non-resumable `exec`
sessions on them end with `255`).

## 6. Security

- Identity = Ed25519 key (iroh EndpointId). The only thing that authenticates a peer.
- Pairing: `enishi pair invite` prints a one-time code (id + secret, expires in minutes);
  the other side runs `enishi pair join <code>`; both store each other's id. No code reuse.
  Details in §6.1.
- Default deny; grants per peer (§4). Unknown ids are dropped during the handshake.
- No listening HTTP, no exposed debug ports. UDP only for QUIC.
- Audit log (JSONL) of every exec/service session: who, what, when, exit code.
  Implemented in v0.1 for exec: `<config dir>/audit.jsonl`, one line per session on both
  ends: `{ts, dir: in|out, peer, service?, cmd, shell?, raw, cwd?, env: [names only],
  exit, error?, duration_ms}`. Service sessions (step 5) carry `service` and log the
  spawned argv on the publishing side, the extra args on the calling side. Refused and
  offline attempts are logged too. No rotation yet.
- "Rejected unknown peer" warnings are rate-limited to one per peer id per minute.
- Relays: default public iroh relays only carry encrypted traffic; self-hosted relay
  supported for full independence (later).

### 6.1 Pairing as implemented (v0.1 step 4)

Pairing goes through the daemons on both sides (`252` if the local one is down).

```
A$ enishi pair invite [--name <A's name for B>] [--ttl 10m]
enishi1-…                                      # the code, on stdout alone
B$ enishi pair join enishi1-… [--name <B's name for A>]
paired with "server" as peer "server" (a1b2c3d4e5); exec and services stay denied …
```

- **Invite** (`IpcRequest::PairInvite`): the daemon draws a 16-byte secret (OS RNG) and
  keeps `{secret, name?, expires}` in memory only — a daemon restart drops open invites.
  TTL defaults to 10 min (`--ttl` accepts `90s`, `10m`, `1h` or plain seconds; max 24 h). More
  than one invite may be open; `--name` already taken (or invalid) is refused up front.
- **Code**: `enishi1-` + lowercase RFC 4648 base32 (no padding) of postcard
  `InviteCode {id: [u8; 32], secret: [u8; 16], device, addrs: Vec<SocketAddr>}` followed
  by a 4-byte FNV-1a checksum (catches truncated / mistyped pastes; integrity is not
  security — the secret and TLS are). `addrs` are dial hints with A's **own** addresses
  only: those on its fixed `listen_port` (without one: on the sockets the daemon is bound
  to now, valid as long as the in-memory invite) in directly reachable ranges —
  Tailscale/CGNAT 100.64/10, private IPv4, IPv6 ULA (fc00::/7) and global (2000::/3).
  Public IPv4 addresses and other ports are dropped: those are NAT mappings iroh observed
  through relays, useless as static hints (discovery/relay cover that path). Best first:
  Tailscale/CGNAT v4, 192.168/16, 10/8, Tailscale v6, other v6; container bridges
  (172.16/12) only when nothing better exists, max 8. Decoding is case-insensitive and
  ignores whitespace. Typically ~150–250 characters.
- **Handshake** (`enishi/pair/1`): B's daemon dials A with the code's id + addrs (iroh
  discovery/relay fill in otherwise) and opens one bi-stream: `PairRequest {secret,
  device, addrs}` → `PairResponse::Ok {device, addrs}` | `Err {message}`, within 10 s.
  B's id is taken from TLS, never from the message. A's handshake hook lets unknown ids
  in on this ALPN only while it has an unexpired invite out (`no pending invite`
  otherwise); every other ALPN still rejects unknown ids.
- **Checks on A**: secret compared in constant time against every open invite; expired
  → `invite expired`; already consumed → `invite already used`; unknown → `invalid
  invite`. The invite is consumed only when A has stored B (a refused join, e.g. name
  collision, leaves it usable). Used/expired invites are remembered for 1 h after expiry to give
  those specific errors. An id that is already a peer is refused (`already paired as
  <name>`). B refuses locally before dialing when its name for A is taken / A is
  already a peer, and when the code is its own.
- **Names**: each side names the other after the other's `[device] name`, sanitized to
  `[A-Za-z0-9._-]` (anything else → `-`), unless `--name` is given (invite → A's name for B,
  join → B's name for A). A collision is an error naming `--name` as the way out.
- **Stored**: each side appends `[peers.<name>] id = …` (+ `addrs` = the other side's
  stable hints, only when it has a fixed `listen_port`: the same own-address filter as
  invites, on that port)
  to **its own** `enishi.toml` with `toml_edit`, so comments and layout are kept; if
  `[device] default_peer` is unset it is set to the new peer. Grants are not written:
  the new peer can do nothing until `[grants.<name>]` is added (the CLI prints how).
  Then the daemon applies the file live (below) — the peer goes online in seconds.
  B writes its file only after A answered Ok; if B then fails to write, A has B and B
  has not (re-pair after removing B from A).

**Reload** (`enishi reload`, `IpcRequest::Reload`): re-reads `enishi.toml`; on a parse
error the running config is kept. Peers added are dialed, removed/changed ones have
their links closed (and changed ones re-dialed), the handshake allow-list is updated;
grants and services are read per session, so they apply to new sessions (running
sessions keep going). `[device] name` / `listen_port` changes are reported as needing a
restart. There is no file watcher: edit, then `enishi reload`. Pairing uses the same
path, so it also picks up pending manual edits. Since 0.1.3 reload applies the file
*intersected with the approved trust* (§6.4, D20): new peers and wider grants are reported
as pending, never activated; narrowing applies at once.

### 6.2 Threat model (hardening plan — decisions D19–D26, §10)

enishi is, functionally, a remote-execution agent: a paired peer with `exec` gets a shell.
The tunnel itself is strong; the risk lives at its edges.

**Assets**: the device identity key, the ability to run code on a peer (`exec`, `mcp`,
services, `update`), local-only TCP services reachable through `forward`, the config
(peers + grants), and the audit trail.

**Attackers**: (A1) network attacker on the path or a relay; (A2) unknown device that
can reach the UDP port; (A3) a compromised paired device; (A4) a local process running as
the same OS user on either host (malware, a compromised agent or MCP); (A5) a stolen
device, disk or backup; (A6) supply chain (release assets, installer).

| # | Surface | Status | Evidence |
|---|---|---|---|
| S1 | Transport: QUIC + TLS 1.3, mutual auth with Ed25519 endpoint ids; unknown ids rejected at the handshake | Mitigated | `daemon.rs` hooks, §6 |
| S2 | Pairing secret: 128-bit, one use, constant-time compare, TTL ≤ 24 h | Mitigated (brute force infeasible) | §6.1, `pairing.rs` |
| S3 | Unknown ids are allowed on the pair ALPN while an invite is open — no rate limit | Partial (DoS only) | §6.1 |
| S4 | Identity key at rest: plaintext 32 bytes; Linux 0600 in a 0700 dir; Windows relies on the inherited `%APPDATA%` ACL (SYSTEM, Administrators, user) — the "tighter ACL set by the installer" mentioned in `identity.rs` does not exist; `%APPDATA%` is the **Roaming** profile (roams/backs up) | Partial | `identity.rs:23`, no ACL code in `install/` |
| S0 | Wire decoding: `SessionKind::Resumable(Box<SessionKind>)` decoded recursively — a ~10 KB nested frame from a paired peer (stream/1) or any local process (IPC `Open`) overflowed the stack and aborted the daemon before any grant check | Mitigated (0.1.3): non-recursive `ResumableKind`, strict decoding (no trailing bytes) | `enishi-proto/src/session.rs`, `frame.rs` |
| S5 | Local IPC: Linux socket 0600, Windows pipe rejects remote clients but accepted **any process of the same user** | Partial (0.1.3, D19): privileged requests need an enishi executable (SO_PEERCRED → `/proc/<pid>/exe`; `GetNamedPipeClientProcessId` → image path) **and** the per-start capability token; every privileged request is audited with pid + exe. A same-user process can still run the enishi binary itself (→ D20 limits what that buys) | `enishi-core/src/ipc.rs`, `daemon.rs` `authorize_ipc` |
| S6 | Config integrity: `enishi.toml` is writable by the user and `reload` applied new peers and grants with no confirmation | Partial (0.1.3, D20): widenings stay pending until a local confirmation; a same-user attacker that can also write `trust.toml` and restart the daemon, or drive a pty/the dialog, still wins (§6.4 limits) | `enishi-core/src/trust.rs` |
| S7 | Grant granularity: `exec = true` is a full shell; `Rules` (allowlists) are modelled but refused | Partial | `policy.rs:27` |
| S8 | Detached-session resume: bound to the peer name and a 128-bit token compared in constant time | Mitigated | `detach.rs:179-188` |
| S9 | Wire limits: frames ≤ 1 MiB, queued frames ≤ 64, unacked input ≤ 8 MiB; no cap on streams or sessions per peer | Partial (authenticated DoS) | `frame.rs:11`, `session.rs:53,115` |
| S10 | Update: the binary was verified only against `SHA256SUMS` from the same GitHub release — a compromised release (A6) got code execution on every device that updates | Mitigated (0.1.3, D24): every asset needs a minisign signature by the release key compiled into the binary, bound to the asset name and version; `--from-file` needs one too or a locally confirmed `--allow-unsigned`. Residual: the first install's trust root is GitHub + TLS; a stolen release key (§6.5) | `install/sig.rs`, `fetch.rs` `check_asset`, `update.rs` `read_from_file` |
| S11 | Revocation: removing a peer needs a config edit + reload on each device; no command, and no way to tell the other devices a key is compromised | Partial | §6.1 |
| S12 | Audit log: plain JSONL, writable by the user, no rotation (2.4 MB after two weeks), 0644 (dir is 0700) | Partial | `audit.rs` |
| S13 | Discovery/relay: iroh `presets::N0` (public n0 relays + DNS discovery); relays see only ciphertext, ids stay authenticated, but n0 learns which ids talk and when | Accepted (metadata) | `daemon.rs:797` |
| S14 | Windows reputation: unsigned binary, `enishiw.exe` patched locally (unique hash), quarantined by Defender ML (`Bearfoos.A!ml`) | Partial (0.1.3, D24): `enishiw.exe` is built in CI (own GUI-subsystem bin target) and published as a signed asset, so every device runs the same, submittable hash; no Authenticode yet (SignPath later). **Incident 2026-12-01:** during the rc.1→rc.2 remote update Defender (`Behavior:Win32/Execution.A!ml`) quarantined the staged updater `%LOCALAPPDATA%\enishi\update\enishi\enishi-updater.exe` (a renamed copy of the running binary, started by a one-shot task under svchost, killing and swapping binaries) 4 s after the update had finished; mid-update it would have left the PC without a daemon. 0.1.3 (§7 "Update robustness"): the updater is the staged release asset itself (`enishiw-x86_64-pc-windows-msvc.exe`, the published signed hash, no renamed copy), the old daemon is ended gracefully (kill only after 10 s), nothing executable stays in the staging dir, and a killed updater is recovered automatically. No AV exclusion is added or needed | `crates/enishi/src/enishiw.rs`, `release.yml`, `install/update.rs` |

**Decisions** (option (a) chosen for all, see §10; the others are kept for context):

- **D19 — IPC authentication (S5).** (a) The daemon checks the client binary: peer credentials (`SO_PEERCRED` / `GetNamedPipeClientProcessId`) → the executable path must be the installed enishi; plus a per-session **local capability token** file (0600) that `exec`/`mcp`/`forward` callers must present, so arbitrary local processes can't drive the link. (b) Path check only. (c) Keep as is (same user = trusted, like `ssh-agent`). Note: no option fully stops malware running as the same user — the goal is to raise the cost and make it auditable.
- **D20 — Sensitive grants need local consent (S5/S6/S7).** (a) New peers and new grants take effect only after an interactive confirmation on the device that grants them (TTY prompt / Windows toast or UAC-style dialog), never from IPC alone; `reload` refuses to widen grants silently. (b) Confirm only new peers. (c) Status quo.
- **D21 — Fine-grained grants (S7).** (a) Implement `ExecPolicy::Rules` (allow/deny on argv[0] + optional regex), plus `forward` and `mcp` allowlists; keep `exec = true` as an explicit "full shell". (b) Defer.
- **D22 — Key protection at rest (S4).** (a) Windows: move the key to `%LOCALAPPDATA%` (non-roaming), encrypt with DPAPI (user scope) and set an explicit user-only ACL; Linux: keep 0600, refuse to start if looser, optional keyring. (b) Only the explicit ACL + LocalAppData. (c) Status quo.
- **D23 — Revocation (S11).** (a) `enishi peer remove <name>` (kills live + detached sessions immediately) and `enishi peer revoke <id>` that broadcasts a signed revocation to the remaining peers. (b) Local `peer remove` only.
- **D24 — Signed releases (S10, S14).** (a) Sign release assets with a minisign key held offline/in CI secret; `install`/`update` verify the signature with the public key compiled into the binary, `SHA256SUMS` stays as transport integrity; ship `enishiw.exe` as a CI-built GUI-subsystem binary (no local patching); Authenticode via SignPath (OSS) later. (b) Authenticode only.
- **D25 — Resource limits (S3, S9).** (a) Caps per peer: concurrent sessions/streams, pair attempts per minute per id/IP, detached sessions total. (b) Defer.
- **D26 — Audit trail (S12).** (a) Rotation (size-based), 0600, append-only hash chain so tampering is detectable. (b) Rotation + 0600 only.

### 6.4 Local authentication and consent as implemented (0.1.3, D19 + D20)

**D19 — who may drive the daemon.** Every IPC connection is attributed to a process:
Linux `SO_PEERCRED` pid → `/proc/<pid>/exe` (a ` (deleted)` suffix — binary replaced by an
upgrade — is ignored); Windows `GetNamedPipeClientProcessId` → `QueryFullProcessImageNameW`.
Requests are split:

- *read-only* — `Status`, `Services`, `ServiceDetails`, `UpdateStatus`, `TrustStatus`: no
  checks (monitors and health checks keep working with any client);
- *privileged* — `Exec`, `Run`, `Open` (MCP/service sessions), `Forward`, `Update`,
  `PairInvite`, `PairJoin`, `Reload`, `TrustApprove`: the client executable must be the
  daemon's own executable, `enishi`/`enishiw` (`.exe` on Windows) **in the same directory**,
  or the installed CLI from the install record (`installs/enishi.json`, for a dev daemon);
  and the connection must start with `Auth {token, confirmed}` carrying the **local
  capability token**: 32 random bytes (hex) written at every daemon start, user-only (unix
  0600 `<socket>.token`, i.e. `$XDG_RUNTIME_DIR/enishi.token` for the default instance;
  Windows `ipc.token` in the config dir with an explicit user-only ACL set by `icacls`).
  The CLI reads the token itself, so its UX is unchanged; no token file → no preamble (a
  0.1.2 daemon). Refusal → `254` with the reason; every privileged request — accepted or
  refused — writes an audit line `{"peer":"local","service":"<request>","event":"ipc",
  "detail":"pid … exe …","error"?}`.

Honest limits: this stops scripts and foreign binaries (python, node, a dropped exe) from
talking to the socket/pipe directly, and makes every attempt attributable. It does **not**
stop a same-user process that runs the real `enishi` binary (it can then do whatever the
user can from a terminal) or reads the token and injects into an enishi process. That is
why D20 limits what the IPC can do *without* the user.

**D20 — widening trust needs local consent.** `enishi.toml` is the *requested* trust;
`trust.toml` (config dir, 0600 / user-only ACL) is a copy of the config as last
**approved**. The daemon always runs with the intersection (`enishi-core/src/trust.rs`):

- a peer is active only if `trust.toml` has the same name with the same id;
- `exec`/`mcp`: the file's policy when it is no wider than the approved one, else the
  approved one (deny when incomparable); `update`: file AND approved; `services`: only
  approved names;
- a service's `allow` only lists approved peers; a service whose command/target/env/cwd/
  `allow_args` changed keeps its approved definition while anyone may use it.

Anything beyond that is **pending**: `reload`, a daemon start and every config command
report it (`pending, NOT active until enishi trust approve`), the daemon logs it and keeps
running with the old effective trust. Narrowing (peer removed, grant revoked) applies at
once; when nothing is pending the approved copy follows the file, so a removed grant needs a
new approval to come back. First start without `trust.toml` (upgrade from 0.1.2): the
current file becomes the approved trust — nothing changes for existing installs.

Activation needs an explicit local confirmation:

- `enishi trust` lists pending changes; `enishi trust approve` shows them and asks once.
  It sends `TrustApprove {digest}` (digest of the exact list shown — a list that changed in
  between is refused). Linux/macOS: the CLI asks `[y/N]` on its terminal (no terminal →
  refused, "needs an interactive terminal") and the daemon accepts the `confirmed` claim
  only if the client process has a controlling terminal (`/proc/<pid>/stat` `tty_nr`).
  Windows: the CLI does not ask; the daemon shows a native Yes/No dialog (`MessageBoxW`,
  top-most, default No) in the user's session with the list and the requesting pid/exe; no
  answer in 120 s → refused. The dialog says plainly that it widens what a paired device may
  do and to click Yes only if the user just ran the command.
- A request from a process that descends from the daemon — i.e. it runs inside a session
  a peer opened here (`exec`, a service, transparent MCP) — never gets a prompt or a
  dialog: it is refused as not interactive and stays pending, and the audit marks the
  client as "inside a remote peer's session". Found in the rc.1 field test: a peer with
  only `exec` ran `enishi grant <itself> --mcp` and the dialog popped up on the user's
  desktop; one habitual click on Yes escalated it.
- `enishi grant …`, `service add/import` edit the file, reload, and if that left anything
  pending run the same approval (one prompt / dialog); non-interactive → printed as pending.
- `enishi pair invite` / `pair join` ask once (Linux terminal prompt / Windows dialog) before
  creating the invite / joining. Confirmed → only the new peer is added to `trust.toml`
  (other pending edits stay pending) and it is active at once. Not confirmable (no
  terminal) → pairing completes but the peer is stored pending (`Paired.pending`, a log
  warning on the inviter); a "No" in the dialog or at the prompt cancels it.

Honest limits: a same-user process can still (a) drive a pseudo-terminal (`script`,
`pty.fork`) and answer `y`, or synthesize input into the Windows dialog (same integrity
level), or (b) write `trust.toml` itself and restart the daemon (or delete it: the next
start re-bootstraps from the file). D20 removes the *silent IPC/reload path* the red team
used and makes the attack visible (prompt/dialog, audit, log); protecting `trust.toml` from
the user's own processes needs OS secure storage or a privileged helper (future, with D22).
The remote-session check walks parent pids, so a peer with `exec` can still escape it by
detaching a process from its parent (e.g. `schtasks`, WMI `Win32_Process Create`,
`systemd-run`) and then needs the user to click Yes: `exec = true` remains a full-trust
grant (a shell as the user), the check stops the casual and the agent-driven path.

Wire/compat: `IpcRequest::{Auth, TrustStatus, TrustApprove}`, `IpcResponse::Trust` are
appended variants; `ReloadReport.pending` and `Paired.pending` are appended fields (a
0.1.2 CLI still decodes them, it ignores trailing bytes). A 0.1.3 CLI against a 0.1.2 daemon
sends no preamble (no token file); its `reload` and `pair` replies fail to decode (the old
`ReloadReport`/`Paired` lack `pending`) although the daemon did the work. A 0.1.2 CLI
against a 0.1.3 daemon gets `254 missing local capability token` for privileged requests —
upgrade the CLI with the daemon (they are the same binary). Peer-to-peer wire: unchanged.

### 6.5 Release signing and the update trust chain (0.1.3, D24)

**Keys.** One minisign (Ed25519) release key. The public key is compiled into the binary
(`crates/enishi/src/install/release_key.rs`, `RELEASE_PUBLIC_KEY`, key id
`AB46BE459E94242E`) and printed in the README; it is the **only** trusted key of a normal
build. The secret key is password-encrypted (scrypt) and lives offline
(`~/.config/enishi-release/`, 0700/0600, on the maintainer's server) and in the CI secrets
`ENISHI_MINISIGN_SECRET_KEY` + `ENISHI_MINISIGN_PASSWORD`. A committed TEST-ONLY key
(`crates/enishi/testdata/TEST-ONLY-minisign.*`) is trusted only by unit tests and by debug
builds with the `test-release-key` feature (mock releases); that feature fails to compile
in a release build.

**Signing (CI).** `release.yml` builds `enishi-x86_64-unknown-linux-gnu`,
`enishi-x86_64-pc-windows-msvc.exe` and `enishiw-x86_64-pc-windows-msvc.exe`, writes
`SHA256SUMS`, checks that the secret key matches `RELEASE_PUBLIC_KEY`, and signs every file
with `crates/enishi-sign` (Rust `minisign` crate by minisign's author: standard
`.minisig` files, prehashed Ed25519, verifiable with `minisign -Vm <file> -P <key>`; chosen
over the `minisign` CLI so CI, tests and key generation share one tool and the password is
passed by env instead of a tty). The **trusted comment** — covered by the signature — is
`timestamp:<t> file:<asset name> version:<x.y.z>`.

**Verification (the binary, `minisign-verify`).** Before anything is staged:

- `update` (newest / `--version`): each asset of this platform must match its
  `SHA256SUMS` line (transport integrity) **and** its `<asset>.minisig` must verify with
  the compiled-in key, name exactly this asset and carry the release's version. Missing
  signature, other key, other file (e.g. the Windows asset's signature on the Linux one),
  other version (an older signed release served under a newer tag) → refused; nothing is
  staged or stopped. The `--version` probe must then print the signed version.
- `update --from-file PATH` (also remote `-d dev update --from-file`): `<PATH>.minisig` must
  be a valid release signature for this platform's asset name; on Windows the companion
  `enishiw….exe` next to it needs its own. The signed version must equal the probed one. An
  unsigned file is refused unless `--allow-unsigned` is given **and** confirmed by a person
  on the device (Linux: `[y/N]` on the CLI's terminal, no terminal → refused; Windows: a
  Yes/No dialog, default No). It is refused for `exec`/peer origins and with `-d`; the
  remote update request (`CtlRequest::Update`) has no such field. Every attempt is audited
  (`"event":"unsigned-update"`, confirmed / declined / refused).
- `enishi install` installs the binary the user ran: if a `.minisig` sits next to it (the
  installers download it) it must verify for this version, else install refuses; without
  one it installs as is (the user chose to run it). `install` from inside the daemon (an
  `exec` child) goes through `update --from-file`, so it needs the signature.

**The updater runs only verified bytes.** Stage 2 is executed from the staged file only
after the checks above passed (signature, version probe); it is the release asset itself
under its own name (Windows: the signed `enishiw-x86_64-pc-windows-msvc.exe`), so the
process that stops and replaces the daemon has the published, signed hash instead of a
locally renamed copy (0.1.3, §7 "Update robustness"). A recovery after a killed updater
(`update --recover`, the daemon's start hook) only ever restores the backups it journaled
or keeps what is already installed — it never fetches or verifies anything new.

**Bootstrap limit.** `install.sh` verifies the signature itself when `minisign` is
installed; `install.ps1` cannot (PowerShell has no minisign) and relies on the binary's
own check. A tampered first download can skip its own check, so the **first install's
trust root is GitHub + TLS** (as for any `curl | sh`); every later `update` is verified by
the already-installed binary with its compiled-in key, independent of GitHub.

**Residual risks.** A stolen release key signs anything until a release with a new key
reaches every device (devices only trust the key they were built with — rotation is a
signed release that ships the new constant). A user can still install anything with a
local `--allow-unsigned` (by design). Same-user malware can replace the installed binary
directly (out of scope of D24; see D22).

### 6.3 Red-team test plan

Run only against scratch daemons (ports 7831–7839, units `enishi-rt-*`, own config dirs) —
never the live pair. Each vector gets a PoC script, the expected secure outcome and the
real result.

| Vector | Attacker | Attack | Expected |
|---|---|---|---|
| Impersonation | A2 | Dial with a fresh key claiming a paired device name / copied addrs | Rejected at handshake, logged |
| Stolen key replay | A5 | Copy `identity.key` to another host and connect | Today: accepted (by design) — measures D22/D23 |
| Pair brute force / flood | A2 | Open invite, flood `pair/1` with random secrets | Every attempt refused; with D25, rate-limited |
| Pair code leak | A2 | Use a consumed / expired code | `invite already used` / `expired` |
| MITM on discovery | A1 | Poison discovery/addrs to point at an attacker endpoint | TLS id mismatch, no connection |
| IPC hijack | A4 | Unrelated process (python) opens the socket/pipe and requests `exec` on the peer | Today: succeeds — measures D19 |
| Config tamper | A4 | Append a peer + grants to `enishi.toml`, call `reload` | Today: succeeds — measures D20 |
| Session hijack | A3 | Resume another peer's detached session id with a guessed token | Refused |
| Wire fuzz | A3 | Malformed postcard, oversized/truncated frames, unknown enum tags | Stream closed, daemon stays up |
| Resource exhaustion | A3 | Open thousands of sessions/streams, never read output | Bounded memory; with D25, capped |
| Args/env injection | A3 | `allow_args=false` service with args; env like `NODE_OPTIONS` via exec/services | Refused per grant; documented |
| Forward escape | A3 | Request a forward to a host:port not published | Refused (only published TCP services) |
| Malicious update | A6/A3 | `update --from-file` / mock release with a tampered binary | Before D24: a tampered asset with a rewritten `SHA256SUMS` installed; since 0.1.3 refused by the signature check (§6.5) |

## 7. Platform specifics

**Installing (v0.1 step 6).** No installer packages: the binary installs itself, per user,
with no admin rights; the firewall step asks for them once (Windows UAC / an offered
`sudo` on Linux) and is skippable (`--no-firewall`).
`enishi install` copies the *running* binary to the install dir, registers autostart,
starts it and waits until the daemon answers over IPC. Re-running it (from a newer
binary) is the upgrade path; it is idempotent. Each install writes a small record
(`<data dir>/enishi/installs/<name>.json`: binary paths, pinned config, PATH change) so
`enishi uninstall` reverses exactly what was done. `--name` (default `enishi`) names the
unit/task, so a test instance can live next to the real one. If no config exists, install
writes a minimal `[device] name = <hostname>`. When the config is non-default
(`--config` / `ENISHI_CONFIG` at install time) it is **pinned** into the unit/task, so
the service runs that instance. Install refuses to overwrite (and uninstall to remove) a
unit/task it did not write (marker in the unit file / task description).
`uninstall --purge --yes` also deletes the config dir (config, identity key, audit and
daemon logs) and, for the default instance, the MCP cache; without `--yes` it only lists
what it would delete.

**Logs.** The service/task runs `enishi up --log-file`: tracing goes to stderr (journald
on Linux) **and** to `<config dir>/enishi.log` (no ANSI), rotated at 5 MiB to
`enishi.log.1` (one generation). Panics are logged there too (a windowless daemon has no
stderr). `enishi logs [-n N] [-f]` prints/follows it across rotations.

**Windows**
- The daemon must run **in the user's interactive session**, not as a service (session 0
  can't touch the desktop). It is a **logon scheduled task** (`schtasks /Create /XML`,
  Task Scheduler 1.2 schema): `LogonTrigger` for the current user plus (0.1.3) a watchdog
  `TimeTrigger` repeating every minute (a no-op while the daemon runs, thanks to
  `IgnoreNew`; restarts it within a minute if it is gone — §7 "Update robustness"), `InteractiveToken`
  (runs only while the user is logged on, in session 1+, no stored password),
  `LeastPrivilege`, `ExecutionTimeLimit PT0S`, `RestartOnFailure` every 1 min (999×),
  `MultipleInstancesPolicy IgnoreNew`, battery restrictions off, priority 5 (normal —
  the schtasks default 7 would make every `exec` child below-normal). An optional tiny
  SYSTEM service for presence/wake before logon is v0.3+.
- **No console window**: install puts two binaries in `%LOCALAPPDATA%\Programs\enishi`:
  `enishi.exe` (console subsystem, the CLI; that dir is added to the **user** `PATH` in
  `HKCU\Environment`, keeping `REG_EXPAND_SZ`, + `WM_SETTINGCHANGE` broadcast) and
  `enishiw.exe`, the same program built as a second bin target with
  `windows_subsystem = "windows"` (`crates/enishi/src/enishiw.rs`). Since 0.1.3 (D24) it is
  built by CI and shipped as its own signed release asset; install copies the `enishiw…exe`
  that sits next to the running `enishi…exe` (release download or `cargo build` output) and
  refuses without it — the old local PE-header patch (unique hash per device, which
  Defender ML flagged) is gone. The task runs `enishiw.exe up --log-file`: Windows never allocates a
  console for it, so nothing flashes or stays open, independent of how the task is
  started (a hidden-window task setting or a `--background` re-spawn can still flash or
  leave a conhost). Children it spawns already use `CREATE_NO_WINDOW`. Without a console,
  Ctrl-C handler registration fails; the daemon then just waits (stopped by the task /
  `TerminateProcess`).
- **Upgrade with the exe locked**: install ends the task, terminates any process whose
  image path is exactly the installed `enishiw.exe` (never by name — a dev/live
  `enishi.exe` elsewhere is untouched), then for each file deletes it or, if still locked
  (e.g. the CLI copy running the install), renames it to `*.old-<ms>` (allowed for a
  running image) and writes the new one; leftovers are cleaned on the next
  install/uninstall. Uninstall run from the installed `enishi.exe` deletes that file from
  a detached `cmd` after it exits.
- **Firewall** (automatic in `install`, also `enishi firewall`): one inbound **UDP** rule
  named after the install, **Private profile only**, scoped to `enishiw.exe` and
  `enishi.exe`; it first deletes every rule bound to those program paths (what the "allow
  access" prompt creates: allow *or* block, TCP+UDP, often Public too). Install reads the
  rules unelevated (`Get-NetFirewallRule` + application/port filters) and decides: exactly
  our two rules → nothing; anything else → fix. The fix runs **before the task starts** (so
  the daemon never listens without a rule and Windows never shows its own prompt, which
  leaves Block rules when ignored): unless already elevated, `ShellExecuteExW` with the
  `runas` verb launches the *installed* `enishi.exe firewall --elevated …` hidden (one UAC
  prompt) and waits for its exit code. Declined (`ERROR_CANCELLED`), failed or unanswered
  within 60 s → install continues and prints one line: enishi works without the rule
  (outbound-initiated link), add it later with `enishi firewall`. Upgrades only prompt when
  the rules are not already right. `enishi firewall` self-elevates the same way;
  `--check` only reports. Uninstall removes the rules with the same single prompt (skipped
  when there are none; declined or `--no-firewall` → prints the elevated `netsh` line).
  `install --firewall` is accepted as a hidden no-op for compatibility.
- Default `exec` shell: PowerShell (pwsh if present, else Windows PowerShell 5.1; a pwsh
  that fails to start falls back to 5.1).
- Interactive `shell` uses ConPTY.

**Linux**
- `systemd --user` unit `~/.config/systemd/user/<name>.service`: `ExecStart=<bin> up
  --log-file`, `Restart=on-failure`, `WantedBy=default.target`, pinned config as
  `Environment=ENISHI_CONFIG=…`; `daemon-reload`, `enable`, `restart` (so an upgrade picks
  the new binary up; the binary itself is replaced by an atomic rename, safe while it
  runs). Binary in `~/.local/bin/enishi` (or `--prefix`). Firewall: no per-app prompts on
  Linux, but distros may block inbound UDP. Install detects an active firewalld
  (`firewall-cmd --state`, falling back to the unit state since `--state` may need polkit)
  or ufw (`ufw status verbose`; unreadable without root → "unknown") and checks the
  daemon's `listen_port`/udp in the zone of the default route's interface (firewalld
  `--query-port`, which matches ranges). Closed/unknown: with a terminal it asks
  `Open UDP <port> in <tool>? [y/N]` and runs the exact sudo commands (firewalld runtime +
  `--permanent`, no reload; `ufw allow <port>/udp`), sudo prompting for the password;
  without one it prints them. Never sudo non-interactively. No `listen_port` → says the
  link works outbound-only and suggests setting one. `install.sh` hands `/dev/tty` to
  `install` when piped. Install checks
  `loginctl show-user $USER -p Linger` and, if off, prints the
  `sudo loginctl enable-linger <user>` hint for headless servers (never runs sudo).
- Local IPC: Unix socket (0600) in `$XDG_RUNTIME_DIR/enishi.sock`, falling back to the
  config dir. Windows: named pipe `\\.\pipe\enishi-<user>` (remote clients rejected).
  Instances started with a non-default `--config` use `<config dir>/enishi.sock` /
  `\\.\pipe\enishi-<user>-<hash of config path>`.

**Releases.** Tag `vX.Y.Z` (must equal the crate version) → `.github/workflows/release.yml`
tests and builds `x86_64-unknown-linux-gnu` (on ubuntu-22.04 for an older glibc) and
`x86_64-pc-windows-msvc` (CLI + `enishiw.exe`), signs every asset with minisign and
publishes a GitHub Release with the binaries, their `.minisig` files and `SHA256SUMS`
(+ its signature). The README's one-liners download the binaries and signatures, verify
`SHA256SUMS` and run `install`, which checks the signatures (§6.5 for the trust chain and
the bootstrap limit).

**Updating (v0.1.1, bug #11).** Upgrading by re-running the installer *through* enishi
(`enishi -d pc exec -- irm …/install.ps1 | iex`) used to leave the device with no daemon: the
installer ran inside the daemon's lifetime — on Windows in the logon task's job object (ending
the task kills the whole job), on Linux in the unit's cgroup (`systemctl restart` kills every
process in it) — so stopping the old daemon killed the installer half-way. `enishi update`
therefore runs in two stages (D17):

1. **Stage 1** (the `enishi update` process, wherever it runs): resolve the install (the
   record whose binary is running, else `--name`, default `enishi`) and its config; pick the
   source — the newest release from `api.github.com/…/releases?per_page=1` (pre-releases
   included, like `install.sh`/`install.ps1`), `--version vX.Y.Z`, or `--from-file` — download
   this OS's asset(s) and check them against the release's `SHA256SUMS` and their minisign
   signatures (§6.5; `--from-file`: signature next to the file or a locally confirmed
   `--allow-unsigned`); stage them in
   `<data dir>/enishi/update/<name>/` **under the release asset's own name**
   (`enishi-x86_64-unknown-linux-gnu`, `enishi[w]-x86_64-pc-windows-msvc.exe`) and probe it
   (`--version` must print `enishi <ver>`, matching the tag and the signed version). The
   **updater is that staged new binary** (Windows: its windowless `enishiw…` companion, so no
   console window even under Task Scheduler) — since 0.1.3 no copy of the running binary is
   made (before: `enishi-updater.exe`); then launch stage 2 **outside the daemon's
   lifetime**:
   - Linux: `systemd-run --user --collect --unit=<name>-update-<id>` (its own transient
     unit, so outside the daemon's cgroup; output appended to `update.log`) with
     `ExecStopPost=-<updater> update --recover` (see below); fallback `setsid -f` when
     systemd-run is unavailable.
   - Windows: `CreateProcess` with `CREATE_BREAKAWAY_FROM_JOB | DETACHED_PROCESS |
     CREATE_NEW_PROCESS_GROUP | CREATE_NO_WINDOW`, created suspended and resumed only if
     `IsProcessInJob` says it left every job (the `exec` job sets
     `JOB_OBJECT_LIMIT_BREAKAWAY_OK`; Task Scheduler's own job may not allow it). Otherwise a
     one-shot scheduled task `<name>-update-<id>` (no trigger, interactive token, 30 min limit)
     runs the updater, which deletes the task when done.
2. **Stage 2** (detached, `update --stage2`): back up the installed binaries and journal the
   backups and its own pid/image in `update.json`, stop the daemon (`systemctl --user stop` /
   `schtasks /End`, wait up to 10 s for the daemon image to exit, terminate it by exact image
   path only if it is still there), install the staged binary with the normal install code
   (`--no-start`, firewall untouched), start the daemon and wait (30 s) until it answers over
   IPC **with the new version** (an instance answering with the old version — the watchdog
   trigger fired between stop and start — is restarted once). Any failure after the stop →
   **rollback**: restore the backed-up binaries and the old install record, start the daemon
   again and wait for the old version. Stage 2 waits 1–2 s before stopping so the caller (an
   `exec` session, a remote ack) gets its answer first. At the end it deletes the staging dir
   (Windows: its own running image is deleted by the restarted daemon a moment later).
   Stage 2's command line is a contract between versions (the old version's stage 1 starts
   the new version's stage 2): flags are only ever added, optional.

Both stages write `update.json` next to the config (id, origin `local` / `exec` / `peer:<name>`,
from/to version, source, state `running|done|failed|rolled_back|rollback_failed`, and a phase
timeline: `requested`, `downloaded`, `verified`, `detached`, `stopped`, `swapped`, `started`,
`done` | `failed` | `rolling_back` → `rolled_back` / `rollback_failed`) and append to
`update.log`. A second update is refused while one is `running` (stale after 15 min).
`enishi install` run from inside the installed daemon (an `exec` child: same cgroup / an
ancestor is the installed `enishiw.exe`) hands over to the same detached path.

**Remote update.** `enishi -d dev update [--version v | --from-file PATH-on-dev]` sends
`CtlRequest::Update`; the device checks `[grants.<caller>] update = true` (D16), audits it,
starts stage 1 as a child of its daemon (which detaches stage 2 as above) and acks at once with
the update id. The caller then polls `CtlRequest::UpdateStatus` (version + `update.json`) every
second, printing new phases; the link drops while the daemon restarts (expected, reported) and
the command returns when the update with that id reaches a final state (exit 0 only for
`done` with the device reporting the new version), or after `--timeout` (default 180 s).
`--push` (sending the caller's binary over a stream instead of downloading on the device) is
not implemented yet; `--from-file` with a path on the device covers offline devices.
`ENISHI_RELEASES_API` / `ENISHI_RELEASES_URL` override the GitHub endpoints (mirrors, tests);
`ENISHI_UPDATE_FAIL_AT=stop|swap|start|health` makes stage 2 fail on purpose and
`ENISHI_UPDATE_HANG_AT=stopped|swapped|started|rolling_back` makes it hang there so a test can
kill it; `ENISHI_UPDATE_VIA_TASK=1` forces the Windows one-shot-task path (tests only).

**Update robustness: a killed updater (0.1.3).** The updater can die at any point — the
2026-12-01 incident (§6.2 S14) was Defender quarantining it seconds after it finished; a
crash, logoff or OOM kill are the same case. Kill points and what happens:

| Killed … | Left behind | Recovery | Final state |
|---|---|---|---|
| before the stop (staging, grace) | daemon untouched | Linux: `ExecStopPost` marks it `failed`. Windows: the record stays `running` until stale (15 min) | old version, running |
| after stop, before swap | **no daemon**, old binaries | Linux: `ExecStopPost` → `update --recover` starts the unit at once. Windows: the logon task's watchdog trigger (every 1 min) starts it | old version; record `failed` |
| during the swap (Windows: CLI swapped, daemon not) | no daemon, mixed binaries | as above; the started old daemon puts the backed-up CLI back | old version; `failed`/`rolled_back` |
| after swap, before start | no daemon, new binaries | as above → the new daemon starts | new version; record `done` (completed by the recovery / the daemon) |
| during the health check | new daemon running (or failing) | Linux: recover sees it answer → `done`; no answer in 30 s → restore backups, start old → `rolled_back`. Windows: the new daemon's start hook marks `done` | new if it answers, else old |
| during the rollback (after its stop) | no daemon, new or old binaries | Linux: recover starts what is installed; if it does not answer, restores the backups. Windows: watchdog trigger starts what is installed | whatever answers (new, if it is healthy after all; else old on Linux) |

Mechanisms, chosen as the smallest set that covers every row without a second resident
process:

1. **Journal.** `update.json` already had the phase timeline; it now also records the
   updater's pid and image (`updater_pid`, `updater_exe`) and the backups
   (installed → backup) *before* the daemon is stopped. "Updater dead" = that pid no longer
   runs that image.
2. **Recovery decision** (`settle`, never stops a daemon that answers): the daemon answers
   with the new version and the swap was journaled → `done` (install record set to the new
   version); answers with the old version → put back every backed-up file whose content
   differs, record the old version, `rolled_back` (`failed` if the swap never happened);
   nothing answers → restore the backups, start, wait for the old version.
3. **Who runs it.** Linux: systemd itself — the updater's transient unit has
   `ExecStopPost=-<updater> update --recover --name N --id ID`, which systemd runs whenever
   the updater exits, SIGKILL included (after a normal end it finds the record final and
   only cleans up). Windows has no equivalent of `ExecStopPost` for a killed process, and
   Task Scheduler's `RestartOnFailure` only reacts to a task that fails to *launch*, not to a
   process ended by AV or by `/End`; so the **logon task gains a watchdog trigger** (a time
   trigger repeating every minute, `MultipleInstancesPolicy=IgnoreNew`): while the daemon
   runs it is a no-op; if no daemon runs it starts the installed one within ≤ 60 s. Both
   platforms: the daemon, at start (`enishi up` of an installed daemon), watches the record
   for up to 20 min; when the updater is gone without finishing (and the record has been
   quiet for 5 s, leaving the first move to `ExecStopPost`) it settles from its own point of
   view (it runs and answers) — this is what completes Windows updates and the Linux
   `setsid` fallback, and it deletes the one-shot task a killed updater could not delete.
4. **Leftovers.** The staging dir is emptied at the end of every update (success, failure,
   rollback, recovery); on Windows the updater's own image is deleted by the daemon once the
   updater has exited; a new update first deletes anything an older version left (the
   ≤ rc.2 `enishi-updater.exe`).

Considered and rejected: staging inside the install dir (it would only help while an AV
exclusion exists, and the goal is to need none); an atomic "swap before stop" on Windows (the
old daemon keeps running from the renamed image, so an updater killed there leaves the update
silently half-done with nobody to notice); a separate resident watchdog process (one more
persistent windowless process is exactly the profile AV dislikes; the trigger is the same
logon task). Residual: Windows double fault — the updater is killed during the rollback of a
new version that cannot run at all: the watchdog keeps starting the broken binary and nothing
restores the backup (the binary passed its signature and `--version` probe on this device
first, so this needs a broken signed release plus a killed updater). The watchdog also
restarts a daemon the user stopped with `schtasks /End`; disable the task (`schtasks /Change
/TN enishi /DISABLE`) or `enishi uninstall` to really stop it. Updaters ≤ 0.1.3-rc.2 started
by an old stage 1 still copy `enishi-updater.exe` (the new daemon deletes it afterwards).

## 8. Repository layout

```
crates/
  enishi-proto     frames, headers, error codes (no I/O)
  enishi-core      daemon: endpoint, peers, presence, sessions, ACL, config, IPC
  enishi-svc       service host: process spawn, PTY/ConPTY, exec, stdio services
  enishi-mcp       MCP shim (cache, offline replies, handshake replay)
  enishi           the CLI binary (clap) — thin, wires everything
docs/              design, examples
```

Packaging needs no `packaging/` dir: the unit, the task XML and the firewall rule are
generated by `enishi install` (`crates/enishi/src/install/`, pure renderers unit-tested on
every OS). `crates/enishi-sign` is the release-signing tool (CI/tests only, not shipped).
CI (GitHub Actions): fmt, clippy, tests on Linux + Windows; tag `v*` → release builds for
`x86_64-unknown-linux-gnu` and `x86_64-pc-windows-msvc` (+ `enishiw.exe`), `SHA256SUMS`
and minisign signatures (§6.5, §7).

## 9. Milestones

| | Scope | Done when |
|---|---|---|
| **v0.1** | daemon, pairing, presence, `status`, `exec` (non-interactive), `run`, `mcp`, config + grants, Win logon task, Linux systemd unit | Server ↔ Windows both ways; sleep test passes; an MCP works through `enishi mcp` in a sandboxed agent |
| v0.2 | `shell` (PTY/ConPTY), `wake`, service catalog sync (hello hash; v0.1 has on-demand `enishi services`), installers | daily driver replacing SSH→WSL |
| v0.3 | macOS, self-hosted relay, pre-logon presence service | third device |
| later | Android, file/clipboard services, Windows UI/browser services on top | — |

## 10. Decisions

| | Decision |
|---|---|
| **D1** | Device selection with `-d <name>` / `--device <name>`; default peer from config. No `@name`, no dynamic flags. |
| **D2** | `exec` runs through the platform shell by default (PowerShell on Windows, `$SHELL`/`sh` on Linux); `--raw` spawns the process directly. A default shell that is not found falls back to the built-in one (Windows PowerShell 5.1 / `/bin/sh`); an explicit `--shell` never does. |
| **D3** | Wire frames: length-prefixed postcard. |
| **D4** | Config: TOML, `enishi.toml` per device. |
| **D5** | `exec` grant is allow/deny per peer in v0.1, modelled as `ExecPolicy` so allowlists drop in later. `Rules {allow, deny}` parses but is denied until enforced (fail closed). |
| **D6** | Sessions use a dedicated warm `enishi/stream/1` connection next to the ctl one (not extra streams on ctl), so bulk stdio (own congestion window) cannot delay heartbeats into false offlines, while presence still owns the link lifecycle. |
| **D7** | Exec authorization, spawn and ack happen before any stdio flows; a spawn failure is an ack error (`126`/`127`), never a half-open session. |
| **D8** | Pairing is daemon-to-daemon on its own ALPN `enishi/pair/1` with a one-time, TTL-bound, in-memory invite; it adds the peer to each side's config with no grants and hot-applies it. Config edits are applied with an explicit `enishi reload` (no file watcher). |
| **D9** | Services are double-gated: `[services.S] allow` lists the peer **and** `[grants.<peer>] services` lists `S`; extra args only with `allow_args`. Unknown → `253`, refused → `254`. Services spawn argv directly (no shell) through the exec spawn path. enishi ships no services; the MCP shim is protocol-generic (JSON-RPC framing + handshake only). |
| **D10** | Config management commands (`service add/remove/import`, `grant`) edit `enishi.toml` with `toml_edit` and then reload the daemon; the file stays the only source of truth. `grant --service` writes both D9 gates in one command (and `--revoke-service` removes both). |
| **D11** | `service import <format>` uses a pluggable `Importer` registry in the generic layer; each format lives with its domain (`mcp` in `enishi-mcp`). Remote/HTTP MCP entries are skipped with a note, never turned into services. |
| **D12** | Raw spawns (services, `exec --raw`, transparent MCP) resolve the program on Windows through `PATH` × `PATHEXT` (never the cwd) to a full path; `.cmd`/`.bat` are then launched by Rust std, which since 1.77 runs them via `cmd.exe /e:ON /v:OFF /d /c` with BatBadBut-safe quoting (and refuses args it cannot quote safely). |
| **D13** | Transparent MCP (`enishi mcp -d dev -- cmd…`) needs its own grant `mcp = true` (`McpPolicy`, same enum as `ExecPolicy`, one `authorize_mcp`). `exec = true` does not imply it: `exec` is for humans/scripts with a shell, `mcp` is what an agent config may trigger unattended; keeping them apart lets a device allow one without the other (and later allowlist MCP packages only). Published services keep working with services grants alone. |
| **D14** | TCP forwarding: `kind = "tcp"` services (`target`), one QUIC bi-stream per TCP connection on the warm stream connection, connect-before-ack, half-close preserved, fast fail while the peer is offline with the listener kept. Listeners live in the daemon (`enishi forward` holds one for its lifetime; `[forwards.*]` for the daemon's). |
| **D15** | Packaging is the binary itself: `enishi install/uninstall` per user (systemd user unit / logon scheduled task + user PATH), no admin except the Private-only firewall rule, which install sets automatically with one UAC prompt before the daemon first listens (decline → still works outbound; Linux: offered sudo for firewalld/ufw); idempotent re-install = upgrade; an install record makes uninstall exact. Windows runs a GUI-subsystem build (`enishiw.exe`; built by CI and shipped as its own asset since 0.1.3, D24 — previously a locally patched copy) so the daemon never has a console window. The service logs to a 5 MiB-rotated file in the config dir (`enishi logs`). |
| **D16** | Remote update needs its own grant `[grants.<peer>] update = true` (default deny, `enishi grant <peer> --update`, one `authorize_update`). `exec = true` does not imply it: exec can already run an installer, but `update` is a narrow, audited capability (fixed binary source, checksum, rollback) that a device may want to give a peer that has no shell at all. `update --status` needs the same grant. A recovery of a killed updater (§7) needs no peer and no grant: it runs on the device itself, and its phases (`recovering` → final state) show up in the same `update --status` a remote caller polls. |
| **D17** | Updates never run inside the daemon's lifetime: stage 1 verifies and stages, stage 2 is detached (Linux: transient `systemd-run --user` unit, fallback `setsid -f`; Windows: job breakaway checked with `IsProcessInJob`, fallback one-shot scheduled task) and owns stop → swap → start → health check (new version over IPC), rolling back to the backed-up binary and record on any failure after the stop. Progress is a phase timeline in `update.json` (+ `update.log`), which is also what a remote caller polls. Since 0.1.3 the updater is the staged release asset itself, `update.json` is also the recovery journal (updater pid, backups), and a killed updater is finished or rolled back automatically (Linux `ExecStopPost`, Windows logon-task watchdog trigger, daemon start hook — §7 "Update robustness"). |
| **D18** | Service sessions survive link loss: the serving side detaches (process kept for `detach_ttl`, default 10 min, `0` = off; output into a bounded numbered replay buffer, stdin paused) and the caller daemon resumes the same process with `{id, token, seq}` on reconnect; input/output are acked both ways so nothing is lost or duplicated. Fallback (expired / peer restarted / overflow) is the old respawn + handshake replay. Exec stays non-resumable. The MCP shim keeps in-flight requests up to 30 s and fails new ones fast while detached (§5.1). |
| **D19** | Local IPC is authenticated: the daemon resolves the client process (peer credentials / pipe client PID) and requires an enishi executable (its own, `enishi`/`enishiw` next to it, or the installed CLI), plus a per-daemon-start local capability token (0600 / user-only ACL) for `exec`, `run`/`open` (mcp, services), `forward`, `update`, pairing, `reload` and `trust approve`; read-only requests stay open. Every privileged request is audited with pid + exe. Raises the cost for same-user malware and makes attempts auditable; it is not a complete defence against it (§6.4). Implemented in 0.1.3. |
| **D20** | Widening trust needs local consent: the daemon runs with `enishi.toml` ∩ the approved `trust.toml`; new peers, changed peer ids, wider `exec`/`mcp`/`update`/`services`, new service `allow` entries and changed service commands stay pending until `enishi trust approve` (terminal prompt checked against the client's controlling tty on Linux; daemon-shown dialog on Windows); `grant`/`service`/`pair` pass through the same single confirmation; narrowing applies at once. Implemented in 0.1.3 (§6.4). |
| **D21** | Fine-grained grants: `ExecPolicy::Rules` (allow/deny on argv[0], optional regex) for `exec` and `mcp`, plus an allowlist for `forward`; `exec = true` stays as the explicit full-shell grant. |
| **D22** | Key at rest: Windows moves the key to `%LOCALAPPDATA%` (non-roaming), encrypts it with DPAPI (user scope) and sets an explicit user-only ACL; Linux keeps 0600 and the daemon refuses to start with looser permissions; optional OS keyring later. |
| **D23** | Revocation: `enishi peer remove <name>` drops the peer and kills its live and detached sessions at once; `enishi peer revoke <id>` also sends a signed revocation to the remaining peers. |
| **D24** | Signed releases: assets signed with minisign (key in CI secret / offline), verified by `install`/`update` with the public key compiled in; `SHA256SUMS` stays for transport integrity; `enishiw.exe` is built in CI as a GUI-subsystem binary (no local PE patching); Authenticode via SignPath later. Implemented in 0.1.3 (§6.5): the trusted comment binds asset name + version; `--from-file` needs a signature or a locally confirmed, audited `--allow-unsigned` (never from a peer/exec); first-install trust root stays GitHub + TLS. |
| **D25** | Resource limits per peer: concurrent sessions/streams, detached sessions total, and pair attempts per minute per id/address. |
| **D26** | Audit trail: size-based rotation, 0600, append-only hash chain so tampering is detectable. |
| **D27** | `push` and `launch` are built-in generic primitives of the service layer (own CLI commands and grants), not a service convention and not caller helpers over `exec` (§11). |
| **D28** | `enishi -d <dev> push <src>… --to <dir>` with `cp` semantics (`src/.` copies contents), `--no-clobber`, `--exclude`, `--follow-symlinks`, `--json`, `--dry-run` (§11.2). |
| **D29** | Push travels as a new appended `SessionKind::Push` on stream/1 (never resumable): the peer checks limits and free space before the ack, extracts a tar stream in-process through a per-entry filter and answers with a JSON summary; uncompressed by default (§11.2). |
| **D30** | Per-file temp + rename; a running exe/DLL on Windows is renamed aside to `.old-<ms>` as `install` does; strict entry filter (no `..`, absolute/drive/UNC paths, ADS, reserved names, links, devices; resolved parent stays inside `--to`; enishi's own dirs refused), size/entry caps, no `--mirror`, re-running an interrupted push is idempotent (§11.2). |
| **D31** | Own grant `push = true \| { roots = [...] }`, default deny, not implied by `exec`, widened only through D20 consent, one audit line per push (§11.2). |
| **D32** | `enishi -d <dev> launch …` (`--show`, `--wait-window`, `--tag`, `--json` → pid / window / mechanism), `stop <pid\|--tag>` (graceful close, then kill) and `launch --list` as appended `CtlRequest` variants; a persistent launch registry limits `stop` to this peer's launches (pid + creation time + image) (§11.3). |
| **D33** | Leaving the session: Windows tries job breakaway → `explorer.exe` as parent (`PROC_THREAD_ATTRIBUTE_PARENT_PROCESS`, to be measured under the logon task before implementation) → in-process WMI create, never a scheduled task; default show mode no-activate (best effort), never triggers UAC (reports elevation-required). Linux: `systemd-run --user` transient unit with the GUI environment, fallback `setsid -f` (§11.3). |
| **D34** | Own `launch` grant shaped like `ExecPolicy` (D21 program rules + env filter), also required for `stop`/`--list`; the D20 remote-session check treats registry processes and their descendants as remote; enishi's own binaries are refused as launch targets; `grant` warns when push roots overlap launch rules; launch/stop audited (§11.3). |
| **D35** | Ships in 0.1.7: after 0.1.6, before the full red-team re-run, which then also covers S15–S17. Callers keep their `exec`-based helpers until then (§11.4). |
| **D36** | Relink: when our dial to a peer fails 3 times in a row while the peer is alive (inbound ctl request within 3 s), close every connection with it, incoming included, with code 5 `relink` and redial at once; at most once per peer per 30 s, doubling up to 10 min while relinks do not bring the link back (reset by a successful dial). Works around iroh#4639/#4600 (new connections pinned to the remote's selected path while any connection is open) without a daemon restart (§5.2). 0.1.3-rc.3. |
| **D37** | Heartbeat liveness: a missed heartbeat marks a peer offline only when the peer is silent too; while its own ctl requests keep arriving, up to 3 consecutive misses are tolerated. Sleep detection is unchanged (§5.2). 0.1.3-rc.3. As implemented, "talking" means a request arrived after the missed ping went out (§5.2). |
| **D38** | iroh 1.4.1 → 1.7.0 (noq 1.7.0) for the relay back-pressure fixes; a mixed rc.2 ↔ rc.3 pair must connect, since the PC is updated first (§5.2). 0.1.3-rc.3. |

## 11. `push` and `launch` (decided D27–D35 — implementation scheduled for 0.1.7)

Two capabilities that agents and scripts already build on top of `exec` today, with
glue that is slow, platform-specific and invisible to grants and audit:

1. **Push files/directories to a peer.** Today: `tar czf - <dir> | enishi -d pc exec --raw
   --cwd <dest> -- tar.exe -xzf -` (≈ 0.5–1.3 s per push on a LAN, needs `tar` on both
   sides, gives no per-file result, cannot replace a running executable).
2. **Launch a GUI app in the peer's interactive user session** so that it outlives the
   call. An `exec` child cannot do this: it lives in the session's job object / process
   group and is killed when the session ends (§3.3). Today a caller detaches it by hand
   (WMI `Win32_Process.Create` from PowerShell on Windows), gets a pid back by parsing
   text, and stops it later with `Stop-Process -Id`.

Typical consumer: a build–run loop where one device builds a native app and another
device (where the user sits) runs it — push the build output, start the app without
stealing the user's focus, read back pid + window handle, stop exactly that pid before
the next push.

Both are generic L3 primitives (no knowledge of any app, build tool or agent), sit next
to `exec`, and must not change the agreed hardening order (§6.2, D19–D26). Not in scope:
file *sync* (still a non-goal, §1) — `push` is a one-way, one-shot copy; `pull` is noted
as a later sibling (§11.6).

### 11.1 What this adds to the attack surface

A peer with `exec = true` can already do both (it has a shell as the user), so for such a
peer these add **no new power** — they add *structure*: typed requests the daemon can
check, cap and audit, instead of an opaque shell line. The new risk is for peers that get
`push`/`launch` **without** `exec`:

| # | Surface (proposed) | Risk | Proposed mitigation |
|---|---|---|---|
| S15 | `push` writes files as the user | Path escape (`..`, absolute, drive/UNC, symlink/junction in the destination, Windows ADS `name:stream`, reserved names `CON`/`NUL`, trailing dots/spaces); overwriting startup locations (Startup folder, shell rc files, `~/.config/systemd/user`, `enishi.toml`/`trust.toml`/the installed binaries); disk exhaustion | Destination roots in the grant (D31), strict entry filter (D30), enishi's own config/data/install dirs always refused, size/count caps + free-space check before the ack (D30/D25) |
| S16 | `launch` starts processes that outlive the session, in the user's desktop session | Persistence without `exec`; a detached process escapes the D20 "inside a peer's session" parent-pid check (§6.4) and could drive `enishi trust approve` so a consent dialog pops on the user's desktop; triggering UAC; focus stealing / UI spoofing on the user's desktop | Own grant with program rules (D34); launched processes are tracked and count as "remote session" for D20 even after detaching (D34); enishi's own binaries refused as launch targets; elevation never requested; no-activate by default (D33) |
| S17 | `stop` kills processes | Killing arbitrary user processes (pid reuse, guessing) | `stop` only accepts processes this daemon launched for the same peer, identified by pid **and** creation time **and** image (D32) |

**Composition rule (documented, not prevented):** `push` into root R + `launch` allowed
for programs under R = arbitrary code execution as the user, i.e. the same trust as
`exec = true`. A device that wants a peer *without* full trust must keep the launch rules
and the push roots disjoint (D34 makes `enishi grant` warn when they overlap).

### 11.2 Push

**D27 — Where these capabilities live.**
- (a) Built-in L3 primitives in `enishi-svc` (like `exec`), own CLI commands, own grants;
  no app- or agent-specific logic. *Recommended:* they are "bytes to a path" and "a
  process outside the session", as generic as `exec`, and only a built-in can give
  typed checks, D20 tracking and audit.
- (b) A published-service convention (a stdio service that unpacks tar / launches): no
  core change, but every device re-invents it, the grant is just `services`, and a
  service cannot leave its own job/cgroup any better than `exec`.
- (c) Keep them in callers' helpers over `exec`: zero work, keeps the opacity and the
  platform glue (PowerShell/WMI) in every consumer.

**D28 — `push` CLI shape.**
- (a) Dedicated command, cp-like sources, explicit destination:
  `enishi [-d dev] push [opts] <src>… --to <dir on dev>`. Each source lands as
  `<dir>/<basename>`; `src/.` copies a directory's contents (cp semantics). `--to` must
  be absolute or `~`-relative on the device and is created if missing. Options:
  `--no-clobber`, `--exclude <glob>`…, `--follow-symlinks`, `--json` (summary), `--dry-run`
  (lists what would be written after the peer's checks). *Recommended:* fixed grammar,
  device via `-d` (D1), no path parsing of `dev:path`.
- (b) `exec --upload <local>=<remote>` flags: mixes a file transfer into a command's
  semantics (exit code of what? cwd?), and every exec option becomes meaningless for it.
- (c) scp-style `enishi cp <src> <dev>:<path>`: familiar, but puts the device name back
  into the argument grammar that D1 removed (and breaks on `C:\…` paths).

**D29 — `push` on the wire.**
- (a) New session kind on `enishi/stream/1` (bulk traffic stays off ctl, D6):
  `SessionKind::Push(PushRequest {dest, no_clobber, total_bytes, entries})` appended
  (never resumable, like exec); the peer authorizes and checks space/limits **before**
  the ack; then the caller streams a **tar (ustar/pax subset)** in `Stdin` frames and
  the peer extracts it **in-process** (no `tar` executable, no shell), applying the
  entry filter per entry; the peer ends with `Stdout` = a JSON summary (files, bytes,
  replaced, renamed-aside, skipped) and `Exit {0}` or `Error {code, message}` naming the
  first refused entry. IPC: `IpcRequest::Push` as a privileged session carrier (D19),
  same `ExecFrame` relay as `Exec`. *Recommended:* reuses the whole stream machinery
  (acks, back-pressure, caller-gone reset), one standard format, and the entry filter
  is one function with unit tests.
- (b) New per-file frames (`FileHeader`, chunks, `FileEnd {blake3}`): cleaner on the
  wire, but a second framing to fuzz and keep compatible, for no gain over tar today.
- (c) No protocol change: the CLI composes today's `exec --raw tar -x`: still needs
  `tar.exe`, still opaque to grants, cannot do the running-exe replacement or the
  entry filter on the peer.
- Compression: none by default (LAN/tailnet links are not the bottleneck; gzip was a
  large part of today's cost); a negotiated `--compress` (zstd) can be appended later.
- Compatibility: a peer older than the release that adds `Push` fails to decode the
  header and closes the stream; the CLI reports `peer <dev> runs <ver>; push needs ≥ <ver>`
  (exit 2), using the version from the hello.

**D30 — `push` overwrite, atomicity and limits.**
- Replace semantics, options:
  - (a) Per file: write to `<name>.enishi-tmp-<id>` in the target directory, flush, then
    rename over the target (atomic per file on the same volume). If the target is a
    **running executable or a loaded DLL on Windows** (rename-over fails with a sharing
    violation), rename the old file aside to `<name>.old-<ms>` (allowed for a running
    image, as `install` does, §7) and put the new one in place; asides are deleted on the
    next push into that directory when no longer locked. Linux needs nothing special
    (rename over a running binary is fine). *Recommended.*
  - (b) Whole push into a staging directory, then swap directories: atomic for the whole
    tree, but on Windows a directory rename fails while any file inside is open, which is
    exactly the "app still running" case.
  - (c) Refuse files in use: simplest, pushes the stop-before-push dance back to callers.
- A push interrupted by a link loss or by the caller going away is not resumable: files
  already renamed into place stay, the file in progress is removed (only its temp file
  existed); re-running the same push is idempotent.
- `--no-clobber`: existing targets are skipped and reported. No `--mirror`/delete of
  extra files in the first version (destructive; would need its own decision).
- Entry filter (peer side, per tar entry): relative paths only; no `..`, no root/drive/UNC
  prefix, no `:` (ADS) on Windows, no reserved device names, no trailing dot/space; only
  regular files and directories (symlinks, hardlinks, devices, fifos refused — sources'
  symlinks are skipped with a note unless `--follow-symlinks`); the resolved parent of
  every entry, after creating directories, must still be inside `--to` (catches
  symlinks/junctions already in the destination); never inside enishi's own config,
  data or install directories. Metadata: mtime kept; unix executable bit kept; no
  owners/ACLs (files get the destination's inherited ACL / the user's umask).
- Limits: `[device] push_max_bytes` (default 2 GiB) and `push_max_entries` (default
  100 000) per push, checked against the header's declared totals before the ack and
  enforced while streaming (a stream that exceeds its declared total is aborted); free
  space on the destination volume ≥ declared total + 5 % before the ack. Concurrent pushes
  per peer count against the D25 session cap.

**D31 — `push` grant.**
- (a) Own grant, exec does not imply it: `[grants.<peer>] push = true` (anywhere the user
  can write, minus enishi's own dirs) or `push = { roots = ["~/apps", "D:/builds"] }`;
  default deny; one `authorize_push(policy, request)` gate; CLI `enishi grant <peer>
  --push [--push-root DIR]… | --no-push`. Roots are enforced from the first release (a
  canonical-prefix check is simple, unlike command rules), so there is no "parses but
  denied" phase. D20: a new or wider push grant (`true` over roots, or a root not covered
  by an approved one) is pending until `enishi trust approve`. *Recommended:* same pattern
  as D13/D16 (`mcp`, `update` are separate from `exec`), lets a device accept deployments
  into one folder from a peer that has no shell.
- (b) Implied by `exec = true` (no new grant): least friction for full-trust peers, but
  then push can never be given without a shell, and D21 allowlists on exec would not
  restrict it.
- (c) Both: `exec = true` implies `push = true`, plus the narrow grant for others. Saves
  one command for full-trust peers but makes "what can this peer do" non-local again
  (`enishi grant <peer>` would have to show derived grants). Not recommended.
- Audit (D26): one line per push on both ends: `{event: "push", dest, entries, bytes,
  replaced, renamed_aside, refused?, duration_ms}` + the per-entry list on the receiving
  side when ≤ 100 entries (else a count + the tar stream's blake3).

### 11.3 Launch and stop

**D32 — `launch`/`stop` CLI and wire.**
- (a) Dedicated commands:
  `enishi [-d dev] launch [--cwd D] [--env K=V]… [--show noactivate|normal|minimized|hidden]
  [--wait-window DUR] [--tag NAME] [--json] -- <program> [args…]` → prints
  `{id, pid, started_at, window, session, mechanism}` (`window`: the first visible
  top-level window owned by `pid` within `--wait-window`, default 3 s, else `null`);
  `enishi [-d dev] stop <pid | --tag NAME> [--tree] [--timeout DUR]` (graceful first:
  `WM_CLOSE` to the process's top-level windows / `SIGTERM`, then terminate after the
  timeout, default 5 s); `enishi [-d dev] launch --list`. On the wire these are
  request/response on `enishi/ctl/1` like `Update` (`CtlRequest::{Launch, Stop,
  Launched}`, appended variants), not stream sessions: there is no stdio to carry.
  *Recommended.*
- (b) `exec --detach`: reuses a command users know, but exec's contract (stdio, exit
  code, `--timeout`, tree killed when the caller goes away, never resumable — §5.1) is
  exactly what a detached launch must not have; every exec flag would need a
  "not with --detach" rule, and a detached exec would be governed by the `exec` grant.
- (c) A stream session that stays open while the app runs (app dies when the caller
  disconnects, like a service): wrong lifetime for the use case (the app must survive the
  caller, sleep, and daemon restarts).
- `stop` identity: the daemon keeps a **launch registry** (`launched.json` in the config
  dir, 0600, survives daemon restarts/updates): `{id, peer, tag, pid, creation_time,
  image, argv, started_at}`. `stop` accepts only entries launched for the asking peer and
  checks pid + creation time + image before acting (no pid-reuse kills); entries whose
  process is gone are pruned. Arbitrary pids stay `exec`'s job. `--tag` makes a launch
  idempotent for callers that lost the reply (link drop mid-call): `launch --tag T
  --replace` stops the previous `T` first, `stop --tag T` needs no pid.
- The launched process's stdio is the null device (GUI apps rarely have any; console
  output is not captured or buffered by the daemon).

**D33 — How a launch leaves the session, per platform.**

The daemon already runs in the user's interactive session (Windows logon task with an
interactive token, §7; Linux `systemd --user`), so the process is created in the right
desktop; the problem is only **lifetime** (leaving the job/cgroup) and **focus**.

- Windows — leaving the jobs. The installed daemon runs inside Task Scheduler's job,
  which **forbids breakaway** (measured for the detached updater, §7/D17), and ending
  the task (daemon restart, update) kills that job. Options, in order of preference as
  a chain, chosen at runtime and reported in `mechanism`:
  - (a) `CreateProcessW` with `CREATE_BREAKAWAY_FROM_JOB`, created suspended and resumed
    only if `IsProcessInJob` says it left every job (the D17 code path). Works for a dev
    daemon started by hand; fails under the installed task.
  - (b) `CreateProcessW` with `PROC_THREAD_ATTRIBUTE_PARENT_PROCESS` = the user's
    `explorer.exe` (same session, same user): the app is parented like one the user
    started from the shell, inherits explorer's (absent) job and environment, pid comes
    back directly. To verify on Windows 10/11 under the installed task before choosing it.
  - (c) WMI `Win32_Process.Create` via COM from the daemon (no PowerShell process):
    what callers do today and proven to land in the interactive session outside every
    job; `Win32_ProcessStartup.ShowWindow` carries the show mode; returns the pid. The
    parent becomes `WmiPrvSE.exe`.
  - (d) One-shot scheduled task per launch (the D17 fallback): heavy (task create + run +
    delete, hundreds of ms), no pid without polling. Last resort only.
  - *Recommended:* chain (a) → (b) → (c); (d) not used for launch. Elevation: a program
    whose manifest requires admin fails with `ERROR_ELEVATION_REQUIRED` and is reported
    as such (exit 126) — enishi **never** uses `runas`/`ShellExecute` to trigger a UAC
    prompt on behalf of a peer (a dialog a peer can raise on the user's desktop is the
    D20 escalation pattern).
- Windows — focus. `--show noactivate` (default) = `STARTF_USESHOWWINDOW` +
  `SW_SHOWNOACTIVATE` (WMI: `ShowWindow = 4`); `minimized` = `SW_SHOWMINNOACTIVE`;
  `normal` = `SW_SHOWNORMAL` plus `AllowSetForegroundWindow(pid)` so the app may take the
  foreground. Best effort, documented as such: the show mode only applies to the app's
  first `ShowWindow`, and an app that calls `SetForegroundWindow` itself is limited by
  Windows' foreground lock (a process started by a background daemon normally only
  flashes its taskbar button), not by enishi.
- Window handle: `EnumWindows` + `GetWindowThreadProcessId` for visible, unowned
  top-level windows of `pid`, polled every 50 ms up to `--wait-window`. Launcher-style
  apps whose window belongs to a child process report `window: null` (documented).
- Linux: (a) `systemd-run --user --collect --unit=enishi-launch-<id>
  [--working-directory] [--setenv …] -- <argv>`, pid from `systemctl --user show -p
  MainPID`; lives in its own transient unit, so it survives `systemctl --user restart` of
  the daemon (whose cgroup is killed). GUI environment (`DISPLAY`, `WAYLAND_DISPLAY`,
  `XDG_RUNTIME_DIR`, `DBUS_SESSION_BUS_ADDRESS`) taken from `systemctl --user
  show-environment` when the daemon's own env lacks them; none available → refused with
  "no graphical session" (exit 126). (b) Fallback `setsid -f` double fork: survives the
  caller, but stays in the daemon's cgroup and dies with a daemon restart (reported in
  `mechanism`). Focus/window id: X11 `_NET_WM_PID` lookup for `window`; Wayland has no
  portable way → `null`; no-activate is up to the compositor (documented).
  *Recommended:* (a) with (b) as fallback.
- macOS (later, v0.3 with the platform): `open -g -n -a` (`-g` = do not activate) or a
  `launchd` transient job; same registry and grant.

**D34 — `launch` grant, consent and audit.**
- Grant options:
  - (a) Own grant `[grants.<peer>] launch`, an `ExecPolicy`-shaped policy (`true`, or
    D21 rules on the resolved program path: `launch = { allow = ["D:/builds/*/*.exe"] }`),
    exec does not imply it; one `authorize_launch`; `stop`/`--list` need the same grant
    and only see this peer's launches; CLI `enishi grant <peer> --launch | --no-launch`.
    Program resolution as for raw spawns (D12, never the cwd); `--env` goes through the
    D21 env filter. *Recommended*, same reasoning as D31.
  - (b) Implied by `exec = true`.
  - (c) Implied by `exec`, plus the narrow grant for others (see D31 (c)).
- Rules until D21 lands: like `exec`/`mcp`, `launch = { allow = […] }` parses but is
  denied (fail closed); only `true`/`false` work. Hence the release placement in D35.
- Consent (D20) must stay unreachable from a peer — `launch` is a one-call way to detach,
  which is precisely the hole §6.4 documents for `exec`:
  - the D20 "inside a remote peer's session" check (`ClientInfo.remote_session`) also
    treats as remote any process that **is, or descends from, an entry of the launch
    registry** (pid + creation time, so it survives the daemon restarting and the parent
    being `explorer.exe`/`WmiPrvSE.exe`): an `enishi trust approve` started through
    `launch` (directly or via `cmd /c …`) is refused as non-interactive and stays pending;
  - enishi's own executables (the daemon's, `enishi`/`enishiw` next to it, the installed
    CLI — the only ones D19 lets drive the IPC) are refused as launch targets, compared
    by file identity, not by name;
  - honest limit, unchanged from §6.4: a launched program can itself detach again
    (schtasks, WMI) and escape the walk; for a peer without `exec` that requires a launch
    rule that allows such a program, which is why `launch = true` is documented as
    near-full trust and rules are the intended form for limited peers.
- Grant composition warning: `enishi grant` prints a warning when a peer's push roots and
  launch rules overlap (§11.1 composition rule); not refused — it is a legitimate setup
  for a trusted build peer.
- Audit (D26): `{event: "launch", argv, cwd, env: [names], pid, mechanism, show,
  window?, error?}`, `{event: "stop", pid, image, graceful|killed|gone, error?}` on both
  ends; refusals too.

### 11.4 Release placement

**D35 — Where push/launch go in the release order.** Agreed order: 0.1.3 (D19+D20, D24,
update robustness) → 0.1.4 (D22+D23) → 0.1.5 (D21 + env filter) → 0.1.6 (D25+D26) → full
red-team re-run → reputation track.
- (a) 0.1.7, right after 0.1.6 and **before** the full red-team re-run, which then also
  covers S15–S17 (new rows in §6.3: path escape, junction in destination, oversized push,
  running-exe replace, launch of enishi itself, consent via a launched process, stop of a
  foreign/reused pid). Every dependency exists by then: D21 rules (launch allowlist) and
  env filter, D25 caps (push size/sessions), D26 audit chain. No hardening step moves;
  the re-run moves by one release. *Recommended.*
- (b) After the red-team re-run (0.2 track): zero effect on the hardening timeline, but
  needs a second, scoped red-team pass for S15–S17 and keeps callers on the `exec`
  helpers longer.
- (c) Earlier (e.g. with 0.1.4 or 0.1.5): faster for callers, but ships new surfaces into
  a release that is supposed to *reduce* surface, and launch would ship with `true`/
  `false` only (no rules) — conflicts with "harden first". Not recommended.
- Until then callers keep using `exec` (tar pipe + WMI); nothing in this proposal is
  needed for the hardening releases. Design-only prerequisites that cost nothing now:
  `SessionKind`/`CtlRequest` variants are appended (indexes after `Resume` / `UpdateStatus`),
  `Grant` gains `push`/`launch` keys (an older enishi refuses a config that sets them, as
  with `update` in 0.1.1 — only relevant for a rollback across that release, whose old
  config has no such keys), and `trust.rs` needs the wider-than comparisons for both.

### 11.5 A caller after adoption

The build–run loop helper shrinks to argument building and JSON parsing; no PowerShell,
WMI, tar or text scraping:

```
# once, on the device that runs the apps (one consent prompt):
enishi grant builder --push-root D:/builds --launch      # or launch rules under D:/builds

# every iteration, on the build device:
enishi -d pc stop --tag app --timeout 3s                  # graceful close, exact process
enishi -d pc push out/app/. --to D:/builds/app --json     # running exe renamed aside if still locked
enishi -d pc launch --tag app --show noactivate --cwd D:/builds/app --json \
    -- D:/builds/app/App.exe --dev
# → {"id":"…","pid":4242,"started_at":"…","window":"0x000A0B2C","session":1,"mechanism":"parent:explorer"}
```

Exit codes follow §3.3 (`255` offline, `254` not granted, `126` cannot execute / no
graphical session / elevation required, `2` peer too old).

### 11.6 Not proposed now

`pull` (the reverse copy — it reads files, i.e. exfiltration, so it would get its own
grant and roots), `--mirror`/delete, rsync-style delta transfers, resumable pushes,
capturing a launched app's output, launching in another user's session or before logon
(needs the v0.3 pre-logon service), and window automation (a service on top, not core).
