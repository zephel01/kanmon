<div align="center">

# kanmon

**A per-process network monitor for macOS and Linux that you can teach new attack patterns yourself**

[![CI](https://github.com/zephel01/kanmon/actions/workflows/ci.yml/badge.svg)](https://github.com/zephel01/kanmon/actions/workflows/ci.yml)
[![Version](https://img.shields.io/badge/version-0.5.14-blue)](CHANGELOG.md)
[![License](https://img.shields.io/badge/license-Apache--2.0-green)](LICENSE)
![Platform](https://img.shields.io/badge/platform-macOS%20%7C%20Linux-lightgrey)
![Rust](https://img.shields.io/badge/rust-1.88%2B-orange)

[日本語](README.md) | English

</div>

---

*Kanmon* (関門) is Japanese for a checkpoint gate, the place where travelers were inspected before passing through. kanmon is not a replacement for EDR or antivirus; it watches the **network chokepoint** those tools tend to cover thinly.

kanmon inspects every connection entering or leaving your machine and records two things:
- **which executable** made it: code signature, owning package, SHA-256, parent chain
- **where** it went

It then alerts you on suspicious traffic and **explains why** it flagged it. Detection rules are plain YAML, so you can respond to new techniques **without rebuilding**.

<p align="center">
  <img src="docs/images/menubar.png" width="400" alt="Kanmon.app menu: status, learning period, 24-hour counts by level, recent alerts">
  <br><sub>The macOS menu bar app (Kanmon.app; UI in Japanese). Click an alert to see the full explanation</sub>
</p>

> [!NOTE]
> The current release (v0.5) **observes and alerts only** for network traffic; it does not block connections yet. Package downloads are the exception: with kanmon guard, npm and pip installs (and uv, experimental) can be stopped before they happen.
> Documentation beyond this page is currently in Japanese.

## Features
- 🔍 **Per-process attribution**: each connection is recorded with its executable, signature (Apple / Developer ID / ad-hoc / unsigned), owning package, SHA-256 and parent chain
- 🧩 **Rules as YAML**: write a rule, back-test it on past logs with `kanmonctl replay`, then drop it in place. The daemon hot-reloads it within 5 seconds
- 💬 **Alerts that explain themselves**: reasons, points, process and destination in full. Warnings and above stay on screen until you dismiss them. They can also go out via ntfy or webhooks (generic JSON, Slack, Discord)
- 🪤 **Persistence watch**: flags new or changed Claude Code hooks, VS Code folder-open tasks, `.pth` files, Git hooks, launch agents and similar dev-tool persistence (read-only)
- 📈 **Deviation from each process's usual pattern**: kanmon learns, per process, the destinations, hours, child processes and upload volume it usually has, and scores a process only when its pattern has been stable and it suddenly does something different. Browsers and other processes that visit new places every day are left out, so this is far quieter than flagging every first-seen destination
- 🛰️ **Destination network type**: kanmon looks up the destination's AS locally and tells cloud, CDN and residential networks apart. It scores non-browser processes connecting straight to residential IPs (such as hijacked home PCs used as proxies), connecting to bare IPs without a name lookup, or reaching an AS they have never used. The country is recorded but not used for scoring. The data is fetched weekly from [kanmon-data](https://github.com/zephel01/kanmon-data) (source: iptoasn.com)
- ☠️ **Known malicious packages**: kanmon fetches the OpenSSF Malicious Packages list (npm, PyPI, RubyGems, Go, crates.io and Packagist) daily from kanmon-data, checks its signature and keeps it locally. `kanmonctl inspect` marks a listed version critical without fetching or downloading it, and `kanmonctl mal check` checks names only. Package names are never sent anywhere
- 🚧 **Stop it before install (kanmon guard)**: point npm, pnpm, yarn, pip, uv (experimental), bundler and gem at a local registry proxy (127.0.0.1 only) and it stops known-malicious packages and freshly published versions (3 days by default) before they are installed. It also stops anything it cannot verify. It does not open TLS and installs no custom certificate or system extension. Decisions are made locally and record who asked (for example npm run by Claude Code or Codex). Connecting to the registry directly, bypassing the guard, is reported. Versions it let through are recorded, and you are alerted if one is later added to the malicious-package list (including fetches that leave no lockfile, such as `npx` and `uvx`)
- 🧠 **Local LLM model checks**: when new models appear in the Hugging Face cache, Ollama or LM Studio, kanmon has [hf-model-audit](https://github.com/zephel01/hf-model-audit) scan them as the file's owner and reports hidden executables at the end of the file or instructions planted in the chat template. While a dangerous model is present, network activity under model runtimes and AI agents scores higher
- 🔬 **Package update inspection**: `kanmonctl inspect pypi:name==version` diffs a release against the previous one and looks for what stealers tend to add (`.pth` startup hooks, install scripts, environment harvesting, credential paths, hidden URLs, blockchain RPC endpoints, …). Nothing is executed or unpacked to disk
- 🧪 **Try before you install (kanmonctl try)**: runs an npm, pip or uv install once inside a network-less container (OrbStack, Docker or Podman), records outbound connection attempts, reads of credential locations (seeded with fake decoys), network tools and install scripts, and reports danger / review / OK. If it is OK, install for real with the same lockfile
- 🔒 **Lockfile checks**: watches package-lock, pnpm-lock, yarn.lock, uv.lock, poetry.lock, requirements.txt, Gemfile.lock, go.sum, Cargo.lock and composer.lock in your work folders and checks the pinned versions against the known-malicious package list. The list is refreshed daily, so you are also told when a version that looked fine at install time is later found to be malicious. Git sources, other hosts and leftover guard URLs are flagged too. Read-only, and nothing leaves the machine
- 📦 **Upload volume**: judges how much was sent together with the files the process has open (`.env`, `.git` objects, GGUF, …) and the destination, so a model upload is told apart from exfiltration
- 📡 **Beacon detection**: statistical periodicity scoring catches C2 check-ins, including ones relayed through legitimate cloud services
- 🛡️ **Threat intel**: matches against Feodo Tracker, Spamhaus DROP and your own blocklists
- 🖥️ **Menu bar app (macOS)**: a shield icon whose color shows the state (green = OK, yellow = notice, red = alert, gray = daemon down). Click the counts to open a per-level list you can filter by rule. Alerts open in a detail window with the full text
- 🌐 **History in the browser**: `kanmonctl web` (or "ブラウザ" in the macOS menu) shows the alert history (filter by period, level, rule or text, with daily counts), each process's destinations, and the process "connections" tree (which parent started it and where it connected). It listens on 127.0.0.1 of this machine only and is read-only
- 🔒 **Hardened**: refuses rule files that are not owned by root, passes notification text as arguments so it cannot be injected, and supports an external dead-man heartbeat

## Quick start
Requires Rust 1.88 or later. On Linux you also need the libpcap headers (Ubuntu: `sudo apt install libpcap-dev`).

```bash
git clone https://github.com/zephel01/kanmon.git && cd kanmon
cargo build --release
sudo packaging/install-macos.sh     # macOS (launchd)
sudo packaging/install-linux.sh     # Linux (systemd)
```
To update, run `git pull`, `cargo build --release` and the install script again. The install script stops if the built binaries' version does not match the repository's, so a stale build is never installed.

Updates never overwrite your config. Since v0.5.6 the default log rotation is daily, keeping 14 days and gzipping each previous day, but installs from v0.5.5 or earlier still have `rotate = "size"` in their config. To switch, run `sudo kanmonctl logs keep --daily --events 14` (it changes only those values, keeps the old config as `kanmon.toml.bak-<time>` and restarts kanmond; v0.5.23). Check retention with `sudo kanmonctl logs status` and change it with e.g. `sudo kanmonctl logs keep --events 30 --log 30 --db 120`.

Linux packages (.deb / .rpm) from the [releases](https://github.com/zephel01/kanmon/releases). They do not start the service automatically; review the config first, then enable it:
```bash
sudo apt install ./kanmon_0.5.14-1_amd64.deb        # Debian 12, Ubuntu 22.04 and later
sudo dnf install ./kanmon-0.5.14-1.x86_64.rpm       # Fedora, RHEL 9 family
sudo systemctl enable --now kanmond
```
Files: `/usr/sbin/kanmond`, `/usr/bin/kanmonctl`, config and rules in `/etc/kanmon` (your edits survive updates).

Menu bar app (macOS 13+, no sudo, starts at login):
```bash
macos/build-app.sh && macos/install-app.sh
```

To review alerts:
```bash
sudo kanmonctl alerts --file /Library/Logs/kanmon/events.jsonl   # macOS
sudo kanmonctl alerts                                            # Linux
```

For the first 7 days kanmon runs in **learning mode**: it builds a baseline of normal traffic and only notifies on `warn` and above.

## How it works
```mermaid
flowchart LR
  subgraph ext["External data (https only)"]
    TI["Threat intel<br/>Feodo, Spamhaus DROP<br/>daily"]
    AS["AS data<br/>kanmon-data release<br/>weekly, SHA-256 checked"]
    MP["Malicious package list<br/>kanmon-data release<br/>daily, signature checked"]
  end
  subgraph collect["Collection (kanmond, read-only)"]
    S["Socket snapshot<br/>Linux: /proc/net<br/>macOS: lsof"]
    P["Process identity<br/>signature, package<br/>SHA-256, parents"]
    C["Destination names<br/>DNS answers, TLS SNI<br/>(libpcap)"]
    V["Upload volume and open files<br/>Linux: sock_diag<br/>macOS: nettop"]
    W["Persistence scan<br/>hooks, folderOpen, .pth<br/>Git hooks, autostart"]
    G["DNS tampering<br/>hosts, resolvers<br/>DoH + certificate check"]
  end
  subgraph judge["Judgement (kanmon-core)"]
    F["Facts<br/>threat intel, AS and network type<br/>DGA, beacon, first-seen"]
    B[("SQLite<br/>baselines<br/>usual pattern")]
    D["Detections<br/>detections/*.yaml"]
    R["Allow / deny rules<br/>rules.json"]
  end
  S --> P --> F
  C --> F
  V --> F
  W --> F
  G --> F
  TI --> F
  AS --> F
  F <--> B
  F --> D --> O["Score → level"]
  R --> O
  O --> N["Alerts<br/>dialog / D-Bus / ntfy<br/>webhook (JSON, Slack, Discord)"]
  O --> L["Storage<br/>JSONL (ECS, daily gzip) / SQLite"]
  O --> M["Status socket<br/>menu bar / kanmonctl status"]
  L -. "kanmonctl replay" .-> D
  subgraph tool["Local checks (kanmonctl, no sudo)"]
    IN["inspect<br/>package update diff"]
    MC["mal check<br/>known malicious packages"]
    LC["lock check<br/>lockfiles"]
    TR["try<br/>try an install in a container"]
    WB["web<br/>history, process tree<br/>127.0.0.1 only"]
  end
  MP --> MS[("List<br/>stored locally<br/>6 ecosystems")]
  MS --> IN
  MS --> MC
  MS --> LC
  LF[("Lockfiles in<br/>work folders<br/>10 formats")] -. "read only, re-checked on list updates" .-> F
  MS --> F
  PM["npm, pip, uv"] --> GD["kanmon guard<br/>registry proxy<br/>127.0.0.1 only, own user"]
  MS --> GD
  GD -- "decision and source port" --> F
  TR -- "fetch locally, no scripts run" --> PM
  TR --> CT["Container<br/>no network, decoys<br/>recorded with strace"]
  MD[("Model folders<br/>HF, Ollama, LM Studio")] -. "names and sizes only" .-> F
  F -- "as the file owner" --> HA["hf-model-audit<br/>(separate tool)"]
  D --> IN
  M --> WB
```
- kanmond fetches external data over https and checks signatures or SHA-256 before using it. Package names and connection records are never sent anywhere
- `kanmonctl inspect` runs separately from kanmond and checks the diff it downloads from PyPI or npm with the same rule format (`70-inspect.yaml`). A version on the known-malicious list is marked critical without fetching or downloading it
- `kanmonctl web` reads history from the status socket and shows it in your browser (read-only)
- kanmon guard runs as a separate process under its own unprivileged user. It sends each decision to kanmond, which finds the requesting process and its parents from the source port
- `kanmonctl try` fetches packages locally (through the guard if you set it up) and runs only the install scripts inside a network-less container, recording what they do. It refuses to run without a container runtime
- The malicious list covers six ecosystems: npm, PyPI, RubyGems, Go, crates.io and Packagist. Lines for unknown ecosystems are skipped, so older kanmon versions keep working as the list grows

## Example rule
```yaml
detections:
  - id: X1
    name: pkg_install_script_network
    points: 25
    description: Shell or downloader under a package manager reaches the internet
    kinds: [connect]
    when:
      all:
        - { field: network.scope, op: eq, value: internet }
        - { field: process.parent_chain, op: in, value: [npm, pip, pip3, uv, cargo] }
        - { field: process.name, op: in, value: [sh, bash, curl, wget] }
```
137 rules ship by default: general techniques (S1–S18), developer-targeted ones (D1–D12: remote-access tools, tunnels, exposed dev servers, network activity during package installs, exfiltration-friendly services, AI CLIs talking to unofficial endpoints, blockchain RPC endpoints, and more), DNS tampering (N1–N6: hosts file edits, resolver changes, DoH cross-check, and more), upload volume (V1–V9), persistence (P1–P7, PW), persistence-then-send correlation (C1, C2), deviation from the usual pattern (A1–A5), destination network type (R1, R2), package update inspection (I1–I26, IC1–IC6), kanmon guard (G1–G6, G1r, G1t, G1u, G3n), AI agent harnesses (H1–H3), CNAME cloaking (K1), model checks (M1–M5) and lockfile checks (L1–L4). The rule syntax and the full list of fields rules can use are documented in [docs/detections.md](docs/detections.md) (Japanese).

## Check Python startup hooks (.pth)
As the November 2026 agent-framework compromise on PyPI showed, a single line in a `.pth` file runs code every time Python starts. List the ones on your machine (read-only):
```bash
kanmonctl scan --root ~/works --kind pth_exec
```
If `[読み込み: …]` (the module it imports) shows a name you don't recognize, check which package installed that `.pth` (`pip show -f <name>`). `_virtualenv`, `_distutils_hack` and `__editable__` are common and expected.

## Inspect a package update before installing it
```bash
# Rules live in "/Library/Application Support/kanmon/etc/detections" on macOS and /etc/kanmon/detections on Linux
kanmonctl inspect pypi:agent-framework==1.26.2 --detections /etc/kanmon/detections
kanmonctl inspect npm:keyv@6.0.0 --detections /etc/kanmon/detections
kanmonctl inspect --file ./pkg-1.1.whl --base-file ./pkg-1.0.whl --detections …   # local files, no network

# Check against the known-malicious list (OpenSSF Malicious Packages) only, no network
kanmonctl mal check npm:name@version pypi:name==version   # exit 0 = not listed, 3 = listed
kanmonctl mal check gem:name@version go:module@vX.Y.Z cargo:name@version composer:vendor/name@version
kanmonctl mal status                                       # count, build time, signature check
```
It downloads the given version and the previous one from the registry (PyPI or npm), verifies their hashes, and reads only what was added. Exit code is 2 for warn and 3 for critical, so it can gate CI or an update. kanmond fetches the list daily and checks its signature before storing it ([docs/mal-data.md](docs/mal-data.md), Japanese). A single trait scores low; combinations such as "runs automatically + sends somewhere" score high. Details (Japanese): [docs/inspect.md](docs/inspect.md).

## Stop npm, pip and uv installs before they happen (kanmon guard)
```bash
kanmonctl guard setup            # point your ~/.npmrc and pip.conf at the guard (127.0.0.1:18873); no sudo
kanmonctl guard status           # running?, list size, your settings
sudo kanmonctl guard pause 15m   # temporary pass-through when you are in a hurry (max 60 min; the malicious list and hashes still apply)
kanmonctl guard remove           # restore the previous values
```
The guard removes blocked versions from package metadata and moves `latest` to the newest remaining version. Even when a lockfile pins a version, it judges the tarball or file again before handing it over and checks it against the hash the registry recorded. Lockfiles keep `registry.npmjs.org` as the source. Blocks (G3, G3m; blocks caused only by the registry being unreachable get the lighter G3n), malicious versions removed from metadata (G5) and pass-through (G4) show up in alerts and history. With `[guard] enabled = true` in kanmond's settings, connecting to the registry directly (G1) and changes to the configured registry (G2) are reported too. uv can be covered with `kanmonctl guard setup --uv` (v0.5.15, experimental; uses uv's proxy-index so that uv.lock keeps the original URLs; verified with uv 0.14). pnpm (via `~/.npmrc`) and yarn 2+ (`kanmonctl guard setup --yarn`) go through the guard down to the tarball; bun and yarn 1 only fetch package metadata through it (v0.5.18). bundler and gem can be covered with `kanmonctl guard setup --bundler` (v0.5.19; Gemfile.lock keeps rubygems.org). In GitHub Actions, put `uses: zephel01/kanmon/action/guard@<SHA>` before your install steps to get the same blocking inside the job; blocks are listed in the job summary (v0.5.20, Linux runners). Details (Japanese): [docs/guard.md](docs/guard.md).

## Watch AI agent harnesses (Claude Code, Codex, Grok, ...)
See where Claude Code, Codex, Grok Build, Gemini CLI and derivatives (opencode, claude-code-router, ...) connect and how much they send, grouped by destination type (model, login, update, telemetry, sync, storage) (v0.5.22). Uploads to cloud storage alert (H1), sending 5 MB or more in 10 minutes to non-model destinations alerts (H3), and telemetry connections are recorded only (H2).
```bash
sudo kanmonctl agents                                       # last 7 days, per harness and destination type
sudo kanmonctl agents --since 2026-12-31T16:00:00+09:00     # compare after turning telemetry off
```
Only destination names and volumes are visible; contents and URL paths are not. With `--apps`, AI desktop apps themselves are counted and CNAME targets are shown; a first-party name that CNAMEs to a third-party tracking or fraud-detection service (CNAME cloaking) alerts as K1 (v0.5.24). Details (Japanese): [docs/agents.md](docs/agents.md).

## Check local LLM models
```bash
pipx install git+https://github.com/zephel01/hf-model-audit   # the checks themselves come from hf-model-audit (install it separately)
sudo kanmonctl model list                     # models kanmond has checked and their verdicts
kanmonctl model check bartowski/Qwen3-8B-GGUF # check a Hugging Face repository before downloading
```
kanmond only looks at names, sizes and timestamps in the model folders and never reads the models itself. Once a new model has finished writing, it runs hf-model-audit as the file's owner and reports CRITICAL as M1 and WARN as M2. Details (Japanese): [docs/model.md](docs/model.md).

## Try before you install
```bash
kanmonctl try npm install left-pad            # try it in a network-less container (needs OrbStack, Docker or Podman)
kanmonctl try uv sync                         # try the uv.lock in the current folder
kanmonctl try --then-install npm ci           # if OK, confirm and install for real
```
Packages are fetched on the host without running any scripts; only the install runs inside the container. Outbound connections, reading the decoy credentials, launching curl and the like, or writing shell startup files mean danger; an install script that ran means review. Details (Japanese): [docs/try.md](docs/try.md).

## Check lockfiles
```bash
kanmonctl lock check ~/works          # check lockfiles under a folder against the malicious list (no sudo)
sudo kanmonctl lock list              # lockfiles kanmond has checked and the results
```
kanmond walks `[lock] roots` (or `[persistence] roots` when empty) up to depth 6 and re-checks a lockfile when it changes and whenever the malicious list is updated. A pinned malicious version is reported as L1 (critical); git sources and other hosts as L2. It never descends into `node_modules`, `.git`, virtual environments or `vendor`. Supported: package-lock, pnpm-lock, yarn.lock, uv.lock, poetry.lock, requirements, Gemfile.lock, go.sum, Cargo.lock and composer.lock. Details (Japanese): [docs/lockfile.md](docs/lockfile.md).

## View history in the browser
```bash
kanmonctl web            # opens your browser; Ctrl-C to stop (no sudo needed)
kanmonctl web --no-open  # print the URL only
```
On macOS you can also use "ブラウザ" in the menu bar app (it stops by itself after 30 idle minutes). There are three views:
- History: the alert list with daily counts. Click a row for the reasons, process, parents, destination (AS, country, network type) and the raw JSON
- Process: everything one executable connected to, most frequent first
- Connections: the parent/child process tree with each process's connections, listeners and accepted connections hung under it. A parent row shows the most severe alert level found below it

It listens on 127.0.0.1 of this machine only and needs a token created at each start (the Host header is checked too). Nothing is loaded from external sites. Data comes from kanmond's status socket, so only users the socket allows (root and the logged-in user) can see it. kanmon records only processes that used the network, so others appear only by name as ancestors.

## Share logs (articles, issues)
On macOS, the menu bar's "書き出す…" (Export…) writes out events with IP addresses, host names, user names, home paths and command arguments masked. Pick the period, level and how to treat domains, check the preview, then copy the Markdown summary table or save the masked log. Masking happens inside kanmond, so the app never receives the raw values.

From the command line (Linux too):
```bash
sudo kanmonctl export --summary                  # summary table (Markdown); no IPs, domains or paths
sudo kanmonctl export --hours 24 > shared.jsonl  # masked log; add --domains mask to hide domains entirely
```
Equal values get equal tokens (`IP-1`, `host-1`, `USER-1`, …). Loopback and documentation addresses are kept. Only well-known shapes are masked, so file names that contain a project name, for example, stay as they are. Review the output before sharing it.

## Roadmap
- [x] **v0.1** Monitoring, detection and alerts on both OSes; YAML rules, replay, beacon scoring, threat intel
- [x] macOS menu bar app (Kanmon.app) and status socket
- [ ] Linux blocking (eBPF + NFQUEUE, pinned deny maps, fail-open/closed)
- [ ] macOS blocking (Network Extension, dynamic code-signature checks)
- [x] Domain names for destinations (passive DNS/SNI observation) and DNS tampering detection (hosts file, resolver settings, DoH cross-check)
- [x] Exfiltration volume detection (V rules), destination AS and network type
- [x] Browser history viewer (history, process tree)
- [x] Local check against known malicious packages (OpenSSF)
- [x] kanmon guard: a local registry proxy (npm, pip) that stops malicious or freshly published versions before install
- [x] Local LLM model checks (scan new GGUF files and templates with hf-model-audit and link them to network activity)
- [x] Lockfile checks (package-lock, pnpm-lock, yarn.lock, uv.lock, poetry.lock, requirements; re-checked when the list updates)
- [x] Try before you install (`kanmonctl try`: run an install in a network-less container; npm, pip, uv)
- [x] Malicious list and lockfile checks for RubyGems, Go, crates.io and Packagist (v0.5.14)
- [x] uv support in kanmon guard (v0.5.15, experimental: `guard setup --uv`)
- [x] Record versions the guard let through and re-check them when the malicious-package list updates (v0.5.16, G6)
- [x] pnpm and yarn 2+ tarballs go through the guard too (v0.5.18, `guard setup --yarn`)
- [x] kanmon guard for RubyGems and bundler (v0.5.19, `guard setup --bundler`)
- [x] kanmon guard in CI (GitHub Actions) (v0.5.20, `action/guard` and `action/guard-report`)
- [x] Watch AI agent harness traffic by destination type (v0.5.22, `kanmonctl agents`, H1–H3)
- [x] Detect CNAME cloaking (v0.5.24, `destination.cname`, K1, `kanmonctl agents --apps`)
- [ ] Check AI agent harness settings (telemetry, denying secret files, launching from home)
- [ ] AI agent skills and MCP servers: inventory, re-scan on every update (via agent-files-audit), detection of MCP server connections and child processes
- [ ] Editor extensions (VS Code, Cursor, Open VSX): check installed extensions against the public removal and malicious lists
- [ ] Web server rules (PHP, WordPress): shells spawned by web server processes, unusual destinations, new .php files in the document root
- [ ] Browser extensions: check installed extensions against reported malicious IDs
- [ ] The NuGet list, guards for crates.io, Go and Composer, container images
- [ ] Newly-registered-domain feeds, syslog / SIEM integration

The order is based on how many malicious items have been found, whether installing alone runs code, and how many people use the tool. Version numbers are plans and may change.

## Known limitations
- **Polling-based**: connections shorter than the poll interval (500 ms by default) can be missed
- Domain names come from observed DNS responses and TLS SNI, so **some connections stay unnamed** (QUIC, ECH-hidden SNI, names resolved before kanmon started, apps doing their own DNS over HTTPS)
- An attacker with root can disable kanmon. Configure `heartbeat_url` so an outside service notices when it stops
- Traffic in other network namespaces (containers) is not covered
- kanmon guard does not open TLS, so it cannot stop tools that ignore the configured registry or fetches from a registry named directly (with `[guard] enabled = true`, direct connections are reported as G1)
- A package appears on the known-malicious list only after it is reported. For freshly published packages, the guard's waiting period (3 days by default) and `kanmonctl try` fill the gap

## Issues and pull requests
- False-positive reports are especially welcome. Attaching a log from `kanmonctl export` (IPs and names masked) helps a lot
- Telling us about lockfile formats that are not read yet, or tools you would like covered (where their settings live and in what format), is already a big help. Lockfile parsers are pure functions per format, so one test sample is enough to verify a new one
- Development rules are in [CLAUDE.md](CLAUDE.md) (Japanese): tests must only target RFC 5737 documentation addresses, localhost or hosts you own; rule changes need replay samples. Attack code is not accepted
- Report vulnerabilities privately as described in [SECURITY.md](SECURITY.md)

## License
[Apache License 2.0](LICENSE)
