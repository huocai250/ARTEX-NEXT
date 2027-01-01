<div align="center">

# ARTEX-NEXT

**AI-driven authorized security testing and intranet security assessment platform**

Multi-provider · Multi-gateway · Multi-model · Cross-platform (Windows / Linux / macOS / Docker / Termux)

<p>
  <img src="https://img.shields.io/badge/Release-v1.3.0-brightgreen?style=flat-square" alt="Release" />
  <img src="https://github.com/huocai250/ARTEX-NEXT/actions/workflows/ci.yml/badge.svg" alt="CI" />
  <img src="https://img.shields.io/badge/Go-1.26-00ADD8?style=flat-square&logo=go&logoColor=white" alt="Go" />
  <img src="https://img.shields.io/badge/Next.js-16-000000?style=flat-square&logo=next.js&logoColor=white" alt="Next.js" />
  <img src="https://img.shields.io/badge/PostgreSQL-16-4169E1?style=flat-square&logo=postgresql&logoColor=white" alt="PostgreSQL" />
  <img src="https://img.shields.io/badge/Docker-ready-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker" />
  <img src="https://img.shields.io/badge/License-AGPL--3.0-blue?style=flat-square" alt="License" />
</p>

Author: **火柴 (huocai250)** · Current release **v1.3.0** (2027-01-01)

[中文 README](README.md) · [Changelog](CHANGELOG.md) · [Deployment](deploy/DEPLOY.md)

</div>

---

## Table of Contents

- [What Is This](#what-is-this)
- [Release Status](#release-status)
- [Feature Overview](#feature-overview)
- [Quick Start](#quick-start)
- [First Use](#first-use)
- [LLM Configuration and Two-Way Sync](#llm-configuration-and-two-way-sync)
- [Creating Tasks, the Three AIs, and the Automatic Main Chain](#creating-tasks-the-three-ais-and-the-automatic-main-chain)
- [Execution Modes and Budgets](#execution-modes-and-budgets)
- [FOFA Bulk Import and Knowledge/PoC Corpus](#fofa-bulk-import-and-knowledgepoc-corpus)
- [Remote Workbench, MianSha, and Starlink](#remote-workbench-miansha-and-starlink)
- [Execution Model (No Approval Gating)](#execution-model-no-approval-gating)
- [Tool System and Tool Paths](#tool-system-and-tool-paths)
- [Web Search Sources](#web-search-sources)
- [Annual Summary](#annual-summary)
- [Data and Database](#data-and-database)
- [Configuration Reference (Common .env Settings)](#configuration-reference-common-env-settings)
- [FAQ](#faq)
- [Development and CI](#development-and-ci)
- [Safety Boundaries](#safety-boundaries)
- [Tech Stack and Architecture](#tech-stack-and-architecture)
- [Reference Projects](#reference-projects)
- [License](#license)

---

## What Is This

ARTEX-NEXT merges the strengths of four projects into one platform: ARTEX as the baseline, the three-AI system from ARTEX-Pro, intranet assessment from the intranet edition, and proxy/interception from wpsec — upgraded into a multi-model, fully auditable autonomous security assessment system. v1.3.0 adds the automatic main-chain loop, execution modes with three budget tiers, FOFA bulk import, a knowledge/PoC corpus, a remote workbench, the MianSha endpoint console, Starlink coordination, and a runtime environment settings center.

In one line: **the AI thinks and acts, the system records, and the human sets targets and authorization.**

Create a task under "Tasks", fill in the target, and the system automatically dispatches it to the three AIs (attack surface → advisor → follow-up) plus intranet topology analysis, while the automatic main chain advances it in the background over multiple rounds — nothing needs to be filled in manually in the AI Control Center. The backend is a single Go binary (the frontend is statically exported and embedded), data lives in PostgreSQL, and it runs on Windows / Linux / macOS / Docker / Termux. The UI supports Chinese/English switching (i18n).

> **Prerequisite**: use it only against targets you own or are explicitly authorized to test. Tasks and tools execute directly by design; confirming that a target is in scope is the operator's responsibility when creating the task. Scope is stored as task scope information for discovery, context, and reporting.

## Release Status

| Item | Status |
|---|---|
| Latest release | **v1.3.0** (2027-01-01, see [Releases](https://github.com/huocai250/ARTEX-NEXT/releases) and [CHANGELOG](CHANGELOG.md)) |
| v1.3.0 contents | Optimization list 1-24, automatic main-chain loop and task control plane, execution modes with three budget tiers, FOFA bulk import, knowledge/PoC corpus, remote workbench and MianSha endpoints, Starlink coordination, runtime environment settings center, i18n, stability/test hardening, Termux build fix |
| main branch | In sync with v1.3.0. Clone main to build the latest code yourself |
| Local build version | Showing `next-local` is normal: official version numbers are only produced when a `v*` tag is pushed to publish a Release; pushing code does not change the version number |

## Feature Overview

The sidebar has three groups: "Features" (13 items), "ARTEX-NEXT" (15 pages), and "System" (15 items).

### Features

| Page | Description |
|---|---|
| Dashboard | Overview and annual summary entry |
| Chat | Chat with agents |
| Tasks | Main entry for creating tasks: title and target are enough; scope is derived from the target |
| Task Board | Kanban view of task states |
| Schedules | Scheduled/recurring tasks and template re-runs |
| Findings | Findings list, retest loop, report export (md/html/pdf, streamed findings export) |
| Traffic | Recorded request/response traffic |
| Repeater | Edit and replay captured requests |
| Tool Execution | Run tools manually and inspect receipts |
| LLM Records | Recorded LLM calls |
| Assets | Asset nodes and asset change monitoring |
| Asset Sync | Asset synchronization |
| Workspace | Task files and workspace management |

### ARTEX-NEXT

| Page | Description |
|---|---|
| AI Control Center | Dispatch status, three-AI health and quotas, subsystem switches, current model and task queue |
| Attack Surface | Full-asset analysis, risk ranking, asset write-back; every conclusion must anchor to evidence |
| Advisor | Planning, risk judgment, tool/scheduling advice; advice only, the pipeline executes |
| Follow-up | Follow-up verification tasks generated from findings; anti-loop, depth-capped |
| Starlink | Real Coordinator execution callbacks shown by round and causal edge |
| Execution & Budget | Three budget tiers (Saver/Balanced/Max) with real reservation/settlement, usage and cost |
| Automatic Main Chain | Closed-loop console: plan → run tools → feed back real receipts → re-plan, with pause/resume/emergency stop |
| Knowledge & PoC Corpus | Corpus inventory (text only, PoCs are not executed); includes a public corpus pack |
| FOFA Bulk Import | FOFA search, de-duplication, and bulk task creation with real backend results |
| Remote Workbench | Remote session management (authorized hosts only) |
| MianSha Console | Managed endpoint agents (`cmd/miansha`) registration and console |
| Intranet Topology | Asset modeling, topology graph, domain detection, privilege risk, attack paths, credential exposure audit |
| LLM Management Center | Provider / Gateway / Model / Agent assignment, two-way synced with Model Access |
| Tool System | Health, risk levels, and execution audit for the 30 built-in tools (all with in-process adapters, optional external-binary override) |
| Task Detail (NEXT) | Real NEXT task state, background loop rounds, tool audit; resume after pause |

### System

| Page | Description |
|---|---|
| Model Access | Where API keys are entered and the active model is chosen (the only place keys are stored) |
| Agent | Agent configuration |
| MCP | MCP services (including browser; see the Termux limitation below) |
| Skill / Skill Market | Skill management, market catalog, one-click install |
| Tool Configuration | Tool paths and related settings |
| Notifications | WeCom/DingTalk/Telegram broadcast |
| Intercept Rules / Asset Intercept / Approvals | Interception and approval records |
| Sandbox | Sandbox containers |
| Proxy & Egress | Proxy and egress configuration |
| Logs | System logs (structured slog, redacted) |
| System Settings | System-level configuration |
| Runtime Environment | View/override/reset every registered environment variable; hot vs restart-required clearly marked |

## Quick Start


Common prerequisite: a PostgreSQL database (Docker deployment brings one automatically; local deployment needs your own, or start one with Docker). Default access address: `http://127.0.0.1:8787` (change the port with `ARTEX_PORT`).

### Windows One-Click Install

Prerequisites: Go, Node.js, and PostgreSQL installed (local build) or Docker Desktop (Docker).

```powershell
git clone https://github.com/huocai250/ARTEX-NEXT.git
cd ARTEX-NEXT
powershell -ExecutionPolicy Bypass -File deploy\install.ps1
```

The script first asks you to choose a method and fill in the details, then installs:

1. **Docker deployment**: checks Docker, asks for the PostgreSQL password (press Enter to generate a random one), the LLM key (may be left blank and filled in later in the UI), and the port, then automatically builds the images, starts the services, waits for health checks to pass, and reports the access address.
2. **Local build**: choose an existing PostgreSQL (enter host/port/user/password/database) or start PostgreSQL via Docker; it automatically writes `config.json` and `.env`, builds the frontend, compiles `artex-next.exe` in the repository root, and starts it.

After installation, for daily use just **double-click `artex-next.exe` in the root directory**: it automatically reads the `.env` / `config.json` next to it, connects to the database, and opens your browser at `http://localhost:8787`. If the database is not configured correctly or the port is taken, the window stays open and prints the reason and the fix (in Chinese) instead of flashing closed. Add the `-no-open` flag to prevent the browser from opening automatically.

To start on boot: run `deploy\windows\install-service.ps1 install` as administrator to register a Windows service.

To update: `git pull`, then re-run the install script to rebuild the exe.

> No need to set GOPROXY manually: the install/build scripts detect it automatically, trying the official `proxy.golang.org` first and falling back to `goproxy.cn` and then `goproxy.io`, picking the first mirror that works. If you have set `GOPROXY` yourself, it is not overwritten.

### Docker Deployment

Prerequisites: Docker + Docker Compose.

```bash
git clone https://github.com/huocai250/ARTEX-NEXT.git
cd ARTEX-NEXT
bash install.sh          # choose 1) Docker deployment
```

Or manually:

```bash
cp .env.example .env     # change the database password, etc.
docker compose up -d --build
docker compose ps        # wait until the services are healthy
```

Application images are built locally from this repository's code (the main service embeds the frontend); no upstream application images are pulled — but building/running still pulls third-party base images: `postgres:16-alpine`, `node:22-bookworm-slim`, `golang:1.26-bookworm`, `debian:bookworm-slim`, and `python:3.12-slim-bookworm` (pre-pull these for offline deployment). Open `http://127.0.0.1:8787` in your browser (change the host port with `ARTEX_PORT` in `.env`; default 8787).

There is a single deployment entry point (see [`deploy/DEPLOY.md`](deploy/DEPLOY.md) for details): install with `install.sh` in the repository root (on Windows, `deploy\install.ps1`); a manual Docker setup is equivalent to choosing Docker in the installer. `docker-compose.yml` is the only base Compose file; `docker-compose.dev.yml` / `docker-compose.prod.yml` are just development/production overlays (they must be combined with the base file via `-f` and cannot be brought up on their own; prod binds only to loopback by default, `ARTEX_BIND=127.0.0.1`, and respects `ARTEX_PORT`). The four Dockerfiles divide the work between the main service / Worker / gateway / sandbox — they are not four alternatives to choose from. `deploy/install.sh` is a legacy compatibility entry point (equivalent to the native `deploy/artex-next.sh install`), `build.sh` only builds, and `update.sh` only upgrades — don't confuse them with the install entry point.

```bash
# Production overlay (loopback binding + log rotation; requires Compose ≥ 2.24)
docker compose -f docker-compose.yml -f docker-compose.prod.yml up -d --build
# Development overlay (exposes the PostgreSQL port, frontend hot-reload profile)
docker compose -f docker-compose.yml -f docker-compose.dev.yml up -d --build
```

### Linux / Kali Local Install

Prerequisites: Go, Node.js, and PostgreSQL (on Kali, `apt install postgresql`, then start the service and create the database — see [Data and Database](#data-and-database)).

```bash
git clone https://github.com/huocai250/ARTEX-NEXT.git
cd ARTEX-NEXT
bash install.sh          # choose 2) local build, or 1) Docker
```

Non-interactive usage: `./install.sh --docker --yes`, `./install.sh --local`.

After installation, start with `./start.sh` or run the compiled binary directly. For start-on-boot, use the units under `deploy/systemd/`.

Self-check: `bash deploy/selfcheck.sh` (Windows: `deploy\selfcheck.ps1`), reporting each item in red/green.

### macOS Install

Both Apple Silicon (M series, `uname -m` shows `arm64`) and Intel (`x86_64`) are supported, with identical install steps — the script compiles for your machine's architecture automatically. Two options: local build (recommended, no Docker needed) or Docker Desktop with the [Docker deployment](#docker-deployment).

**1. Install dependencies with Homebrew**

If you don't have Homebrew yet, install it from [brew.sh](https://brew.sh) using the official command. On Apple Silicon, Homebrew lives in `/opt/homebrew`; on Intel, in `/usr/local`. After installing, add `brew` to your PATH as the terminal instructs.

```bash
brew install git go node postgresql@16
brew services start postgresql@16   # start PostgreSQL and enable start-on-boot
```

**2. Create the database user and database**

Homebrew's PostgreSQL superuser is your own macOS username (there is no `postgres` role), and local connections need no password by default:

```bash
psql -h 127.0.0.1 -d postgres
```

```sql
CREATE USER artex WITH PASSWORD 'your-password';
CREATE DATABASE artex OWNER artex;
```

(Run the two statements separately; `CREATE DATABASE` cannot be inside a transaction block.)

**3. Clone and install**

```bash
git clone https://github.com/huocai250/ARTEX-NEXT.git
cd ARTEX-NEXT
bash install.sh          # choose 2) local build, database: existing PostgreSQL, enter the account from the previous step
```

The script automatically writes `config.json` and `.env`, builds the frontend, and compiles the `artex` binary in the repository root (frontend embedded, single file). GOPROXY is likewise auto-detected with mirror fallback — no manual setup needed.

**4. Start**

```bash
./artex
```

On successful startup it opens your browser at `http://localhost:8787` automatically (add `-no-open` to prevent this). You can also double-click `artex` in the root directory in Finder; it runs in a terminal window, and closing the window stops it. If the database is misconfigured or the port is taken, the window stays open and prints the reason (in Chinese) instead of flashing closed.

**If Gatekeeper blocks it**

A binary you compiled yourself has no quarantine flag and generally won't be blocked. A downloaded binary (a Release asset, or a file someone sent you) may prompt "cannot verify the developer" or "damaged" when double-clicked. Handle it one of two ways:

- Right-click (Control-click) the file → "Open" → click "Open" again to confirm; or go to "System Settings → Privacy & Security" and click "Open Anyway" at the bottom.
- Remove the quarantine flag in a terminal: `xattr -dr com.apple.quarantine ./artex`

Do not disable Gatekeeper globally just to run one program.

**Start on boot (launchd)**

The repository ships a ready-made plist: `deploy/macos/com.artex.next.plist`. First replace every `/opt/artex-next` in it with your actual directory (e.g. `/Users/your-username/ARTEX-NEXT`; ProgramArguments should point to `artex` in that directory, and WorkingDirectory and the log path should be updated too), then:

```bash
cp deploy/macos/com.artex.next.plist ~/Library/LaunchAgents/
launchctl load ~/Library/LaunchAgents/com.artex.next.plist
```

It starts automatically after login and is relaunched if it crashes; logs go to the `artex-next.log` configured in the plist. To uninstall:

```bash
launchctl unload ~/Library/LaunchAgents/com.artex.next.plist
rm ~/Library/LaunchAgents/com.artex.next.plist
```

Note that under launchd the program runs in the background and does not open a browser — visit `http://127.0.0.1:8787` yourself. Also make sure PostgreSQL is set to start on boot via `brew services`, otherwise the program cannot connect to the database.

**Updates and self-check**

After `git pull`, re-run `bash install.sh` and choose the local build to rebuild; self-check with `bash deploy/selfcheck.sh`. On macOS, point tool paths at Homebrew locations, e.g. `ARTEX_NEXT_TOOL_PORT_SCAN_PATH=/opt/homebrew/bin/nmap` (Intel: `/usr/local/bin/nmap`).

### Termux (Android)

```bash
pkg install git golang nodejs postgresql
git clone https://github.com/huocai250/ARTEX-NEXT.git
cd ARTEX-NEXT
bash install.sh          # choose 2) local build, database: existing PostgreSQL
```

Notes:

- Termux's PostgreSQL uses the default port **5432**, and the superuser is your current username (`$(whoami)`, e.g. `u0_a460`) — there is no `postgres` role. Create the user and database first:

  ```bash
  psql -h 127.0.0.1 -p 5432 -U $(whoami) -d postgres
  ```
  ```sql
  CREATE USER artex WITH PASSWORD 'your-password';
  CREATE DATABASE artex OWNER artex;
  ```
  (Run the two statements separately; `CREATE DATABASE` cannot be inside a transaction block.)

- The frontend build on Termux automatically switches to `--webpack` (Turbopack does not support android/arm64); seeing webpack logs is normal — no need to edit `package.json` manually. Building on a phone takes a few minutes.
- If local file changes make `git pull` get rejected, run `git stash` first, then `git pull`.

## First Use

1. Open `http://127.0.0.1:8787`, create the admin account, and log in.
2. Go to System → "Model Access", add your LLM configuration (Base URL, API Key, model name), and activate it.
3. (Optional) Pick a budget tier under "Execution & Budget" — "Balanced" by default; choose "Saver" if you want to watch spend.
4. Go to "Tasks", create a task with a title and target (URL / IP / CIDR / domain), and start. Or use "FOFA Bulk Import" to search and create tasks in bulk.
5. Watch dispatch status in the "AI Control Center", loop rounds in "Automatic Main Chain", and per-AI results on the attack surface / advisor / follow-up / intranet pages.

## LLM Configuration and Two-Way Sync


There are two LLM-related pages in the system, and **they share the same data with two-way sync** — you don't need to fill in both:

| Page | Location | What it manages |
|---|---|---|
| Model Access | System group | Enter the API key, Base URL, and model name; select the active configuration. **Keys are stored only here** |
| LLM Management Center | ARTEX-NEXT group | Provider / Gateway / Model / Agent assignment, default model, connection tests |

Sync rules:

- Adding, editing, deleting, or activating a configuration in Model Access is mirrored automatically in the Management Center, using your real configuration names (e.g. `deepseek-llm`, `magpie`). The key is shown as "Key from Model Access"; the Management Center neither copies nor echoes the plaintext key.
- Editing a mirrored Base URL / model, or setting the default model, in the Management Center writes back to Model Access and activates the corresponding configuration.
- The Management Center page refreshes automatically every 15 seconds; when the active configuration changes in Model Access, the default model follows automatically — no manual refresh needed.
- The factory-default DeepSeek configuration only appears if you have actually set the `DEEPSEEK_API_KEY` environment variable; a placeholder left in `.env` (e.g. `sk-your-api-key`) counts as unconfigured and won't produce an unusable default entry.
- Connection tests use the real key, and the result (including latency in milliseconds) is shown next to the button.

Recommended approach: only enter the key and activate it in "Model Access", and leave the rest alone.

## Creating Tasks, the Three AIs, and the Automatic Main Chain


**You don't need to fill in anything in the AI Control Center.** The flow is fully automatic:

1. You create a task under "Tasks", fill in the target, and start it.
2. The system automatically derives scope information (Scope) from the task target (URL / IP / CIDR / domain), precise to the host without widening suffixes, and automatically excludes LLM gateway addresses. Scope is read by tasks, findings, and reports; it is not used to block execution.
3. A NEXT task is created automatically and the pipeline is dispatched: **attack surface → advisor → follow-up**, with internal topology analyzed alongside. When there is no asset data yet, assets synthesized from the derived target are fed to the attack surface first.
4. The "Automatic Dispatch" list in the "AI Control Center" shows each dispatch's status in real time (dispatching / dispatched / failed), its target, and its current stage; it refreshes every 15 seconds.
5. Components such as the MCP browser are pre-initialized at program startup and enabled automatically once a task target is set — no need to hand-fill Scope in `.env`, and the startup log won't flag errors for an unset target.

Constraints for each of the three AIs:

- **Attack surface**: conclusions must be anchored to evidence (assets/findings); unsupported entries are rejected and recorded. When the LLM is unavailable, it degrades to rules, forces confidence to "insufficient", and does not fabricate.
- **Advisor**: produces suggestions only (five kinds: plan / risk / tool / scheduling / hypothesis). Tool risk levels are labeled truthfully per the registry (as risk annotations only; they do not block execution).
- **Follow-up**: generates follow-up tasks from findings, with triple loop prevention (quota, fingerprint deduplication, and a depth limit, default 3). Generated tasks are executed directly by the pipeline without waiting for human confirmation.

The difference between "Tasks" and "Task Details (NEXT Enhanced)": the former is the main entry point for creating tasks and running assessments; the latter is the details/migration/dispatch-status page for NEXT tasks — view status there, don't create tasks there.

## Execution Modes and Budgets

The "Execution & Budget" page manages real budgets: numbers come from backend reservation/settlement, not demo data. Both execution modes run enabled tools automatically; the difference is the budget tier:

| Tier | Max tokens / task | Max output / call | Max cost / task | Fit |
|---|---|---|---|---|
| Saver (`saver`) | 120,000 | 2,048 | 0.20 | Recon first, save tokens; new model calls stop at the cap |
| Balanced (`balanced`, default) | 800,000 | 8,192 | 2.00 | Everyday balance of quality and cost |
| Max (`max`) | Unlimited | Unlimited (model's own cap still applies) | Unlimited | Full send; cost is on you |

- Limits are tunable via `ARTEX_NEXT_BUDGET_{SAVER,BALANCED}_{TOKENS,OUTPUT,COST}` and are hot-reloadable in Runtime Environment settings; changes affect the next budget check of running tasks but never refund settled usage.
- `ARTEX_NEXT_BUDGET_MODE` sets the startup default tier (`saver`/`balanced`/`max`); a tier saved in the UI wins.
- When the budget is exhausted the task stays `paused` with its checkpoint intact; switch tier or raise the cap and click resume to continue without recreating the task.
- The currency label only changes display, never converts historical cost. Illegal model prices (e.g. negative) are rejected and fall back to unpriced so budgets are not polluted.

## FOFA Bulk Import and Knowledge/PoC Corpus

**FOFA Bulk Import**: the page searches FOFA with your configured credentials, de-duplicates results, and creates tasks in bulk; search/de-dup/creation results are echoed from the backend — no preset targets, no fabricated success. FOFA endpoint and key are configured under System → Runtime Environment → FOFA group (the key only shows configured/not-configured; restart required). Imported targets must still be within your authorized scope; verify before creating tasks.

**Knowledge & PoC Corpus**: manages the backend-persisted corpus inventory, including the bundled public corpus. Scope note: this page only reads/writes material text — it **does not execute PoCs, read local files, or contact targets**; count targets reflect inventory size only and do not imply the content is reviewed, reliable, or verified. The corpus feeds AI context and manual reference; conclusions citing it still require evidence anchoring.

## Remote Workbench, MianSha, and Starlink

- **Remote Workbench**: manages remote sessions (connections, session state, operation records) for hosts you own or are explicitly authorized to administer; session events are audit-logged.
- **MianSha Console**: the managed endpoint agent lives in `cmd/miansha`; run it on an authorized host, it registers with the control plane, and the console shows endpoint state and issues management operations. Registration secrets are configured in the MianSha group of Runtime Environment settings (restart required); `ARTEX_MIANSHA_STATE` / `ARTEX_MIANSHA_SERVICE_STATE` are read only by the agent on its own host and are read-only in the control plane.
- **Starlink**: renders real Coordinator execution callbacks by round and causal edge, so you can see which stage triggered which and how results fed back — no demo graphs or model self-reports.
- **Repeater** (Features group): edit and replay recorded requests alongside the Traffic page for manual verification; replaying to local targets is governed by `ARTEX_REPEATER_ALLOW_LOCAL` (hot-reloadable).

## Execution Model (No Approval Gating)


The current design has no approval, risk-level, or Scope gating: submissions from the three AIs, internal-network features, the tool executor, and legacy paths (Bash / custom tools / MCP) execute directly, without waiting for item-by-item human confirmation, and are not rejected merely because of a high risk level or because the target falls outside Scope. That does not mean nothing is ever rejected: parameter-validation failures, disabled subsystems (probing/discovery/egress off), egress restrictions, the catastrophic-command floor, and the legacy-path emergency-stop variable `ARTEX_EMERGENCY_STOP=on` (see `.env.example`) still reject execution.

- Risk levels (LOW / MEDIUM / HIGH / CRITICAL) are annotations and ordering hints only, taken from the tool registry; they do not block execution.
- Scope is task-scope information: it is saved with the task for asset discovery, context, and reports to read. Filling it in accurately helps discovery and report quality, but it is not used for execution validation. Whether a target is within authorization is the operator's responsibility when creating the task.
- Subsystem switches: the five switches in the "AI Control Center" are on by default, with two honest boundaries — the **external tool executor** (`ARTEX_NEXT_TOOL_EXEC`) only controls external-binary commands (the in-process adapters of all 30 built-in tools keep running when it is off; it is not a master tool switch), and **session/tunneling is always on and cannot be turned off** (`ARTEX_NEXT_SESSION` and the UI toggle have no effect; status honestly reports always-on). Asset probing, internal-network discovery, and the egress proxy can be toggled at runtime and turned off with `=off`; after a restart, `.env` wins. Boolean values use one dialect everywhere: `on/true/1/yes` = on, `off/false/0/no` = off; unrecognised values log a startup warning and fall back to the default.
- Legacy compatibility variables such as the old execution mode / maximum-risk switch no longer gate execution and leaving them set blocks nothing — with one exception: `ARTEX_EMERGENCY_STOP=on` still rejects legacy-path execution (Bash / custom tools / MCP / webfetch; the NEXT tool layer does not go through it). See `.env.example`.
- Audit records: NEXT tool executions (including rejections) are logged and stored in `next_tool_executions`, session/tunnel events go to the audit log, and scheduling/switch toggles are logged. This is not "everything is fully audited": legacy Bash/MCP execution does not go through the NEXT tool-audit store.

## Tool System and Tool Paths


The "Tool System" page lists the health status, risk level, and execution audit of the 30 built-in tools: recon (dns_lookup, http_probe, port_scan, tls_check, service_fingerprint, web_surface, api_surface), active probes (param/crlf/cors/redirect/ssti/xss/command_injection/path_traversal/sqli), vuln_scan, credential_audit, lateral_validation, http_replay, asset_import, report_generate, payload_transform, corpus_search, security_skill, remote_session, miansha_control, and the webshell trio. All 30 ship with in-process Go adapters; tools shown as "built-in adapter · healthy" work out of the box with nothing to install. Any tool can be overridden with an external binary via the `ARTEX_NEXT_TOOL_<NAME>_PATH` naming rule (`.env.example` lists the original 10 as examples).

For tools that need an external binary, fill in the path in `.env` and restart. The variable name pattern is `ARTEX_NEXT_TOOL_<TOOL_NAME_UPPERCASE>_PATH`:

```ini
# Windows example
ARTEX_NEXT_TOOL_PORT_SCAN_PATH=C:\Program Files (x86)\Nmap\nmap.exe
ARTEX_NEXT_TOOL_VULN_SCAN_PATH=C:\tools\nuclei.exe
```

```ini
# Linux / Kali example
ARTEX_NEXT_TOOL_PORT_SCAN_PATH=/usr/bin/nmap
ARTEX_NEXT_TOOL_VULN_SCAN_PATH=/usr/local/bin/nuclei
```

All 10 variables are listed in `.env.example`. The external-binary executor switch is `ARTEX_NEXT_TOOL_EXEC=on` (on by default; `=off` turns it off — built-in adapters keep running). A configured-but-missing tool path logs a startup warning, and with the executor on, the external command takes priority with no fallback to the adapter. On Termux/Android the built-in adapters are pure Go and run normally (health is reported on the adapter basis); only external binaries are platform-limited. Execution has no approval or scope gating; parameter validation rejects shell/target-parameter injection. Argv-array execution applies to NEXT external-binary tools only — built-in adapters run in-process (no argv), and the legacy Bash path runs command strings through the platform shell.

## Web Search Sources


Choose a source under System Settings → "Search & Interaction". There are 12 sources, all dispatched to agents uniformly as the `web_search` tool:

| Type | Sources |
|---|---|
| No key needed | DuckDuckGo, Bing, Baidu, Sogou, 360 Search |
| Key required | Brave, Tavily, DeepSeek, Google Custom Search (key + search engine ID `cx`), SerpApi, Serper, Exa |

- Selecting a key-based source shows the corresponding key input on the page. Keys are stored server-side; only an "is set" flag is returned, never the key itself. A source without a key is not enabled.
- Google has no official keyless API (web scraping gets blocked by CAPTCHAs), so it goes through Custom Search.
- Baidu / Sogou / 360 may be blocked by CAPTCHAs on datacenter IPs; the page reports this explicitly. Switch to an egress proxy or another source — residential networks generally work.
- The egress proxy applies to all sources. The "Test Search" button verifies with a real search.

## Annual Summary


Open it with the "Annual Summary" button at the top-right of the dashboard. The year is taken automatically from the current year (in 2027 it becomes the 2027 annual summary automatically), and the data is computed in real time: tasks, findings, assets, token usage, plus a dedicated "Three-AI Dispatch" screen (NEXT tasks, attack-surface entries and high-risk items, advisor suggestions, follow-up chains and depth, internal-network nodes and paths, tool executions, usage cost, agent distribution). If a table doesn't exist, it degrades gracefully instead of erroring.

## Data and Database


- All data (tasks, findings, LLM configurations, accounts) lives in PostgreSQL. **Deleting the code and re-cloning does not clear data** — your LLM configuration still being there is normal.
- The current official release is **v1.3.0** (2027-01-01, see [Releases](https://github.com/huocai250/ARTEX-NEXT/releases) and [CHANGELOG](CHANGELOG.md)); `main` continues on top of it. A locally built version showing `next-local` is normal: official version numbers are only produced when a `v*` tag is pushed to publish a Release; pushing code does not change the version number.
- The attribution line is at the bottom of the "System Configuration" page.

### Clearing the Database (Reset All Data)

First stop the program (exe / service / container), then connect as the superuser:

```bash
psql -h 127.0.0.1 -U postgres -d postgres
```

```sql
DROP DATABASE artex;
CREATE DATABASE artex OWNER artex;
```

Restarting the program recreates the tables automatically, back to a fresh state. Connecting as the `artex` user will report insufficient privileges (it cannot create databases) — you must use the `postgres` superuser; on Termux the superuser is `$(whoami)`.

## Configuration Reference (Common .env Settings)


See `.env.example` for the full template. Common settings:

| Variable | Description |
|---|---|
| `ARTEX_PORT` | Access port, default 8787 (respected by both the base Compose file and the prod overlay) |
| `ARTEX_BIND` | Prod overlay only: bind address for the management port, default `127.0.0.1` (put a reverse proxy in front); set to `0.0.0.0` to expose it directly |
| `ARTEX_MEMORY_LIMIT` | Memory limit for the main service container, default `4g` (lower it on small-memory machines) |
| `POSTGRES_HOST/PORT/USER/PASSWORD/DB/SSLMODE` | Database connection (written automatically by the install script; when changing the password, keep this consistent with `config.json`) |
| `DEEPSEEK_API_KEY`, etc. | Optional. Keys entered in the UI take precedence; environment variables only serve as the source for default configurations, and placeholders count as unconfigured |
| `ARTEX_NEXT_TOOL_EXEC` | External-binary tool executor `on` (default) / `off`; built-in adapters keep running when off |
| `ARTEX_EMERGENCY_STOP` | Legacy-path emergency stop: `on` rejects Bash/custom tools/MCP/webfetch (NEXT tool layer unaffected); default `off` |
| `ARTEX_NEXT_TOOL_<TOOL>_PATH` | External tool binary path; see the Tool System section |
| `ARTEX_NEXT_SCOPE_HOSTS/DOMAINS/CIDRS` | Optional global scope information. Task targets are derived automatically, so this is generally unnecessary; it does not block execution |

Under Docker, Compose passes all variables from `.env` through to the main service, and the NEXT variables also go to the Worker — including all 10 `ARTEX_NEXT_TOOL_*_PATH` tool paths. After changing `.env`, recreate the containers for the changes to take effect: `docker compose up -d` (add the same `-f` overlay files if you use one).

> `.env` contains real passwords and keys — **do not commit it to the repository and do not share screenshots of it**. If a database password has appeared in a screenshot, change it after installation. A malformed `config.json` (bad JSON syntax, a non-object top level/`database`, wrong types for known fields, or an unreadable file) fails startup when it actually needs to be read. Only when both `ARTEX_PG_DSN` and `ARTEX_SKILL_DIR` override it does the file have no effect, and startup still logs a prominent warning. Unknown/misspelled fields are ignored with a startup warning. An invalid `ARTEX_PORT` (not 1-65535) warns and falls back to 8787.

## FAQ


**Double-clicking the exe flashes and closes / won't open?**
Newer versions don't flash-close: if the database is misconfigured or the port is taken, the window stays open and prints the reason. First confirm PostgreSQL is running, the passwords in `config.json` / `.env` match, and 8787 is not occupied.

**Red / orange text in the startup log?**
Orange text usually means Docker isn't running (ignore it in local mode). MCP browser notices have been downgraded in newer versions: pre-initialized at startup and enabled automatically once a task target is set, so they no longer flag red.

**Connection test returns 401 Authentication Fails?**
The key is wrong or missing. Check the active configuration's key in "Model Access"; the Management Center and Model Access are synced, so changing it in one place is enough.

**LLM Management Center and Model Access don't match?**
Two-way sync is in place: names, default model, and activation state follow automatically, and the page refreshes every 15 seconds. If you still see old `profile-N` names or a surplus default DeepSeek entry, `git pull` and rebuild to the latest version.

**Task created, but the three AIs do nothing?**
Check the status and errors in the AI Control Center's "Automatic Dispatch" list; confirm the task has a target (URL/IP/domain) and Model Access has an active configuration. A degraded attack surface usually means the LLM isn't configured correctly.

**Tool page shows "not installed"?**
Built-in adapters need no installation; for tools needing an external binary, fill in `.env` per [Tool Paths](#tool-system-and-tool-paths) and restart.

**`git pull` says local changes would be overwritten?**
Run `git stash`, then `git pull`.

**PowerShell script garbled Chinese / parse errors?**
The scripts already ship with a UTF-8 BOM fix; pull the latest code. If you edit a `.ps1` yourself, keep the UTF-8 BOM.

**Go dependency download fails (proxy.golang.org unreachable)?**
The scripts auto-detect and switch mirrors; if it still fails, set `go env -w GOPROXY=https://goproxy.cn,direct` manually and retry.

**Version shows `next-local`?**
That's the normal state of a local build. The current official release is v1.3.0 — see [Releases](https://github.com/huocai250/ARTEX-NEXT/releases).

**Data deleted but code remains / code deleted but data remains?**
The data is in PostgreSQL. To clear data, see [Clearing the Database](#clearing-the-database-reset-all-data).

## Development and CI

- Backend: `go vet ./...`, `go test ./...` (includes real-PostgreSQL tests; CI provides a postgres:16 service).
- Frontend: `cd web && npm ci && npx tsc --noEmit && npm test`.
- CI: `.github/workflows/ci.yml` runs backend (go vet + go test with real PG) and frontend (tsc + full test suite) jobs on push/PR; see the Actions tab (the badge points at this workflow).
- Releases: push a `v*` tag; the release workflow extracts the matching CHANGELOG section as Release Notes and publishes five platform zips + SHA256SUMS as Latest.
- Self-check scripts: `deploy/selfcheck.sh` / `deploy/selfcheck.ps1`.

## Safety Boundaries


- Only test targets you own or are explicitly authorized to test; the system has no approval/scope gating, so the operator confirms target authorization before execution
- Risk levels are annotations only and do not block execution; Scope is task-scope information only and is not used for execution validation
- Real credentials are handled minimally: keys are stored only in Model Access, never echoed, never sent out, never hardcoded; logs are redacted automatically
- No covert persistence, no unauthorized takeover
- All conclusions distinguish confirmed / suspected / insufficient, anchored to evidence; no fabricated vulnerabilities
- Audit records: NEXT tool executions are stored, session events and switch toggles go to the audit log (legacy paths do not go through NEXT tool auditing)

## Tech Stack and Architecture


- **Backend**: Go 1.26 standard library, no framework, single binary (frontend static export embedded)
- **Frontend**: Next.js 16 / React 19 / TypeScript
- **Data**: PostgreSQL, versioned migrations (version + checksum, rollback-capable)
- **Deployment**: Windows / Linux / macOS / Docker / Docker Compose / Termux

```
MainAgent ──► Planner ──► Worker (sandboxed concurrent execution)
    │             │
    │        Coordinator (unified scheduling: attack surface / advisor / follow-up / internal network)
    │
    ├── LLM Gateway: multi-provider · multi-gateway · routing / circuit breaking / failover / cost accounting
    ├── Tool Registry: tool registration · risk-level annotation · execution audit
    ├── Audit: NEXT tool executions stored + scheduling/session logs
    └── PostgreSQL: versioned migrations · quota and tool-audit persistence
```

- Backend: `go vet ./...`, `go test ./...` (includes real-PostgreSQL tests; CI uses a postgres:16 service).
- Frontend: `cd web && npm ci && npx tsc --noEmit && npm test`.
- CI: `.github/workflows/ci.yml` runs backend (go vet + go test with real PG) and frontend (tsc + full tests) jobs on push/PR — see the Actions tab (the badge points at that workflow).
- Releases: pushing a `v*` tag runs the Release workflow, which extracts the matching CHANGELOG section as Release Notes and publishes multi-platform zips.

Development and acceptance documents are in [`docs/upgrade/`](docs/upgrade/): final report, user guide, troubleshooting, acceptance checklist, and self-check scripts (`deploy/selfcheck.sh` / `deploy/selfcheck.ps1`).

## Reference Projects


This project references and combines the following projects, with attribution retained:

- RuoJi6/ARTEX — main baseline
- [huocai250/ARTEX-Pro](https://github.com/huocai250/ARTEX-Pro) — prototype of the three-AI system
- [panda0x123/artex-ymh](https://github.com/panda0x123/artex-ymh) — internal-network assessment
- [wpsec/ARTEX-Pro](https://github.com/wpsec/ARTEX-Pro) — proxy and interception

## License


[AGPL-3.0](LICENSE), consistent with the reference projects. If you distribute a modified version or offer it as a network service, you must publish the complete source code.

---

<div align="center">

**ARTEX-NEXT · Author 火柴 (huocai250) · References RuoJi6/ARTEX / huocai250/ARTEX-Pro / panda0x123/artex-ymh / wpsec/ARTEX-Pro · AGPL-3.0**

Authorized targets only; misuse is the user's own responsibility

</div>
