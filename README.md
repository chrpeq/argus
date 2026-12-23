# Argus

A local flight recorder for AI-assisted work on a Linux workstation. Hooks in Claude Code,
Codex and zsh hand every session, prompt, tool call and shell command to a short-lived
`argus capture` process, which redacts it and appends it to an append-only SQLite ledger. A
second, rebuildable projection indexes your Markdown notes and project documents with full-text
search and local embeddings, so you and your agents can ask four questions without
reconstructing history: what happened, why, what did it touch, and where is it written.

Argus was built to run the author's own Linux workstation, where several AI coding agents and a
human share one shell account. A companion page, <https://rpeq.com.au/ai-system/flight-recorder>,
carries the downloadable archive of this repository.

- [The problem](#the-problem)
- [What is different](#what-is-different)
- [How it works](#how-it-works)
- [Trust model](#trust-model)
- [Install and run](#install-and-run)
- [Configuration](#configuration)
- [Capture contract](#capture-contract)
- [Commands, MCP tools and HTTP routes](#commands-mcp-tools-and-http-routes)
- [Demo corpus and evaluation](#demo-corpus-and-evaluation)
- [Tests and recorded results](#tests-and-recorded-results)
- [Ledger invariants and recovery](#ledger-invariants-and-recovery)
- [Known limitations](#known-limitations)
- [Maintenance, authorship and licence](#maintenance-authorship-and-licence)

## The problem

When several AI agents work on one machine, the evidence of what they did is scattered: each
harness keeps its own transcript format, shell history has no exit status or working directory,
and the reasons behind a change live in whichever document someone happened to write. Agents
re-read whole trees or re-diagnose solved problems, and a person cannot easily answer "which
session ran that command, and did it fail?". Argus keeps one canonical, append-only record of
activity across harnesses, plus a search index over the documents that explain it, both local
and both readable by people (CLI, dashboard) and by agents (MCP).

## What is different

| Alternative | What it does well | What Argus adds |
|---|---|---|
| Shell history tools (for example atuin) | Searchable command history with exit codes | One ledger across zsh **and** AI harness events, with sessions, tool calls and prompts in the same schema |
| A harness's own transcripts and resume | Full fidelity for that one harness | A versioned capture contract for Claude Code, Codex and zsh with an idempotent `event_uid`, so a repeated hook delivery is stored once |
| Local "second brain" indexers (for example khoj, screenpipe) | Broad personal-data retrieval | Redaction **before** anything reaches disk, a corpus contract that says exactly which paths may be indexed, and a ledger that is never rewritten |
| MCP memory servers | Agents can store and recall facts | Agents are untrusted writers: they can log evidence and propose a risky change, but can never confirm one |

Argus is not a replacement for any of these at what they do best. It is a single-host tool for
one operator, it runs only on Linux, and it has no sync, no accounts and no cloud component.

## How it works

```mermaid
flowchart LR
    zsh["zsh preexec/precmd"] -->|argus capture zsh| cli["argus CLI"]
    claude["Claude Code hooks"] -->|argus capture claude| cli
    codex["Codex plugin hooks"] -->|argus capture codex| cli
    agents["AI sessions"] -->|MCP over stdio| mcp["argus-mcp"]
    browser["Browser"] -->|loopback GET| http["argus-http"]
    timers["systemd timers"] -->|argus sync| cli
    cli --> core["argus-core"]
    mcp --> core
    http --> core
    core --> store[("SQLite store: events + projection")]
    core -->|read-only walk| corpus["Corpus roots on disk"]
    core -->|local files only| model["bge-small-en-v1.5 ONNX"]
```

**One trusted core, three thin adapters.** `crates/argus-core` holds every rule: validation,
redaction, the trust model, SQL, retrieval. `crates/argus-cli` (`argus`), `crates/argus-mcp`
(`argus-mcp`, rmcp over stdio) and `crates/argus-http` (`argus-http`, a loopback dashboard and
JSON API) only parse arguments and format output, and all three return the same version-1 read
pages for the same query. There is no long-running daemon except the optional dashboard: the CLI
is one short process per hook or command.

**Two truths in one file.** The `events` table is canonical history; an event exists only there.
The `files`, `chunk` and vector tables and their FTS5 indexes are a projection of disk that can be
dropped and rebuilt at any time (`argus rebuild`) without touching `events`.

**Capture never disrupts the harness.** `argus capture` always exits 0 and prints nothing. A busy
or missing store spools the sanitised event to a private queue that drains in order later; a
paused store records a payload-free drop count; a repeated delivery hits the unique `event_uid`;
an input that cannot become an event leaves a payload-free `capture.refused` record.

**Privacy before persistence.** Every payload and every indexed file body passes the redaction
rules in `crates/argus-core/src/privacy.rs` before it reaches the store or the spool: PEM private
keys, provider token shapes (OpenAI, Anthropic, GitHub, AWS, Slack, Google), JWTs, authorization
headers, cookies, secret-named assignments and JSON keys, credential flags (`sshpass -p`,
`mysql -p…`, `openssl -pass`), URL credentials, meeting passcodes, Luhn-valid card numbers with an
issuer prefix and checksum-valid labelled tax file numbers. Strings are cut at 8,000 characters
and a payload over 64 KiB after redaction is refused. Credential-carrier files (env files, PEM,
key, PKCS#12, KeePass, GPG) are never opened by the extractor, and every read uses
`O_NOFOLLOW | O_NONBLOCK` with a bounded length.

**Hybrid retrieval.** `find` and `search --hybrid` fuse a strict FTS5 leg, an any-term FTS5 leg
and a vector leg over chunk embeddings with reciprocal-rank fusion, plus small boosts for file
name, title and document class and a penalty for non-prose files. Vectors come from
`bge-small-en-v1.5` (384 dimensions) run in-process by fastembed/ONNX Runtime from local files.
An optional USearch ANN sidecar serves the vector leg; it is bound to the store by a random
`vector_revision` changed inside every projection transaction, so a stale sidecar is never used
and the exact scan answers instead. `find` re-hashes each returned source and marks a changed one
stale rather than showing an outdated snippet.

**Key decisions and trade-offs.**

- SQLite (bundled, WAL) instead of a server database: one file, online backup, no service to run;
  the cost is one writer at a time, which the spool absorbs.
- Rust for the core: hooks fire on every tool call, so start-up time and a no-panic exit-0 path
  matter more than development speed.
- The model is loaded from local files only and never downloaded at run time, so the service
  units can deny the network outright; the cost is a one-time `scripts/fetch-model.sh`.
- Fusion weights are documented constants, chosen by a parameter sweep on the author's private
  corpus; they are not tuned for, or reproducible from, this repository's demo.
- Root-owned, 0600 store in a 0700 directory: the filesystem is the access boundary, not a login.

## Trust model

Every event carries a mandatory `source` of the form `class:name` (`hook:claude`, `ai:mcp`,
`human:operator`, `system:argus-sync`, `adapter:<name>`) and a `confidence`. An `ai:` source is
an AI writer.

1. **AI is evidence, never authority.** An `ai:` source can append evidence and record a
   `proposal` (`argus propose`, MCP `propose`); the guard refuses it as the confirmer of a risky
   write such as deleting an event or a backup. The MCP adapter has no destructive tool at all.
2. **Every risky write is audited.** `argus rm` and `argus backup prune --yes` need a non-AI
   source and leave an `audit` event holding the before state.
3. **All input is untrusted.** Hook JSON, MCP arguments and HTTP query strings are validated in
   the core; queries go through a safe FTS5 parser that cannot produce SQL or FTS syntax errors.
4. **The source is self-declared on the CLI.** The guard separates honest actors, not hostile
   ones: an agent with shell access could declare a human source. The real boundary is the
   filesystem (root-only store) and the audit trail, and this limit is stated, not hidden.
5. **The dashboard has no login by design.** It binds loopback only, answers only loopback `Host`
   names (a DNS-rebinding defence), refuses every method but GET, and its unit denies all IP
   traffic except localhost.

## Install and run

Requirements: Linux with systemd (for the units), a Rust toolchain 1.89 or newer (tested with
1.96.0; an older cargo stops with a `rust-version` message), a C/C++ toolchain for the bundled
SQLite and USearch, `curl`, and `python3` for the scripted checks. The first build downloads
crates and the ONNX Runtime library (via the `ort` crate's download feature); after that, nothing
in Argus uses the network.

```sh
cargo build --release --locked
sudo scripts/install.sh                      # binaries, /etc/argus/argus.json, units
sudo scripts/fetch-model.sh                  # optional: enables vectors and hybrid search (~134 MB)
sudoedit /etc/argus/argus.json               # set corpus.roots to your notes and project docs
sudo argus migrate --init                    # create the store (0600 in a 0700 directory)
sudo argus ann-init                          # bind the ANN sidecar to this store
sudo systemctl daemon-reload
sudo systemctl enable --now argus-sync.timer argus-deep.timer argus-http.service
```

Then wire the hooks:

- **Claude Code**: merge `integration/claude-code/settings.json` into `~/.claude/settings.json`.
- **Codex**: register `integration/codex/` as a local plugin marketplace and install the
  `argus@argus-local` plugin; it registers ten lifecycle hooks and the MCP server.
- **zsh**: `source integration/zsh/argus.zsh` from `~/.zshrc`.
- **MCP for Claude Code**: register `/usr/local/bin/argus-mcp` as a stdio server.

A staged install anywhere, without root paths: `scripts/install.sh --prefix /tmp/argus-try`
creates the same layout below the prefix and rewrites every path in the units and the config.

### Try it in a scratch directory

```sh
export ARGUS_CONFIG=/tmp/argus-try/argus.json
mkdir -p /tmp/argus-try && cat >"$ARGUS_CONFIG" <<EOF
{"version": 1, "state_dir": "/tmp/argus-try/state", "cache_dir": "/tmp/argus-try/cache",
 "log_dir": "/tmp/argus-try/log", "corpus": {"roots": ["$PWD/demo/corpus"]}}
EOF
A=target/release/argus
$A migrate --init && $A ann-init
scripts/fetch-model.sh /tmp/argus-try/cache/models/bge-small-en-v1.5
$A --json sync                                         # index + embed + ANN
$A search --hybrid "machine ran out of storage space"   # hybrid
$A search lpadmin                                       # full-text only
printf '%s' '{"session_id":"demo-1","cwd":"/srv","prompt":"key sk-ant-api03-FAKEFAKEFAKEFAKEFAKEFAKE00","prompt_id":"p1"}' \
  | $A capture claude --event UserPromptSubmit           # stored redacted, exit 0, silent
$A tail -n 5
```

## Configuration

Precedence, highest first: a command-line flag (`--db`), an environment variable, the
configuration file, the compiled default. The file is `$ARGUS_CONFIG`, else
`/etc/argus/argus.json`; a missing file means all defaults, a malformed one stops every verb with
exit 78 and the file named (capture records the refusal in its log and still exits 0).
`argus config` prints the configuration in force. Every key is optional; see
`config/argus.example.json` and the module documentation of `crates/argus-core/src/config.rs`.

| Key | Environment | Default | Meaning |
|---|---|---|---|
| `state_dir` | `ARGUS_STATE_DIR` | `/var/lib/argus` | store, spool, backups (`bk/`), pause marker, ANN sidecar (`ann/`), runner records |
| `db` | `ARGUS_DB` (or `--db`) | `<state_dir>/argus.sqlite3` | the canonical store; health reports runtime state only for it |
| `cache_dir` | `ARGUS_CACHE_DIR` | `/var/cache/argus` | parent of the model directory |
| `model_dir` | `ARGUS_MODEL_DIR` | `<cache_dir>/models/bge-small-en-v1.5` | local embedding model files |
| `log_dir` | `ARGUS_LOG_DIR` | `/var/log/argus` | `capture.log` and `sync.log` (payload-free) |
| `capture_policy` | `ARGUS_CAPTURE_POLICY` | `/etc/argus/capture.json` | capture switches (`config/capture.example.json`) |
| `utc_offset` | `ARGUS_UTC_OFFSET` | `+00:00` | offset for calendar bounds written without one, and for backup file names and manifest times |
| `corpus.roots` | | `[]` | roots `argus sync` indexes |
| `corpus.deny` | | `/proc /sys /dev /run /boot` | trees never walked or indexed (rule K2) |
| `corpus.restricted` | | `[]` | `{prefix, admit[], markdown_only}`: a prefix refused except the admitted paths (K2, K14) |
| `corpus.markdown_only_lanes` | | `[]` | directory sequences (`ops/review`) under which only Markdown is indexed (K7) |
| `corpus.skip_dirs` | | `.git target node_modules .cache .venv __pycache__ dist .next tmp` | names a walk never enters; a watched or reconciled path below one, under a configured root, is refused too (K3) |
| `ranking.authority / record / snapshot` | | `README.md` is authority; directories `archive backup bk .bk`, a `-before` marker and `tmp*.md` names are snapshots | path conventions for the document-class boost; a directory rule matches any directory in the absolute path |
| `scope.project_roots` | | `[]` | `<root>/<project>/…` gives an event the scope `<project>` |
| `health.units` | | the five shipped units | units health expects `active` or `success` |
| `health.capture_sources` | | `hook:claude hook:codex hook:zsh` | sources listed before their first event |
| | `ARGUS_SPOOL` | `<state_dir>/spool` | spool directory override |
| | `ARGUS_PAUSE` | `<state_dir>/write.pause` | write-pause marker override |
| | `ARGUS_ANN_DIR` | `<state_dir>/ann` | ANN sidecar; empty forces the exact vector scan |
| | `ARGUS_CAPTURE_LOG` | `<log_dir>/capture.log` | capture log override |
| | `ARGUS_HTTP_ADDR` | `127.0.0.1:7433` | dashboard bind; a non-loopback address is refused |

`--db` and `ARGUS_DB` move only the store: the spool, pause marker, backups and ANN sidecar
still derive from `state_dir`, so a disposable run should set `ARGUS_STATE_DIR` (or its own
configuration file) rather than `--db` alone.

Corpus bounds are fixed: 16 directory levels (K3), no symbolic links (K4), 64 MiB per file (K6),
600,000 directory entries and 50,000 files per run (K12, reported as `partial`).

## Capture contract

`argus capture <claude|codex|zsh> --event <name>` reads the hook JSON on stdin (zsh passes
`--cmd --cwd --exit --duration-ms --seq --session` instead) and normalises it into one event.

| Hook event | Kind | Lifecycle |
|---|---|---|
| `SessionStart`, `SessionEnd` | `ai.session` | `session.start`, `session.end` |
| `UserPromptSubmit` | `ai.turn` | `prompt` |
| `PostToolUse`, `PostToolUseFailure` | `cmd.run`, `cmd.fail` (shell) or `ai.tool` | `tool` |
| `Stop`, `SubagentStart`, `SubagentStop` | `ai.stop`, `ai.subagent` | `stop`, `subagent.start`, `subagent.stop` |
| `PreCompact`, `PostCompact`, `Notification`, `Interrupt` | `ai.compact`, `ai.notify`, `ai.interrupt` | `compact`, `notification`, `interrupt` |
| zsh `command` | `cmd.run` / `cmd.fail` | `command` |
| `PreToolUse`, an empty prompt | not captured | |

The payload carries `capture` (contract version 1), `harness`, `lifecycle`, `event_uid`
(`<harness>:<session>:<lifecycle>:<tool call id or capture time>`), `session`, `scope`, `cwd`,
`status`/`exit`/`duration_ms` when the harness reports an outcome, and bounded detail (prompt
500, command 1,000, detail 300 characters). An outcome the harness does not report is left unset,
never guessed. Hook input over 64 MiB, input that is not JSON and JSON the contract refuses become
a `capture.refused` event holding only the harness, the event name, the reason and a byte count.

## Commands, MCP tools and HTTP routes

`argus --help` lists every verb; the main ones:

- Recording: `capture`, `log`, `session`, `turn`, `decision`, `cmd`, `propose`, `rm` (audited).
- Reading (version-1 contract, identical on CLI, MCP and HTTP): `events`, `event`, `source`,
  `find`, `duplicates`, `health`, `capabilities`; plus `tail`, `search [--hybrid]`, `semantic`,
  `stats`, `dupes`.
- Projection: `index [--prune]`, `rebuild --yes`, `watch` (inotify), `reconcile [--full]`,
  `embed`, `redact-projections`, `ann-init`, `ann-build`, `ann-refresh`.
- Operations: `sync [--deep]`, `config`, `migrate [--check|--init]`, `backup
  create|verify|restore-check|list|prune`, `check [--full --preserve]`, `checkpoint`, `spool
  [--drain]`, `invariants`.

MCP tools (`argus-mcp`): `events`, `event`, `source`, `find`, `duplicates`, `health`,
`capabilities`, `tail`, `search`, `semantic`, `stats`, `log`, `propose`; read tools are annotated
read-only. HTTP (`argus-http`): the dashboard at `/` and `/api/v1/{events,event,source,find,
duplicates,health,capabilities}`, with the legacy `/api/{tail,search,semantic,stats,freshness,
dupes}`.

### Scheduled runner

`argus sync` drains the spool, indexes `corpus.roots`, re-redacts stored bodies when the privacy
rules version rose, embeds new chunks and refreshes the ANN sidecar; without the model it indexes
lexically and logs `embed skipped: model unavailable`. `argus sync --deep` also prunes rows a rule
no longer admits, re-hashes every row against disk, checkpoints the WAL and runs a full integrity
check, written to `<state_dir>/integrity-status.json` for `health`. Both share a lock, write
payload-free lines to `<log_dir>/sync.log`, and exit 0 (done), 65 (integrity failed) or 75
(partial index, or paused). `integration/systemd/` holds the timers (every 15 minutes; daily
03:40) and the hardened services: `ProtectSystem=strict`, `PrivateNetwork=yes`,
`IPAddressDeny=any`, `RestrictAddressFamilies=AF_UNIX`, a capability set of only
`CAP_DAC_READ_SEARCH CAP_LINUX_IMMUTABLE`, and writes limited to the three Argus directories.

### Dashboard and HTTP API

`argus-http` serves a read-only page for activity, search, coverage, health and duplicates, with
a fixed four-worker pool, a bounded queue that answers 503 when full, a ten-second request
deadline, and `Content-Security-Policy: default-src 'none'` and `Cache-Control: no-store` on API
responses.

## Demo corpus and evaluation

`demo/corpus/` is twelve short operating notes for a workstation (backups, disk space, agent
permissions, timers, DNS, schema upgrades, logs, Python environments, a graphics driver, a
printer, kernel updates and a release note). `demo/queries.json` holds twelve queries, each with
the planted document that answers it and the rank recorded for hybrid and for full-text search.
Ten queries are paraphrases that share few words with their document; two are exact terms.

```sh
scripts/fetch-model.sh /tmp/argus-model/bge-small-en-v1.5
sudo unshare --net python3 test/eval_demo.py --bin target/release \
  --model /tmp/argus-model/bge-small-en-v1.5 --work /tmp/argus-eval
```

The script indexes and embeds the corpus in a disposable store, then requires for every query:
the hybrid rank equals the recorded rank and is 1, with the ANN sidecar and with the exact scan;
the full-text rank equals the recorded rank; and, with the model removed from the configuration,
`search --hybrid` exits 69 with `model unavailable` while full-text search returns the same ranks.
`unshare --net` proves that none of it needs the network. This is a twelve-document demonstration
of the mechanism, not a retrieval benchmark.

## Tests and recorded results

Recorded on 13 November 2026 (AEST) by running every check from a fresh copy of this
repository, byte for byte, on Debian 13 (Linux 6.12, systemd 257, Rust 1.96.0), and reproduced
with the same results from another fresh copy on 14 November 2026. After a code-quality revision,
the format, build, test, lint and adapter-parity rows were re-run from a fresh copy on
24 December 2026 with the results shown; the other rows are from the November record.

| Check | Command | Result |
|---|---|---|
| Format | `cargo fmt --all --check` | exit 0 |
| Build | `cargo build --release --workspace --locked` | exit 0, 0 warnings, about two minutes from an empty target |
| Unit and integration tests | `cargo test --workspace --locked` | 185 passed, 0 failed, 0 ignored, 0 warnings |
| Lints | `cargo clippy --workspace --all-targets --locked` | 0 warnings |
| Model fetch | `scripts/fetch-model.sh DIR` (twice) | 5 files fetched and checksum-verified, then 5 kept |
| Retrieval evaluation | `unshare --net python3 test/eval_demo.py …` | hybrid rank 1 for 12 of 12 queries (ANN and exact scan); full-text found 2 of 12, both rank 1, as recorded; model absent: 12 of 12 named errors, full-text ranks unchanged |
| Adapter parity | `cargo build --workspace --locked && python3 test/adapter_parity.py` | PASS: CLI, MCP and HTTP pages identical |
| Linux install, service, recovery | `sudo test/linux_check.sh DIR` | 37 checks passed, 0 failed (below) |

The 185 tests: core unit tests 136, HTTP adapter 18, CLI capture hooks 5, CLI privacy and
capture controls 5, configuration, sync and model-absent path 5, schema migration 7, schema-1
fixture 3, index edge cases 3, ingest privacy 2, capture fixtures 1.

The suite passes as root and as an ordinary user, but neither account reaches every case. The
seven ANN sidecar tests seal an index, which needs `CAP_LINUX_IMMUTABLE`: without it each one
checks that the build refuses with a named error and leaves no partial generation, then prints
`skipped: sealing an ANN index needs CAP_LINUX_IMMUTABLE`. The two unreadable-file tests need an
ordinary user, because root reads a mode-000 file, and print `skipped` as root. Test scratch
directories are removed when each test ends, sealed files included.

`test/linux_check.sh` installs into a scratch prefix with `scripts/install.sh --prefix`; checks
`systemd-analyze verify` (exit 0, no output) on the shipped units and on the rendered ones; runs
the rendered sync unit's own `[Service]` settings as a transient unit and reads its report from
`journalctl -u`; runs the deep pass from a transient timer (integrity `ok`); starts the HTTP unit
and probes it (GET 200, POST 405, foreign `Host` 421); kills the spool drainer with SIGKILL while
the store is locked and confirms the next capture replays the spool (13 rows for 13 payloads); kills
a 2,000-event drain part-way and confirms `argus sync` delivers the rest exactly once
(2,000 rows, no duplicate `event_uid`, `quick_check` ok); and runs backup create, verify,
restore-check and `check --full`.

Capture cases from the same run: a fixture hook payload is stored once with `event_uid`
`claude:11111111-aaaa:tool:toolu_ok`, and replaying it adds no row; a prompt with planted FAKE
Anthropic and GitHub tokens is stored as `use [REDACTED:anthropic-key] and [REDACTED:github-token]`
and no byte of either token is on disk; four malformed inputs (not JSON, empty, 133 KB of base64
noise, 5,000-deep nesting) exit 0 silently and leave four `capture.refused` records; with no store,
a malformed input leaves one spool entry holding the refusal and none of the input.

## Ledger invariants and recovery

`argus invariants` and every backup manifest report: event count and id range; digest D1, a
SHA-256 over every event row in id order (it proves history unchanged); payloads that are not
valid JSON; empty required fields; audit events; engine integrity; foreign-key violations; schema
version; and projection counts. Recovery never repairs a store in place:

1. `argus check --full --preserve` keeps a failing store as evidence (an online copy renamed
   `.failed`).
2. `argus backup list`, then `argus backup restore-check <copy>`: it restores the copy into a
   fresh private directory, verifies its checksum and invariants, and proves the current store
   still holds every event the copy holds, without writing to it.
3. With writers stopped, copy the verified backup into place; captures made meanwhile are in the
   spool and drain on the next capture or sync.

`argus migrate` takes a verified backup, sets the write pause (hooks spool or drop fail-soft),
applies every pending migration in one transaction, checks the invariants and lifts the pause; a
store that fails its post-migration checks stays paused. A store newer than the binary is refused,
and no store is ever created implicitly: only `argus migrate --init` makes one.

## Known limitations

- **Legacy `semantic` reads and `file_vec`.** In the source this was extracted from, `argus
  semantic`, MCP `semantic` and `/api/semantic` scanned the schema-1 whole-file table `file_vec`,
  which a schema-2 store no longer fills, so they silently saw almost nothing. In this release
  they score files by their best chunk vector and use `file_vec` only on a schema-1 store, and
  `/api/freshness` counts chunk vectors. `file_vec` itself remains for schema-1 compatibility, and
  `/api/freshness` still runs its own SQL instead of going through the read contract.
- **The trust model separates honest actors.** The CLI accepts any declared `--source`, so an
  agent with shell access can claim a human source; `events` has no trigger forbidding UPDATE or
  DELETE, so "append-only" holds for code that goes through the core. Deletions are still audited.
- **Ranking constants are not reproducible here.** The fusion weights were measured on the
  author's private corpus and golden query sets, which are not published. The demo shows the
  mechanism on twelve documents; it is not evidence of quality on your corpus.
- **Codex shell outcomes.** Codex does not pass a shell exit code to its hooks, so Codex shell
  events are stored without `status`; Claude's outcome comes from its hook type.
- **Calendar bounds use one fixed offset** (`utc_offset`), not a time-zone database, so a zone
  with daylight saving should pass explicit RFC 3339 offsets.
- **Platform.** Linux only (inotify, `O_NOFOLLOW`, inode flags, systemd units); the ANN sidecar
  needs a filesystem with inode flags and `CAP_LINUX_IMMUTABLE`, else the exact scan is used.
- **Build-time downloads.** The first build fetches crates and the ONNX Runtime binary.
- **Schema lineage.** The migration files here were rewritten for publication, so their checksums
  differ from the private deployment's; this release creates new stores and does not adopt one
  migrated by the private build.
- **No hosted CI.** Tests and evaluations run locally; their recorded results are above.

## Maintenance, authorship and licence

**Status:** maintained as the author's own working tool; issues are read, but there is no support
commitment or release schedule.

**Authorship and AI role:** specified, designed and directed by Craig Harris, who set the
requirements, settled the technology choices (a Rust core with swappable CLI, MCP and HTTP edges)
and made the recorded design decisions, including the privacy rules, the trust model and the
corpus inclusion rules. The code was implemented largely by AI coding agents — OpenAI Codex
(GPT-5, GPT-5.6, GPT-6) and Anthropic Claude (Opus 4.8, Opus 5.5, Fable 5) — under his review,
with phase-gated reviews by a separate model and the test suites above. This public extraction
(configuration instead of machine paths, the `sync` verb, the local-only model loader, the demo
and the scripted checks) was prepared by Claude Opus 5.5.

**Licence:** MIT, see `LICENSE`. Third-party components are listed with their licences in
[`THIRD-PARTY-LICENSES.md`](THIRD-PARTY-LICENSES.md): the 209 crates `Cargo.lock` resolves for
Linux (all permissive, mostly dual MIT/Apache-2.0), the ONNX Runtime library fetched at build time
(MIT), the bundled SQLite (public domain) and the optional `bge-small-en-v1.5` model by BAAI (MIT,
ONNX export `Xenova/bge-small-en-v1.5`), which `scripts/fetch-model.sh` downloads and this
repository does not redistribute.
