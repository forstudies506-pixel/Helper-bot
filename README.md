# Helper Bot

Helper Bot finds security problems in a codebase and **hardens it by adding files only** — it
never changes, moves or deletes a single existing file. The whole tool is written in Rust: a
scanner, a threat map, an add-only hardening agent, and a website that takes a public GitHub repo
link and hands back a hardened copy as a downloadable zip.

It is the evolution of an earlier Python prototype; this repository is the Rust rewrite.

## The website (GitHub link in, zip out)

```
cd rust
cargo run --release -- serve --addr 127.0.0.1:8080
```

Open `http://127.0.0.1:8080`, paste a public GitHub repository link, and Helper Bot will:

1. **clone** it (HTTPS only, with size and time limits) and look for **exposed keys** in the files and
   the recent git history,
2. **map** every entry point and vulnerability,
3. **harden** it — adding firewalls, security headers, a dependency-audit workflow, `.gitignore`
   and more as *new files*,
4. **verify** that not one existing file changed (SHA-256 before and after), and
5. **package** a zip with the hardened tree, a `REPORT.md`, and a reviewable `suggested-changes.patch`.

The page shows the security score, the files added, the code changes to make yourself, and a
download button. See `rust/deploy/AWS.md` to run it on AWS App Runner or Fargate (a `Dockerfile`
is included; the binary serves the whole site, so there is nothing else to host).

## The command line

```
cargo run --release -- scan    <project> [--json]     # list findings
cargo run --release -- leaks   <project> [--json]     # exposed keys, in files and git history
cargo run --release -- threats <project> [--out FILE]  # entry points + way-in / way-out / run-code
cargo run --release -- harden  <project> [--out DIR] [--in-place]
cargo run --release -- harden  --undo <project>        # remove what a run added (if unchanged)
```

## Exposed keys

`leaks` recognises about 35 kinds of credential (cloud, AI, payment, chat and git providers, database
URLs, private keys) plus passwords and tokens in general, and exits with status 1 if it finds any.
Values are masked everywhere and are never tried against the provider, so a listed key may already be
dead. The website reads the latest 500 commits by default (`HELPERBOT_HISTORY`).

### Real key or look-alike?

A small model we trained ourselves (200 decision trees, about 160 KB, built into the program) judges
loosely matched passwords and database addresses. If it thinks a value isn't real, that finding moves
down the list and is labelled. It is never hidden, and provider key formats, private keys and `.env`
files are never second-guessed. It runs locally: nothing is sent anywhere.

On 81 repositories kept out of training (54 of them had something to judge, 351 candidates in all):

| | Real keys kept at the top | False alarms moved down | Share at the top that is real |
|---|---|---|---|
| Without the model | 139 of 139 | 0 of 212 | 40% |
| With the model | 135 of 139 (97%) | 173 of 212 (82%) | 78% |

"Real" means a person labelling the data thought it looked real; nobody tested whether it worked.
Demo passwords that look like real ones still rank high. Labels come from Samsung's
[CredData](https://github.com/Samsung/CredData); `rust/training/` rebuilds the model.

## The assistant

It answers questions about one scan's findings. It has no tools and cannot edit anything. With no
model configured, a built-in guide answers from the findings, and the page says so. To connect any
OpenAI-compatible model:

```
HELPERBOT_AI_URL=http://localhost:11434/v1     # e.g. Ollama on your own machine
HELPERBOT_AI_MODEL=<model name>
HELPERBOT_AI_KEY=<key>                         # only if the provider needs one
```

With a hosted model, questions and findings go to that provider (credentials masked) and you pay for
the use. Limits: `HELPERBOT_ASK_RATE` per visitor and `HELPERBOT_AI_HOURLY` in total, both per hour.

## Where to-do lists and chats are stored

By default, in the visitor's own browser; the server keeps nothing. Running it yourself, add
`serve --data <folder>` to keep them in a SQLite database on your machine instead. Records belong to
a random key held in the browser, so clearing the browser's data loses access to them.

## What the hardening agent adds (new files only)

- **Express apps:** security headers (helmet) plus a login rate limit, wired through one added file.
- **Flask apps:** the same, as an importable helper.
- **Server firewall:** a `ufw` script (everything blocked except SSH from your IP and 80/443) and a
  `fail2ban` jail.
- **nginx:** headers, rate-limit zones, and rules that block requests for `.env`, `.git` and backups.
- **Terraform:** a network-ACL example that blocks the exposed admin/database ports it found.
- **Other:** `.dockerignore`, a dependency-audit GitHub Actions workflow, `SECURITY.md`,
  and `.gitignore` / `.env.example` when missing.

Fixes that need a change to existing code (SQL injection, hard-coded keys, …) are **not applied**.
They go into `REPORT.md` — where, why, how, with a suggested line — and the exact edits are bundled
in a patch you review and `git apply` yourself.

## How “change nothing” is guaranteed

The rule is enforced by the program, not promised by it:

1. Every file is written with **exclusive-create** — the OS refuses to overwrite an existing file.
2. Every existing file is **SHA-256 hashed before and after**. If any differ, everything the run
   added is removed and the run fails.
3. **No language model touches your files.** The assistant can only talk. Every added file comes from a fixed, tested template, so
   nothing can be hallucinated.
4. A **diff guard** independently checks any suggested patch: it may only edit lines a finding
   points at (keeping ≥70% of the original line's code), never deletes unrelated code, and rejects
   dangerous additions (eval, shell calls, secrets, outbound URLs).

## Build and test

```
cd rust
cargo build --release
cargo test          # scanner parity, the add-only guarantee, rollback, undo, the diff guard
```

Demo projects to try it on live under `demo/` (`vulnerable-shop`, `vulnerable-infra`).
