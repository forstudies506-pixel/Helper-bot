# Helper Bot

Helper Bot finds the security holes in your project, repairs what it safely can **in a copy**, checks that
everything still works, and shows you before and after. Your own files are never changed unless you ask for it,
and then one click takes the changes out again.

**[Use it in your browser](https://helperbot-xe08.onrender.com)** for projects on GitHub, or
**[get the app](https://github.com/forstudies506-pixel/Helper-bot/releases/latest)** for Windows, Mac and Linux.
Both are free, and there is no account.

| | Website | App |
|---|---|---|
| Public projects on GitHub | yes | yes |
| Private projects on GitHub, once you connect your account | yes | yes |
| Projects in a folder on your computer | | yes |
| Sends the repairs to GitHub as a pull request | yes | yes |
| Runs your app and its own tests, before and after | | yes |
| Puts the repairs into your folder, and takes them out again | | yes |
| Where the work is done | in your own browser | on your own computer |
| Where your code goes | nowhere else | nowhere else |

## The app

Open the download and start Helper Bot; it opens in your browser. Choose the folder of your project.

The first time, Windows says it protected your PC: click *More info*, then *Run anyway*. A Mac says it can't
check the app: click *Done*, open System Settings, Privacy & Security, and click *Open Anyway*. That is because the
app isn't signed with a paid certificate. GitHub builds it from this repository (`.github/workflows/app.yml`), uses it
from start to quit on a real Windows, Mac and Linux computer, and lists its fingerprints on the release page.

- **Test it for real** makes two copies in a temporary folder, one as your project was and one repaired, installs what
  they need, runs your tests (npm test, node --test, pytest, unittest) and starts your app (Express, Flask, FastAPI,
  Python's http.server) in both. A repair that broke something is taken back, and everything is tested again.
  This runs your project's code, so only do it with a project you trust. It needs the Node.js or Python your project needs.
- **Put the repairs into my folder** keeps the old version of every file it changes. *Take them out again* puts the folder
  back as it was; files you edited in between are left alone.
- It is a small web server that only this computer can reach. Each start makes a new secret, so other websites and
  programs can't use it (`rust/src/app.rs`). It ends by itself a little after you close the tab.

## The website does the work in your browser

The whole engine is also built for browsers (WebAssembly, `rust/browser`). A scan fetches the project from GitHub straight
to your computer, with every older version of its files, and everything happens there: finding, repairing, checking and
packing. Our server sends the page and the engine, and never sees the project. The results and downloads are kept in your
browser. It gives the same answers as the app; on 47 sample projects every result was identical.

It is made for small computers too. The largest sample project (33 MB) needed at most 632 MB in the browser tab, and that
is given back as soon as the work is done. Projects above 150 MB or 20,000 files are for the app.

Browsers that can't do this, and visitors who choose it, can still have a public project scanned on our server. That copy
is deleted within the hour.

## Connecting GitHub

*Connect my GitHub* lets you pick from your own projects, private ones too, reads the whole history without GitHub's limit
of 60 questions an hour, and can send the repairs back as a pull request. Nothing in your project changes until you accept
it on GitHub.

GitHub shows a short code, you type it in there, and your browser gets a key that works for eight hours at most. Only
GitHub's two answers during that step pass through our server (`rust/src/github.rs`), because GitHub doesn't give them to
web pages directly. They are not stored or logged. After that the browser talks to GitHub by itself. In the app, the same
step happens on your own computer.

This uses the GitHub App [Helper Bot Companion](https://github.com/apps/helper-bot-companion). To use one of your own,
register a [GitHub App](https://github.com/settings/apps/new) with read and write access to *Contents*, *Pull requests*
and *Workflows*, no webhook, *Enable Device Flow* ticked and *Any account* chosen, and start the server with
`HELPERBOT_GITHUB_APP=<client id>:<name in its address>`. Both are public; there is no secret to keep. If the setting is
there but empty, the button isn't shown.

## How a scan works

1. **Copy** the project and look for **exposed keys and personal data** in the files and the git history.
2. **Map** every way in, and follow where visitors' values go.
3. **Repair** what can be repaired safely, and add protection as new files: security headers, limits against
   overload, and files for your own server if you have one.
4. **Check** the copy: it still reads correctly, every page and function is still there, the settings still fit. A repair
   that would have broken something is taken back, and the checks start over.
5. **Show** the score, the graphs, what is left for you and how to fix it, and a zip of the copy with a `REPORT.md`.

Under “Every check your code went through” the results list each of these steps with what it looked at, and every kind of
file that was **not** read, with the reason.

The same project always gets the same result. No AI edits code; repairs come from fixed rules.

## Run your own website

```
cd rust
cargo run --release -- serve --addr 127.0.0.1:8080
```

A `Dockerfile` is included, and `rust/deploy/AWS.md` shows how to run it on AWS. The program holds the whole site.
The website never runs a visitor's code.

One visitor can't stop it for the others. Limits apply to open connections (at most half for one address), to slow and
silent ones, to the size of a request and its headers, to requests per minute and visitor, to scans per hour, and to how
many scans work at once. `tests/stress.py` attacks a copy of the site in eleven ways and checks that everyone else is still
served. A flood from many thousands of computers has to be stopped before it arrives, for example by Cloudflare.

## The command line

You need [Rust](https://rustup.rs) once, to build it:

```
git clone https://github.com/forstudies506-pixel/Helper-bot
cargo install --path Helper-bot/rust
helperbot                                                          # opens the app
helperbot scan     <project> [--json]                              # list findings
helperbot leaks    <project> [--json]                              # exposed keys and personal data, in files and git history
helperbot threats  <project> [--out FILE]                          # ways in, ways out, places that run code
helperbot harden   <project> [--out DIR]                           # a copy with protection added as new files
helperbot harden   <project> --apply                               # a copy with the repairs made
helperbot harden   <project> --apply --test [--install]            # and your own tests and app run in it, before and after
helperbot harden   <project> --in-place                            # add the new files to the project itself
helperbot harden   --undo <project>                                # remove what that added (if unchanged)
helperbot accuracy <folder> <answers.csv> [--show]                 # found, missed and wrong, on code with known holes
```

The repaired copy, the report and the graphs are in `helperbot-harden-out`.

## Exposed keys and data

`leaks` looks for three things, and exits with status 1 if it finds any:

- **Keys and passwords.** About 80 kinds of credential (AI, cloud, payment, hosting, chat and git services,
  database addresses, private keys) plus passwords and tokens in general, also without quotes around them: in
  settings files, requests, web addresses, notes and the files AI tools leave behind (`CLAUDE.md`, `.mcp.json`,
  `.claude/settings.local.json`, saved chats).
- **Hidden keys.** Written in base64, hex, numbers or escape codes, turned backwards, or cut into pieces that the
  code puts together again. Also inside zip, gz and tar files, spreadsheets, documents and SQLite databases,
  in lock files, and in files of any size up to 200 MB.
- **Personal data.** Lists of customers, card numbers and identity or bank numbers in data files, logs and
  databases. They are only counted; no name or number leaves the scanner. Whether the people are real can't be told.

It reads the files as they are now and every older version, on **every branch**, including commit messages and
files that were deleted. Without a connected account the website reads as many older versions as GitHub allows a visitor,
and says how many that were. Values are masked everywhere and are never tried against the
provider, so a listed key may already be dead. Keys that visitors are meant to have (a Firebase web key, Supabase's
publishable key) are not counted as leaks.

Data can also be open without any key leaking. `scan` reports Supabase tables without row level security or with a
rule that says `true`, Firebase rules that let everyone in, secrets whose name builds them into the web page
(`NEXT_PUBLIC_`, `VITE_` and others), AI calls made from the visitor's browser, and published source maps. Each comes
with the lines to add. They are never changed automatically, because closing a door can lock out the app's own users.

What it can't do: read pictures and PDF files, be sure about a password that is an ordinary word, or find every one. A
clean result is a good sign, not a proof.

`tests/leaky.py` builds a project with 97 planted leaks and 27 harmless look-alikes, and checks that every leak is
found without a false alarm. It was written along with the finder, so it guards against steps back rather than
measuring accuracy.

### How accurate is it?

Keys in the format of a known service are found by exact rules. For everything else a small model we trained ourselves
(300 decision trees, 100 KB, built into the program) rates each value that has a telling name: how likely is it that a
person would call this a real credential? It runs on your computer, and nothing is sent anywhere.

Tested once, on 81 projects that were kept apart until the end, with labels made by people
([CredData](https://github.com/Samsung/CredData)):

| | Version 1.1 | Now |
|---|---|---|
| Real passwords, keys and tokens found | 592 of 1,522 (39%) | 1,079 of 1,522 (71%) |
| Of the values people had judged, how many it reports are real | 79% | 76% |
| The same without those it marks as unlikely itself | 81% | 81% |

No finder can reach 100% here, because the labels don't agree with each other: `password = "secret123"` counts as real in
one file and as fake in the next. Plain id numbers, nonces and salts count as real there too; Helper Bot leaves them out on
purpose, because they open nothing. "Real" means that a person thought so; nobody tried the keys out.
`rust/training/` rebuilds the model and repeats the test.

## The assistant

The answer to every question comes from the scan itself: exact, instant, and shown first. An AI may add
an explanation in plain words underneath. It runs **on the visitor's own device**, in the browser, after
they choose to download it (beta: Qwen3.5 2B, 1.3 GB, or 0.8B, 0.5 GB). Questions and answers are never sent anywhere.

No language model can be trusted never to invent things, so this doesn't rely on that:

- If nothing in the scan matches the question, the AI isn't asked.
- It never answers yes/no or how-to questions, and never gives instructions. Those come from the scan.
- Everything it writes is compared with the facts it was given (`rust/src/ground.rs`). A file, number, link,
  product, command or attack that isn't in them, or a claim that something is safe or fixed, and the
  explanation is thrown away. This catches invented facts; it can't catch every badly worded sentence.
- The download is checked against its published SHA-256 before it is used.

The page uses [wllama](https://github.com/ngxson/wllama) (MIT), served by Helper Bot itself.
`HELPERBOT_DEVICE_MODELS` takes a JSON list to offer other GGUF models, or `[]` to switch this off.
`rust/device/build.sh` rebuilds the browser module after a change to the shared Rust code.

To use one model on the server for everyone instead, set any OpenAI-compatible endpoint. The same checks apply:

```
HELPERBOT_AI_URL=http://localhost:11434/v1     # e.g. Ollama
HELPERBOT_AI_MODEL=<model name>
HELPERBOT_AI_KEY=<key>                         # only if the provider needs one
```

With a hosted model, questions and the matching findings go to that provider (credentials masked) and you
pay for the use. Limits: `HELPERBOT_ASK_RATE` per visitor and `HELPERBOT_AI_HOURLY` in total, both per hour.

## Projects, settings and accounts

**Projects** lists everything you have scanned, your progress and what you did last. In Chrome or
Edge on a computer you can pick a folder on your own machine; each project then gets its own folder in it:

```
<your folder>/owner--repo/project.json                 to-do list, activity and chat
<your folder>/owner--repo/REPORT.md
<your folder>/owner--repo/repaired-copy.zip            when something could be repaired
<your folder>/owner--repo/added-files-only.zip
```

Other browsers keep projects in the browser's own storage and offer a backup file instead.

**Settings** covers colours (black and orange, or white and orange), text size, headings, movement, the
opening animation, how scans run, the assistant, what is saved, and deleting everything.

### What counts towards the score

- Findings in tests, docs, examples and copied libraries are listed apart and don't change the score
  (`rust/src/scope.rs`). Keys in a provider's own format stay in the main list, because they may be live.
- A project with a critical finding never scores above 39.
- A finding marked "check by hand" weighs like a low one. A finding that was ruled out doesn't count.
- It reads code and never runs it, so it can miss holes and can flag things that turn out to be fine.

### The second look

After the first pass, every finding is checked again and the code is searched for holes the first pass
can't see (`rust/src/trace/`). JavaScript, TypeScript, Python, PHP, Java, Ruby, Go and C# are read with real
parsers, and what a visitor types is followed through functions, classes and files until it reaches
something dangerous: SQL and NoSQL injection, commands, code, templates, XSS, file paths, redirects, server
requests (SSRF), LDAP, XPath, unsafe deserialization, XML entities, prototype pollution and slow patterns.

| Label | Meaning |
| --- | --- |
| Confirmed | The whole way from the visitor to the danger was found. The steps are listed |
| Likely | It looks wrong, but one part of the way can't be judged from the code |
| Check by hand | It depends on something outside the code |
| Ruled out | A closer look showed it is harmless. Listed with the reason, never counted |

The results also list where something could still hide: files that could only be read line by line, risky
calls whose input can't be traced, and languages it can't read. "Not a problem" takes a finding off the list;
the choice stays in the browser, and it can be undone.

### How accurate it is

Measured on code whose holes are known. The score is the share of real holes found minus the share of
harmless code wrongly flagged: 100 is perfect, 0 is a coin toss.

| Test set | Score |
| --- | --- |
| OWASP Benchmark for Java 1.2 (2,740 cases) | 89 |
| OWASP Benchmark for Python 0.1 (1,230 cases) | 89 |
| Semgrep's own rule tests, 8 languages, marked line by line | 53 |

The last set is the hardest: it finds about 6 in 10 there, and flags about 7 in 100 harmless lines. These are
whole-set numbers, and half of each set was used while building. "Trust boundary" (a visitor's value kept in the
session) isn't covered and counts as missed. To measure it yourself against an OWASP answer key:

```bash
helperbot accuracy path/to/BenchmarkPython path/to/expectedresults-0.1.csv --show
```

### Watching a scan

While a project is worked on, the page shows each step with that project's own page, files, findings, added
files and edits (`rust/src/live.rs`). Recognised keys are masked before they leave the server. If the project
has a static page, it is shown as a picture of itself: no scripts, no network, no forms, in a sandboxed frame.

### What is kept close, and what isn't

Page files carry a version in their address, so browsers keep them until they change; the page itself is
always checked. Lists use small records, and the full results of a scan are read from storage only when
opened. A reload brings back what was on screen. The downloads of the last five projects stay too, 300 MB at most, and older
versions read from GitHub are kept packed. Settings show how much that is, with a button to free it up.

### What the server keeps

- Usually nothing: the work happens in your browser. Browsers that are too old for that can use the server. It deletes its
  copy of the code as soon as the zip is packed, and the zip after about an hour, or as soon as the files are in your folder.
- To-do lists, chats, settings and accounts stay on your device. The server never receives your name or
  email. Running it yourself, `serve --data <folder>` keeps to-do lists and chats in a SQLite database on
  your machine instead, under a random key held in the browser.

### Sign in with Google (optional)

Signing in keeps each person's projects apart in a shared browser. It is not a lock: someone with
access to the computer can still read the browser's storage. To switch it on:

1. In Google Cloud Console, create an OAuth client of type **Web application**.
2. Add your site as an authorised JavaScript origin (`https://example.com`) and as an authorised redirect
   URI (`https://example.com/`, with the slash).
3. Set `HELPERBOT_GOOGLE_CLIENT_ID` to the client ID and restart. There is no client secret to store.

Google's answer comes back in the part of the address after `#`, which browsers don't send to servers. The
page checks it, keeps the name and email in the browser, and throws the rest away.

## Knowing what a project is

Helper Bot reads what a project declares and contains (dependency files, frameworks, entry points, hosting
files), never its prose, and shows its reasons. It tells apart 14 kinds, from web apps and online shops to
libraries, command-line tools, data projects, mobile apps and infrastructure code. When the evidence is thin
it says "best guess" and asks. `--profile` and `--host managed|own|unknown` override it.

## What the hardening agent adds (new files only, and only those that fit)

- **Express, Flask, FastAPI and servers on Python's own `http.server`:** security headers, a limit on failed
  logins and on floods of requests. The files need no packages, so there is nothing to install.
- **Django, Next.js:** their own security settings and headers, switched on.
- **Your own server only:** a `ufw` firewall script, a `fail2ban` jail and nginx rules. Hosts such as Vercel
  and Render handle these, so projects that run there don't get them.
- **Pages on Vercel, Netlify or Cloudflare:** headers made from what the pages really load. On Vercel you get
  your own `vercel.json` back with only the missing headers added; what you already send is never replaced.
- **Dependencies:** `dependabot.yml` and an audit workflow for the languages the project uses.
- **Terraform:** a network-ACL example that blocks the exposed admin/database ports it found.
- **Other:** `.dockerignore`, `SECURITY.md`, `.gitignore` / `.env.example` when missing, and a checklist for this kind of project.

Fixes that need a change to existing code (SQL injection, hard-coded keys, …) are **not applied**.
They go into `REPORT.md` — where, why, how, with a suggested line — and the exact edits are bundled
in a patch you review and `git apply` yourself. If you'd rather have it done, the website offers a second
download, and the command line `--apply`: a **copy** with those edits made and the added files connected.
Your own project is never touched either way. Run your tests on the copy first.

### After every repair: the self-check

Helper Bot looks at what it changed and tests the ready-made copy (`rust/src/verify.rs`):

- every changed file still reads, and every page, endpoint and function that was there is still there,
- every added file that is connected can be loaded, gives what is asked of it and clashes with no name in use,
- each repaired line still does what it did *in the place where it runs*: a key isn't moved to a server setting in
  a script that runs in the browser, a query keeps its meaning, an admin lock isn't put on when nobody has the key,
- the problem is really gone, and nothing new came with the repair,
- your settings files keep everything in them, and your pages may still load what they load now.

If a test fails, the repair that did it is found and **taken back**, and *all* tests run again from the start,
until they are clean. What was taken back, and why, is in the report and stays on your list.

The website only reads code, it never runs it. On your own computer you can go further with `--test`: two copies are
made in a temporary folder, one as it was and one repaired. Your own tests (`npm test`, `node --test`, `pytest`,
`unittest`) run in both, and your app is started in both and asked for the same pages. Whatever worked before has to
work after; if not, the repair to blame is taken back and everything starts over (`rust/src/trial.rs`). This runs
your code, so only use it on projects you trust.

### Faster, too

Text is three to five times smaller compressed. If neither the app nor its host compresses what it sends, the added
files for Express, Flask, FastAPI, Django and `http.server` do. Pages and data for someone who is signed in are left
alone, because compressing a secret next to text a visitor chose can give it away (the BREACH attack). Vercel,
Netlify, Cloudflare, GitHub Pages, Firebase and Render already compress, so nothing changes there, and the graph says so.

The graphs only show what was counted or measured. On the website the size of the front page is worked out from its
files; with `--test` it is measured, and the graphs are saved as `helperbot-hardening/before-and-after.html`.

### How the limits tell visitors apart

Behind a host such as Render or Heroku, every request reaches the app from the host's own address. Counting by
that address would treat all visitors as one person and lock everybody out after ten logins. So the visitor's
address is taken from the host's headers, and only when the request really comes from a private address, because
anyone can write those headers. Only failed logins count, so a class or an office behind one address isn't
locked out. A second, wider limit still holds when someone makes up a new address for every guess.

### Integrity hashes

For a script with an exact version on a public library host (cdnjs, unpkg, jsDelivr, jQuery, Google, Bootstrap),
Helper Bot downloads that one public file to work out its hash. The request says nothing about your project.
Set `HELPERBOT_OFFLINE=1` to switch this off.

## How “change nothing” is guaranteed

The rule is enforced by the program, not promised by it:

1. Every file is written with **exclusive-create** — the OS refuses to overwrite an existing file.
2. Every existing file is **SHA-256 hashed before and after**. If any differ, everything the run
   added is removed and the run fails.
3. **No language model touches your files.** The assistant can only talk. Every added file comes from a fixed, tested template, so
   nothing can be hallucinated.
4. The ready-made copy goes through the **self-check** above, and a repair that breaks something is taken back.
5. **The finished zip is opened again** before you get it. Every file in it is compared with the fingerprints from step 2, and
   the files we wrote are searched for the keys of your project. If anything is off, there is no download.
6. A **diff guard** independently checks any suggested patch: it may only edit lines a finding
   points at (keeping ≥70% of the original line's code), never deletes unrelated code, and rejects
   dangerous additions (eval, shell calls, secrets, outbound URLs).

## Build and test

```
cd rust
cargo build --release
cargo test          # the scanner, the add-only guarantee, undo, the diff guard, and repairs broken on purpose
```

Demo projects to try it on live under `demo/` (`vulnerable-shop`, `vulnerable-infra`).

## Licence

MIT. See `LICENSE`.
