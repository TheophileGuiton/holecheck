# HoleCheck

Ask your AI coding tool **"is my app safe to launch?"** and get an answer you can act on, even if you know nothing about security.

```
Not yet. 2 problems to fix first:

1. Anyone can read all your users' data
   The "profiles" table has no access rules.
   supabase/migrations/001_init.sql:12
2. Your Stripe secret key is visible in the browser
   src/lib/pay.ts:4 (key sk_live_...9f2c)

Fix both now? I'll show you each change and re-check after.
```

A small scanner catches the mechanical mistakes the same way every time. Five specialist agents then read your code to weed out false alarms, find the holes a scanner can't see, and explain what's left in plain words. Nothing changes until you say yes.

## Install

**Any supported AI tool** (Claude Code, Codex, Cursor, OpenCode and others):

```bash
npx skills add TheophileGuiton/holecheck
```

This uses the third-party [`skills`](https://github.com/vercel-labs/skills) installer, which needs Node 22.20 or newer and sends its own anonymous usage data. Set `DISABLE_TELEMETRY=1` to turn that off.

**Claude Code plugin:**

```bash
claude plugin marketplace add TheophileGuiton/holecheck
claude plugin install holecheck@holecheck
```

**Codex plugin:**

```bash
codex plugin marketplace add TheophileGuiton/holecheck
codex plugin add holecheck@holecheck
```

HoleCheck itself needs Node 20 or newer.

## Use

Open your project in your AI tool and ask:

- "Is my app safe to launch?"
- "Check my app for leaked keys"
- "Do a full security audit": slower, goes through the whole app and lists every problem it finds
- "Fix the first problem"
- "Check my code automatically": checks every change on GitHub, see below
- "Keep track of these problems" or "Give me a security report"

In Codex, if it doesn't start by itself, type `$check-app-security`.

## Check every change

HoleCheck can also run on GitHub for every push and pull request. It compares the change with the version before it, and raises only what is **new**:

- A new serious problem of a kind the scanner is rarely wrong about **stops the change**, with a note on the line.
- Other new findings are listed as worth a look.
- Problems that were already there never stop anything.

It needs only read access, and no AI key. Ask your AI tool "check my code automatically" and it shows you the file to add. So far it has run there on one private project.

Only the scanner runs here, so it sees part of the holes. Green means "no new serious problems in what it can see", not "safe".

## Remember problems

Ask to keep track, and HoleCheck saves a small history in `.holecheck/history.json`: what is open, fixed, accepted and why, or came back. It holds no code and no secrets. Problems that only the AI found go in a separate file that git ignores, because in a public project that list would help attackers.

## What it checks

| Specialist | Looks for |
|---|---|
| **Secrets** | Keys and passwords in your code, in the browser or saved in git |
| **Access and login** | Open database tables, missing login checks, users reaching each other's data |
| **Unsafe input** | Visitor text run as code, database queries, commands or HTML; unsafe file names; redirects to fake sites; fake webhooks; debug mode left on |
| **Sessions, leaks and settings** | Logins that are easy to steal or guess, reset links that never end, error details and passwords that leak, browser protections switched off |
| **Packages** | Installed npm, pnpm, yarn or Python packages with publicly known holes |

It's made for web apps in:

- **JavaScript and TypeScript**, especially Next.js, React, Express and Supabase
- **Python**, especially FastAPI, Flask and Django. You don't need to install anything extra, but HoleCheck itself still needs Node.

## What it doesn't do

- It doesn't see your live server, hosting settings or database dashboard.
- It doesn't attack your app. It reads the code.
- The scanner can't read `.vue`, `.svelte` or `.astro` files, Python notebooks or Bun lockfiles yet, or other languages such as PHP, Ruby and Go. The report says so when it finds them, and the agents read that code themselves.
- Python packages are only looked up when you name an exact version (`django==5.2.1`) or have a lockfile.
- It can miss things. A clean result means "no serious holes found in what I checked", not "secure". If you handle health data, payments or other sensitive information, also have a professional review it.

## Privacy

- There's no account and no server of ours, so we never receive your code.
- Your AI tool sends the code it reads to its own AI provider, as it does for any other task.
- The scanner sends package names and versions to [OSV.dev](https://osv.dev), a public vulnerability database. Ask for an offline check, or pass `--offline`, to turn this off.

## Tested with

| Tool | Status |
|---|---|
| Claude Code | Tested, see [results](docs/e2e-results.md) |
| Codex | Installs correctly; a full check hasn't been tested yet |
| Cursor, OpenCode and others | Should work, not tested yet |

How well it finds holes, and where it falls short: [benchmark results](docs/benchmark.md).

## Development

```bash
npm install
npm test
npm run build   # rebuilds skills/check-app-security/scripts/scan.mjs; commit the result
```

You can run the scanner alone: `node skills/check-app-security/scripts/scan.mjs <project folder>`.

## License

MIT. The scanner includes open-source libraries, listed in [THIRD_PARTY_NOTICES.txt](skills/check-app-security/THIRD_PARTY_NOTICES.txt).
