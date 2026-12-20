# Automatic checks, history and report

Three things the user can ask for. Each one writes files into their project, so say what you will write and get a yes first. `scan.mjs` below means the scanner's full path, as in step 2 of `SKILL.md`.

## Check every code change on GitHub

For "check my code automatically". It runs only the scanner: no AI, no key, no cost beyond GitHub's own minutes. It works only for projects on GitHub.

1. Find out where HoleCheck is published, as `account/repository`: the address this skill was installed from. **If you don't know it, ask. Never guess:** a wrong address would run a stranger's code. If it isn't published on GitHub yet, say the automatic check can't be used yet, and stop.
2. Show the user this file, filled in, and say it goes in `.github/workflows/holecheck.yml`. Use the full id of a commit you looked up, not a branch name, so that the code can't change without them knowing.

```yaml
name: HoleCheck
on:
  push:
  pull_request:
permissions:
  contents: read
jobs:
  holecheck:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0 # the check compares with the version before the change
      - uses: ACCOUNT/REPOSITORY@FULL_COMMIT_ID
```

Optional, under `with:` of the last step: `folder: web` when the app is in a subfolder, `never-fail: true` to only tell and never stop a change, `offline: true` to skip the package lookup.

3. After a yes, write the file. Don't commit or push unless they ask.

Explain what to expect:

- **Stops the change:** a new, serious problem of a kind the scanner is rarely wrong about.
- **Only mentioned:** every other new finding. These can be false alarms.
- **Never stops anything:** what was already there.
- A green result means "no new serious problems in what it can see". It sees only part of the holes, so it doesn't replace a full check.

To see the same thing on their computer, before pushing: `node scan.mjs <project root> --since <commit>`. Findings with `"new": true` weren't there in that commit.

## Remember problems

For "keep track of this", or when `.holecheck/` already exists.

| When | Run |
|---|---|
| After a check or a fix | `node scan.mjs <project root> --save` |
| You confirmed problems the scanner didn't find | `node scan.mjs <project root> --save --found <file>` |
| You fixed one of those, and checked that it's gone | `node scan.mjs <project root> --fixed <id>` |
| The user decides to live with a problem the scanner found | `node scan.mjs <project root> --accept <id> --reason "<why>"` |

- `<file>` is a JSON list of the confirmed `new-…` items from step 3 of `SKILL.md`. Write it to a temporary folder outside the project, and delete it afterwards.
- Their ids are in `.holecheck/private.json` and start with `own-`.
- `history.json` holds no code and no secrets, and belongs in git. `private.json` lists holes nobody else has spotted yet. Git ignores it, so it stays on this computer. **Never commit it or copy its content into a shared file.**
- `--save` marks a problem as fixed when the scanner no longer finds it. That isn't proof: still follow the re-check in `fixing.md`.
- **Accepting is the user's decision, never yours.** Say what could happen, and use the reason they give. Never accept a problem to turn a check green. If the code changes, the problem opens again.
- If the scanner says a history file can't be read, show the user. Don't delete it yourself.

## Security report

For "give me a security report", run `node scan.mjs <project root> --report`. It updates the history and prints one page: what is open, fixed and accepted, and what wasn't checked.

- Run the normal check first if you haven't, and save what you confirmed with `--found`. Otherwise the report knows only what the scanner found, marked "not yet confirmed".
- It includes the private problems. Say so before the user shares it or puts it in a public place.
- Don't soften it, and don't add words such as "secure", "safe" or "certified".
