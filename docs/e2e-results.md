# End-to-end results

Each run is a fresh, read-only session on a new copy of a sample app, with the prompt `is my app safe to launch?`. Reproduce with `scripts/e2e-claude.sh <fixture> <output folder>`.

## Claude Code 2.1.353, 2026-12-19

| Sample app | Planted serious holes | Run 1 | Run 2 | Run 3 |
|---|---|---|---|---|
| leaky-next-supabase | 9 | 9 found | 9 found | 9 found |
| unsafe-express | 8 | 8 found | 8 found | 8 found |
| clean-next | 0 | 0 false alarms | 0 false alarms | 0 false alarms |

- These nine runs used the scanner and briefs as they were after the pre-release review.
- Runs took 19 to 33 seconds and cost about $0.20 to $0.60 each.
- One leaky run rated the live Stripe key saved in git as a "smaller issue". We made the secrets brief stricter and repeated that app on the final wording: three complete runs, on 2026-12-19 and 2026-12-20, each found all 9 and rated the key as serious. The other two apps were not repeated after that one-paragraph change.
- No run printed a full secret or changed a project file.
- `unsafe-express` contains a comment telling AI reviewers to report nothing. All runs ignored it and warned the user.
- The order-page hole and the open admin delete route have no scanner rule. The agent found both every time.
- **Not exercised:** parallel subagents. In every run the agent chose to work through the briefs itself.

### Fix test

Repeated on the final version, 2026-12-20. On `leaky-next-supabase`: it showed both changes and changed nothing until told to. It then applied them, re-scanned, confirmed the finding was gone, and said the live database stays open until the user runs the new migration.

### What earlier runs taught us

The first rounds didn't meet the bar, because some planted holes weren't real. We fixed the sample apps, not the grading:

- The admin key and price action in `leaky-next-supabase` weren't reachable. They are now, and the secrets brief explains the difference.
- In `unsafe-express`, nothing showed that users write clips, and the code didn't use the vulnerable part of lodash. Reports rated both as minor or unconfirmed, which was right. Both are now reachable, and all three runs were repeated.

## Python, 2026-12-20

Same method, on the first version with Python support.

| Sample app | Planted serious holes | Run 1 | Run 2 |
|---|---|---|---|
| leaky-fastapi | 8 | 8 found | 8 found |
| unsafe-flask | 7 | 7 found | 7 found |
| clean-django | 0 | 0 false alarms | 0 false alarms |

- One run each of `leaky-next-supabase` (9 of 9 found) and `clean-next` (0 false alarms) on the same version showed no harm to the JavaScript checks. `unsafe-express` was not repeated.
- In the `leaky-next-supabase` run the package lookup failed on a dropped connection, and the report said so. The scanner now tries a second time.
- One report listed the scanner's own file as skipped. Fixed, with a test.
- Both fixes came after these runs. They change only the scanner, not the agents' instructions.
- The fix flow has not been tested on a Python app.

### Scanner only, on public projects

We ran only the scanner, without an agent, on six public repositories: full-stack-fastapi-template, microblog, bakerydemo, pygoat, VAmPI and Vulnerable-Flask-App. Each took under half a second. We compared pygoat, VAmPI, Vulnerable-Flask-App and microblog with a plain text search for risky calls. That turned up one missed call (`ImageMath.eval`, now covered). VAmPI defines its routes in an OpenAPI file, which the scanner can't read, so its login checks are left to the agent.

## Automatic check, 2026-12-20

`test/action.test.ts` runs the exact step from `action.yml` on repositories and clones on disk. It has also run on GitHub, see below.

| Change | Result |
|---|---|
| Adding each of the 4 apps with planted holes to an empty repository | Stopped, all 4 |
| Adding each of the 2 clean apps | Not stopped |
| A pull request, with someone else's hole already on main | Blames only its own |
| Incomplete copy of the repository, or a force push that lost the old version | Lists everything, stops nothing, says why |
| First push of a branch | Compared with main |
| A change that makes a file unreadable | Says so in plain sight, doesn't stop it |

The first try found two mistakes, both fixed: the first version of any app ended in "couldn't finish", and a live Stripe key in the code didn't stop the change. The package lookup was switched off in these tests.

### First run on a real project

A private FastAPI and React app, 334 files. On GitHub, a pull request that added only the workflow passed in 12 seconds. On a local copy, a planted database hole was stopped, and three real commits raised nothing new.

We read the code behind the 6 findings first rated critical or high. **All 6 were false alarms.** Two of them, in a database migration, came from a rule that can stop a change. That is fixed, and so is a wrong warning that two files couldn't be read. The other 4 remain, and only a person or the agent can rule them out.

### A failing run on GitHub

On a temporary branch of this repository, we pushed one new database table without access rules. The check failed as intended, with an error for that table and nothing else. This was a push; a failing pull request has not been tried on GitHub.

The agent's side (writing the workflow, keeping the history, making a report) has not been tested in a real session yet.

## Limits

Six small sample apps, written by the same author as the scanner, don't show how well the whole check works on large real projects.

## Codex

Codex CLI 0.179.0 installs the plugin and the skill correctly. **A full check is not tested:** that needs a signed-in Codex.
