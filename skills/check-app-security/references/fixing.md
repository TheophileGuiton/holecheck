# Fixing

Fix one problem at a time, worst first. The user may not be able to spot a mistake in your change, so prove it works.

## Before the first fix

Run `git status`. If there is no git, or there are uncommitted changes, tell the user they have no clean way back and offer to save their current work in a commit first. Don't commit without their yes.

## For each problem

1. **Explain** in one or two plain sentences what will change and whether users will notice.
2. **Show** the change, with secrets shortened.
3. **Ask**, unless the user already agreed to this specific fix after seeing it.
4. **Apply** the smallest change that closes the hole. Don't tidy up other code.
5. **Test:** run the project's own tests, type check or build if it has them. If something breaks because of your change, repair it or undo your change, and say which.
6. **Re-check:** run the scanner again and look at every finding for this rule and file. None may describe the same code. Don't rely on the `id` alone: editing a line can change it while the hole stays open. Then re-read the code path and repeat the abuse in your head: does it still work? Problems the scanner didn't find need this second step most.
7. **Report:** say "fixed" only if step 6 passed. Otherwise say exactly what is left.

If the project has a `.holecheck` folder, update the history as described in `automatic-checks.md`.

Never make a finding disappear by hiding it, such as renaming a function so the scanner misses it.

## Leaked keys

Removing a key from the code does not make it safe. Anyone who copied it can still use it, and git history keeps it.

1. Move the key to an environment variable used only on the server.
2. Tell the user to create a new key at the provider, put it in their host's settings, then switch off the old one. Only they can do this. Never say it has been done unless they tell you so.
3. Until then, describe the problem as "removed from the code, **key still needs replacing**", not "fixed".

If an `.env` file is saved in git, adding it to `.gitignore` is not enough, because git keeps tracking it. Also run `git rm --cached .env`, which leaves the file on disk. Every secret in it needs replacing.

Don't rewrite git history. It's risky, and replacing the key makes the old one useless.

If the leaked key signs logins (`SECRET_KEY`, a JWT secret), changing it logs everyone out. Say so first. Make the app refuse to start without the variable, such as `os.environ["SECRET_KEY"]`, with no fallback.

## Access rules in the database

- Write a **new** migration file. Never edit one that may already have run.
- Never run it against a database. Give the user the command or the place to paste it, and say the hole stays open until they do.
- Turning on row-level security with no rules blocks everyone, which can break the app. Add the rules the app needs in the same migration, based on how the code uses the table.

## Package upgrades

Use the project's own package manager (for Python: uv, Poetry, Pipenv, or the version in `requirements.txt`). Upgrade only the affected package. For a new major version, warn first and check its upgrade notes.

## At the end

Summarise what is fixed, what the user must still do themselves as a numbered list, and what is left. A leaked key that hasn't been replaced and a database rule that hasn't been applied are still open, even though the code is done. Give the verdict "No serious holes found in what I checked" only when nothing serious is left, including the user's own steps.
