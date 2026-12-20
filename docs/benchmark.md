# How well does HoleCheck work?

Rounds one and two, 20 December 2026. Measured on [RealVuln](https://github.com/kolega-ai/Real-Vuln-Benchmark) 4.0.0 (commit d376b96): open-source apps with known holes. We used its 66 Python and 74 JavaScript/TypeScript apps.

The score is **F3**, from 0 to 100. It counts finding holes far more than avoiding false alarms. "Right" is the share of reported findings that are on the benchmark's list. "Found" is the share of listed holes that were reported.

## Scanner alone

On 40 sealed apps, whose misses and false alarms we never looked at while improving the rules:

| | Before F3 | Now F3 | Right | Found | Target |
|---|---|---|---|---|---|
| Python (18 apps) | 24.6 | **47.5** | 69% | 46% | 35, and more than half right: **met** |
| JavaScript/TypeScript (22 apps) | 11.2 | **36.4** | 37% | 36% | 25: **met**. More than half right: **missed** |

### Round two: fewer false alarms

Same sealed apps, same benchmark, only the scanner changed:

| | Round one F3 | Now F3 | Right, before | Right, now | Target |
|---|---|---|---|---|---|
| Python | 47.5 | 47.5 | 69% | 70% | none set |
| JavaScript/TypeScript | 36.4 | **36.6** | 37% | **40%** | F3 not below 34: **met**. At least half right: **missed** |

On JavaScript practice apps, false alarms fell from 989 to 862, and correct findings from 551 to 546. We stopped there. Much of what remains looked like real problems that the benchmark doesn't list, such as a login without a limit on attempts. Hiding those would improve the score and make the product worse. We read samples, not every one.

### Problems that stop a change

The automatic check fails only on serious findings from rules that were right at least 80% of the time on practice apps:

| | Practice | Sealed | Target, sealed |
|---|---|---|---|
| Python | 96% right (268 of 278) | **97%** (104 of 107) | 80%: **met** |
| JavaScript/TypeScript | 91% right (91 of 100) | **77%** (40 of 52) | 80%: **missed** |

- The JavaScript number rests on 52 findings, so it could easily be some points higher or lower.
- These rules catch few of the listed holes: about 20% in Python and 6% in JavaScript. That is why a green check never says "safe".
- Some rules stop a change although the benchmark has no examples to judge them: open Supabase tables, keys in browser code, env files saved in git, packages with known holes, and keys with a recognisable shape such as `sk_live_...`. We rely on our sample apps and on reading the code for those.

## Full audit compared with Claude alone

These runs are from round one and were not repeated.

The same model (Claude Sonnet 5.5) and the same task, with and without HoleCheck, on 12 practice apps:

| | Claude alone F3 | HoleCheck, first try | HoleCheck, now | Right | Found |
|---|---|---|---|---|---|
| Python (6 apps) | 69.5 | 69.8 | **73.8** | 31% to 37% | 81% to 83% |
| JavaScript/TypeScript (6 apps) | 57.1 | 57.6 | **58.2** | 18% to 20% | 75% to 74% |

**The target was 10 points above Claude alone. We missed it**: 4.3 points in Python and 1.1 in JavaScript. The JavaScript difference is too small to mean anything.

HoleCheck cost about 20% more per app ($0.61 against $0.50) and took about 15% longer.

## Read these numbers with care

- The audit was improved after studying what it missed on these same 12 apps, then measured on them again. The "now" column is therefore flattering. It hasn't been run on sealed apps.
- Each app was audited once per version. Results vary between runs. Resampling the apps gives a range of 1.5 to 6.7 points in Python, and -6 to 14 in JavaScript.
- Many "wrong" findings are real holes that the benchmark doesn't list, above all in JavaScript. The true share of false alarms is lower, but we haven't measured it.
- Many of the Python holes were planted from the same templates, so sealed Python apps resemble practice apps.
- HoleCheck sessions could also run shell commands, which the plain sessions couldn't.
- Part of the gain comes from naming a weakness more exactly, not from finding a new one.
- The benchmark's author, Kolega, sells a scanner that leads its ranking.
- This measures finding holes. It doesn't measure what HoleCheck is also for: plain explanations, a clear verdict and safe fixes.

## Run it again

```bash
python3 bench/fetch.py
python3 bench/run.py scanner my-run
python3 bench/score.py my-run
```

`--sealed` shows the sealed totals. Use it only at the end of a round. AI runs use your own Claude plan or credit: see `bench/run.py`.
