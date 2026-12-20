import { readFile, stat } from 'node:fs/promises'
import { basename, resolve } from 'node:path'
import { parseArgs } from 'node:util'
import { scanSince } from './compare.ts'
import { loadProject } from './files.ts'
import { comesAfter, judge, tell } from './github.ts'
import { accept, addPrivate, markFixed, readText, report as makeReport, save } from './history.ts'
import { scanProject } from './scan.ts'
import { asText } from './text.ts'
import { CATEGORIES, type Category } from './types.ts'

const USAGE = `Usage: node scan.mjs <project folder> [--only ${CATEGORIES.join(',')}] [--offline] [--text]
  --since <commit>             mark what is new since that commit
  --save                       update .holecheck/history.json
  --accept <id> --reason <why> keep a problem on purpose
  --found <file>               add problems the agent confirmed (a JSON list) to .holecheck/private.json
  --fixed <id>                 mark one of those as fixed
  --report                     update the history and print a readable report
  --github [--never-fail]      check a change inside GitHub Actions`

async function main(): Promise<number> {
  const text = { type: 'string' } as const
  const flag = { type: 'boolean', default: false } as const
  const { values, positionals } = parseArgs({
    allowPositionals: true,
    options: { only: text, offline: flag, text: flag, since: text, save: flag, accept: text, reason: text, found: text, fixed: text, report: flag, github: flag, 'never-fail': flag },
  })
  if (positionals.length !== 1) throw new Error('expected one project folder')
  const root = resolve(positionals[0]!)
  const info = await stat(root).catch(() => null)
  if (!info?.isDirectory()) throw new Error(`not a folder: ${root}`)

  const only = values.only?.split(',') as Category[] | undefined
  const unknown = only?.find((c) => !CATEGORIES.includes(c))
  if (unknown !== undefined) throw new Error(`unknown check: ${unknown}`)
  const options = { only, offline: values.offline }

  if (values.github) {
    const start = await comesAfter(root)
    const change = 'commit' in start ? await scanSince(root, start.commit, options) : start
    const report = 'report' in change ? change.report : await scanProject(await loadProject(root), options)
    const outcome = judge(report, change, await readText(root, 'history.json'), values['never-fail'])
    await tell(outcome)
    return outcome.code
  }
  if (values.accept !== undefined && !values.reason?.trim()) throw new Error('--accept needs --reason')
  if (values.found !== undefined) await addPrivate(root, await readFile(values.found, 'utf8'))
  if (values.fixed !== undefined) await markFixed(root, values.fixed)

  if (values.since !== undefined) {
    const { report, fresh } = await scanSince(root, values.since, options)
    const marked = { ...report, findings: report.findings.map((f) => ({ ...f, new: fresh.has(f.id) })) }
    process.stdout.write(values.text ? asText({ ...report, findings: report.findings.filter((f) => fresh.has(f.id)) }).replace('Candidates:', 'New candidates:') : `${JSON.stringify(marked, null, 2)}\n`)
    return report.incomplete ? 2 : 0
  }

  const loaded = await loadProject(root)
  const report = await scanProject(loaded, options)
  const changes = values.save || values.report || values.accept !== undefined
  let problems = changes ? await save(root, report, new Set(loaded.project.files.map((f) => f.path))) : []
  if (values.accept !== undefined) problems = await accept(root, values.accept, values.reason!)
  process.stdout.write(values.report ? await makeReport(root, report, problems, basename(root)) : values.text ? asText(report) : `${JSON.stringify(report, null, 2)}\n`)
  return report.incomplete ? 2 : 0
}

main().then(
  (code) => { process.exitCode = code },
  (e: Error) => {
    process.stderr.write(`${e.message}\n${USAGE}\n`)
    process.exitCode = 2
  },
)
