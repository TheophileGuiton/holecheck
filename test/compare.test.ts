import { execFileSync } from 'node:child_process'
import { mkdir, rename, rm, writeFile } from 'node:fs/promises'
import { dirname, join } from 'node:path'
import { describe, expect, test } from 'vitest'
import { scanSince } from '../src/compare.ts'
import { git, project } from './helpers.ts'

const commit = (root: string) => git(root, '-c', 'user.name=t', '-c', 'user.email=t@t', 'commit', '-qam', 'x', '--allow-empty')
const SQL = `const app = require('express')()\napp.get('/a', (req, res) => { db.query(\`select * from t where id = \${req.query.id}\`) })\n`
const only = { offline: true, only: ['secrets', 'access', 'input', 'settings'] as const } as never

/** Commits `before`, applies `change`, and returns the new findings. */
async function diff(before: Record<string, string>, change: (root: string) => Promise<unknown>) {
  const root = await project(before, { git: true })
  commit(root)
  await change(root)
  const { report, fresh } = await scanSince(root, 'HEAD', only)
  return { report, fresh: report.findings.filter((f) => fresh.has(f.id)).map((f) => `${f.rule} ${f.file}`), all: report.findings.length }
}
const put = (root: string, path: string, text: string) => mkdir(dirname(join(root, path)), { recursive: true }).then(() => writeFile(join(root, path), text))

describe('what is new since an earlier version', () => {
  test('a new hole is new, an old one is not', async () => {
    const r = await diff({ 'a.js': SQL }, (root) => put(root, 'b.js', `eval(location.hash)\n`))
    expect(r.fresh).toEqual(['dynamic-code b.js'])
    expect(r.all).toBeGreaterThan(1)
  })
  test('a second copy of the same hole in the same file is new', async () => {
    const r = await diff({ 'a.js': 'function f(x) { eval(x) }\n' }, (root) => put(root, 'a.js', 'function f(x) { eval(x) }\nfunction g(x) { eval(x) }\n'))
    expect(r.fresh).toEqual(['dynamic-code a.js'])
  })
  test.each([
    ['moved lines', (root: string) => put(root, 'a.js', `// one\n// two\n\n${SQL}`)],
    ['a renamed file', (root: string) => mkdir(join(root, 'src')).then(() => rename(join(root, 'a.js'), join(root, 'src/server.js')))],
    ['new formatting', (root: string) => put(root, 'a.js', SQL.replace(/'/g, '"').replace('db.query(', 'db.query(\n    ').replace('`) })', '`,\n  );\n})'))],
    ['a small edit', (root: string) => put(root, 'a.js', SQL.replace('select *', 'select id'))],
  ])('%s brings nothing new', async (_, change) => {
    const r = await diff({ 'a.js': SQL }, change)
    expect(r.all).toBeGreaterThan(0)
    expect(r.fresh).toEqual([])
  })
  test('a swapped key and a swapped route are new', async () => {
    const key = (tail: string) => `const k = 'sk_${'live'}_51HxT8vKq2LmN4pRs${tail}'\n`
    expect((await diff({ 'k.js': key('W7yZb4eC3') }, (root) => put(root, 'k.js', key('W7yZb9zQ7')))).fresh).toEqual(['secret-in-code k.js'])
    const route = (p: string) => `const app = require('express')()\napp.post('${p}', (req, res) => { db.remove(1) })\n`
    expect((await diff({ 'a.js': route('/a') }, (root) => put(root, 'a.js', route('/b')))).fresh).toEqual(['route-without-auth a.js'])
  })
  test('an env file that was already in git is not new', async () => {
    expect((await diff({ '.env': 'DB_PASSWORD=hunter2hunter2\n', 'a.js': '1' }, async () => {})).fresh).toEqual([])
  })
  test('works from a folder inside the repository', async () => {
    const root = await project({ 'web/a.js': SQL }, { git: true })
    commit(root)
    const { report, fresh } = await scanSince(join(root, 'web'), 'HEAD', only)
    expect(report.findings.length).toBeGreaterThan(0)
    expect(fresh.size).toBe(0)
  })
  test('refuses something that is not a commit', async () => {
    const root = await project({ 'a.js': SQL }, { git: true })
    commit(root)
    await expect(scanSince(root, '--output=/tmp/x', only)).rejects.toThrow(/not a commit/)
  })
})

const SCAN = join(import.meta.dirname, '../skills/check-app-security/scripts/scan.mjs')
function action(root: string, event: object, name: string, ...args: string[]) {
  const dir = execFileSync('mktemp', ['-d'], { encoding: 'utf8' }).trim()
  execFileSync('bash', ['-c', `cat > ${dir}/e.json`], { input: JSON.stringify(event) })
  const env = { ...process.env, GITHUB_EVENT_PATH: `${dir}/e.json`, GITHUB_EVENT_NAME: name, GITHUB_STEP_SUMMARY: `${dir}/s.md` }
  let code = 0, out = ''
  try { out = execFileSync('node', [SCAN, root, '--offline', '--github', ...args], { env, encoding: 'utf8' }) } catch (e) { code = (e as { status: number }).status; out = (e as { stdout: string }).stdout }
  return { code, out, summary: execFileSync('cat', [`${dir}/s.md`], { encoding: 'utf8' }) }
}
const sha = (root: string) => execFileSync('git', ['rev-parse', 'HEAD'], { cwd: root, encoding: 'utf8' }).trim()

describe('GitHub check', () => {
  const setup = async (files: Record<string, string>, next: Record<string, string>) => {
    const root = await project(files, { git: true })
    commit(root)
    const before = sha(root)
    for (const [p, t] of Object.entries(next)) await put(root, p, t)
    git(root, 'add', '-A')
    commit(root)
    return { root, before }
  }
  const EVAL = `const cp = require('child_process')\nconst app = require('express')()\napp.get('/health', (req, res) => { cp.exec('ls ' + req.query.d) })\n`

  test('a new serious problem from a sure rule fails, with a note on its line', async () => {
    const { root, before } = await setup({ 'a.js': '1' }, { 'b.js': EVAL })
    const r = action(root, { before }, 'push')
    expect(r.code).toBe(1)
    expect(r.out).toMatch(/^::error file=b\.js,line=3,title=/m)
    expect(r.summary).toContain('1 new serious problem')
    expect(action(root, { pull_request: { base: { sha: before } } }, 'pull_request').code).toBe(1)
    expect(action(root, { before }, 'push', '--never-fail').code).toBe(0)
  })
  test('old problems never fail', async () => {
    const { root, before } = await setup({ 'b.js': EVAL }, { 'a.js': '1' })
    const r = action(root, { before }, 'push')
    expect(r.code).toBe(0)
    expect(r.out).not.toContain('::error')
    expect(r.summary).toMatch(/already there/)
    expect(r.summary).not.toMatch(/\b(?:is|app) (?:safe|secure)\b/i)
  })
  test.each([['a first push', '0'.repeat(40)], ['a missing commit', 'a'.repeat(40)]])('%s lists, says why and does not fail', async (_, before) => {
    const { root } = await setup({ 'a.js': '1' }, { 'b.js': EVAL })
    const r = action(root, { before }, 'push')
    expect(r.code).toBe(0)
    expect(r.summary).toContain('Nothing to compare with')
  })
  test('file names and code cannot forge a note or page code', async () => {
    const name = 'x,line=9::evil\n::error::pwned <img src=x>.js'
    const { root, before } = await setup({ 'a.js': '1' }, { [name]: EVAL })
    const r = action(root, { before }, 'push')
    expect(r.code).toBe(1)
    expect(r.out.split('\n').filter((l) => /^::error/.test(l))).toHaveLength(1)
    expect(r.out).toContain('%0A')
    expect(r.summary).not.toContain('<img')
  })
  test('a problem accepted in the same change still fails; accepted before, it does not', async () => {
    const { root, before } = await setup({ 'a.js': '1' }, { 'b.js': EVAL })
    const report = JSON.parse(execFileSync('node', [SCAN, root, '--offline'], { encoding: 'utf8' }))
    const id = report.findings.find((f: { rule: string }) => f.rule === 'shell-with-variable').id
    execFileSync('node', [SCAN, root, '--offline', '--accept', id, '--reason', 'only we can reach it'])
    git(root, 'add', '-A')
    commit(root)
    const same = action(root, { before }, 'push')
    expect(same.code).toBe(1)
    expect(same.summary).toContain('only we can reach it')
    await rm(join(root, 'b.js'))
    git(root, 'add', '-A')
    commit(root)
    const later = sha(root)
    await put(root, 'b.js', EVAL)
    git(root, 'add', '-A')
    commit(root)
    expect(action(root, { before: later }, 'push').code).toBe(0)
  })
})
