import { execFileSync, spawnSync } from 'node:child_process'
import { cpSync, mkdtempSync, readFileSync, writeFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, test } from 'vitest'
import { parse } from 'yaml'
import { makeFixture } from '../scripts/make-fixture.mjs'

/** Runs the very step from action.yml, on real repositories and clones on disk. */
const repo = join(import.meta.dirname, '..')
const step = parse(readFileSync(join(repo, 'action.yml'), 'utf8')).runs.steps[0].run as string
const temp = () => mkdtempSync(join(tmpdir(), 'holecheck-action-'))
const git = (cwd: string, ...args: string[]) =>
  execFileSync('git', ['-c', 'user.name=t', '-c', 'user.email=t@t', ...args], { cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim()
const commit = (cwd: string, files: Record<string, string>) => {
  for (const [path, text] of Object.entries(files)) writeFileSync(join(cwd, path), text)
  git(cwd, 'add', '-A')
  git(cwd, 'commit', '-qm', 'x')
  return git(cwd, 'rev-parse', 'HEAD')
}
const start = (files: Record<string, string>) => {
  const dir = temp()
  git(dir, 'init', '-q', '-b', 'main')
  return { dir, first: commit(dir, files) }
}
const clone = (from: string, branch: string, ...args: string[]) => {
  const dir = temp()
  git(dir, 'clone', '-q', '--branch', branch, ...args, `file://${from}`, '.')
  return dir
}
function act(workspace: string, event: object, inputs: Record<string, string> = {}) {
  const dir = temp()
  writeFileSync(join(dir, 'event.json'), JSON.stringify(event))
  writeFileSync(join(dir, 'summary.md'), '')
  const r = spawnSync('bash', ['--noprofile', '--norc', '-eo', 'pipefail', '-c', step], {
    encoding: 'utf8',
    env: {
      ...process.env, FOLDER: '.', NEVER_FAIL: 'false', OFFLINE: 'true', SCANNER: join(repo, 'skills/check-app-security/scripts/scan.mjs'),
      GITHUB_WORKSPACE: workspace, GITHUB_EVENT_PATH: join(dir, 'event.json'), GITHUB_STEP_SUMMARY: join(dir, 'summary.md'), ...inputs,
    },
  })
  return { code: r.status, out: r.stdout, summary: readFileSync(join(dir, 'summary.md'), 'utf8') }
}

const HOLE = `const cp = require('child_process')\nconst app = require('express')()\napp.get('/health', (req, res) => { cp.exec('ls ' + req.query.d) })\n`

describe('the GitHub action', () => {
  test.each([
    ['leaky-next-supabase', 1], ['leaky-fastapi', 1], ['unsafe-express', 1], ['unsafe-flask', 1], ['clean-next', 0], ['clean-django', 0],
  ])('adding %s to an empty repository ends with %i', (name, code) => {
    const app = temp()
    makeFixture(name, app)
    const { dir, first } = start({ 'README.md': 'x' })
    cpSync(app, dir, { recursive: true, filter: (p) => !p.startsWith(join(app, '.git/')) && p !== join(app, '.git') })
    git(dir, 'add', '-fA')
    git(dir, 'commit', '-qm', 'the app')
    const r = act(dir, { before: first })
    expect(r.summary).not.toContain("Couldn't finish")
    expect(r.code).toBe(code)
  })

  test('a pull request is blamed for its own hole only', () => {
    const { dir, first } = start({ 'a.js': '1\n' })
    git(dir, 'checkout', '-qb', 'feature')
    commit(dir, { 'bad.js': HOLE })
    git(dir, 'checkout', '-q', 'main')
    const base = commit(dir, { 'other.js': HOLE })
    // GitHub checks out the branch already merged with main.
    const copy = clone(dir, 'feature')
    git(copy, 'merge', '-q', '--no-edit', 'origin/main')
    const r = act(copy, { pull_request: { base: { sha: base } } })
    expect(r.code).toBe(1)
    expect(r.out).toContain('bad.js')
    expect(r.out).not.toContain('other.js')
    expect(act(copy, { pull_request: { base: { sha: base } } }, { NEVER_FAIL: 'true' }).code).toBe(0)

    const shallow = act(clone(dir, 'feature', '--depth=1'), { pull_request: { base: { sha: base } } })
    expect(shallow).toMatchObject({ code: 0, summary: expect.stringContaining('fetch-depth') })
    expect(act(clone(dir, 'feature'), { before: '0'.repeat(40), repository: { default_branch: 'main' } }).code).toBe(1)

    const lost = git(dir, 'rev-parse', 'feature')
    git(dir, 'checkout', '-q', 'feature')
    git(dir, 'reset', '-q', '--hard', first)
    commit(dir, { 'ok.js': '2\n' })
    expect(act(clone(dir, 'feature', '--single-branch'), { before: lost })).toMatchObject({ code: 0, summary: expect.stringContaining('Nothing to compare with') })
  })

  test('a recognised live key stops a change, a guess or a test key does not', () => {
    const key = `const k = 'sk_${'live'}_51HxT8vKq2LmN4pRsW7yZb4eC3'\n`
    const { dir, first } = start({ 'a.js': '1\n' })
    const one = commit(dir, { 'pay.js': key })
    const r = act(dir, { before: first })
    expect(r.code).toBe(1)
    expect(r.out + r.summary).not.toContain('51HxT8vKq2')
    execFileSync('mkdir', [join(dir, 'tests')])
    commit(dir, { 'tests/pay.js': key, 'db.js': `const url = 'postgres://app:Tr0ub4dor@db.shop.dev/x'\nconst password = 'Tr0ub4dor'\n` })
    const later = act(dir, { before: one })
    expect(later.code).toBe(0)
    expect(later.summary).toContain('worth a look')
  })

  test('an app in a subfolder, and folders that do not exist', () => {
    const { dir, first } = start({ 'README.md': 'x' })
    execFileSync('mkdir', [join(dir, 'web')])
    commit(dir, { 'web/bad.js': HOLE })
    expect(act(dir, { before: first }, { FOLDER: 'web' }).code).toBe(1)
    const marker = join(temp(), 'ran')
    expect(act(dir, { before: first }, { FOLDER: `$(touch ${marker})` }).code).toBe(2)
    expect(() => readFileSync(marker)).toThrow()
  })

  test('says in plain sight when a change makes a file unreadable', () => {
    const { dir, first } = start({ 'a.js': '1\n', 'old.js': '}}} not code' })
    commit(dir, { 'a.js': `${HOLE}}}} not code` })
    const r = act(dir, { before: first })
    const visible = r.summary.split('<details>')[0]!
    expect(visible).toContain("couldn't be read")
    expect(visible).toContain('a.js')
    expect(visible).not.toContain('old.js')
    expect(r.out).toMatch(/^::warning file=a\.js/m)
  })
})
