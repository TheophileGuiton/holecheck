import { execFileSync } from 'node:child_process'
import { existsSync } from 'node:fs'
import { readFile, rename, rm, writeFile } from 'node:fs/promises'
import { join } from 'node:path'
import { describe, expect, test } from 'vitest'
import { project } from './helpers.ts'

const SCAN = join(import.meta.dirname, '../skills/check-app-security/scripts/scan.mjs')
const run = (root: string, day: string, ...args: string[]) =>
  execFileSync('node', [SCAN, root, '--offline', ...args], { encoding: 'utf8', env: { ...process.env, HOLECHECK_TODAY: day }, stdio: ['ignore', 'pipe', 'pipe'] })
const saved = async (root: string) => JSON.parse(await readFile(join(root, '.holecheck/history.json'), 'utf8')).problems as Record<string, string>[]
const brief = (p: Record<string, string>) => `${p.rule} ${p.status} ${p.firstSeen}`
const EVAL = 'function f(x) { eval(x) }\n'

describe('history', () => {
  test('a plain scan writes nothing', async () => {
    const root = await project({ 'a.js': EVAL })
    run(root, '2026-01-01')
    expect(existsSync(join(root, '.holecheck'))).toBe(false)
  })
  test('open, fixed, came back', async () => {
    const root = await project({ 'a.js': EVAL })
    run(root, '2026-01-01', '--save')
    expect((await saved(root)).map(brief)).toEqual(['dynamic-code open 2026-01-01'])
    await writeFile(join(root, 'a.js'), 'f()\n')
    run(root, '2026-01-02', '--save')
    expect((await saved(root)).map((p) => [p.status, p.changed])).toEqual([['fixed', '2026-01-02']])
    await writeFile(join(root, 'a.js'), EVAL)
    run(root, '2026-01-03', '--save')
    expect((await saved(root)).map((p) => [p.status, p.firstSeen, p.changed])).toEqual([['came back', '2026-01-01', '2026-01-03']])
  })
  test('a renamed file stays the same problem, a deleted one is removed', async () => {
    const root = await project({ 'a.js': EVAL, 'z.js': '1' })
    run(root, '2026-01-01', '--save')
    await rename(join(root, 'a.js'), join(root, 'b.js'))
    run(root, '2026-01-02', '--save')
    expect((await saved(root)).map((p) => `${p.file} ${p.status} ${p.firstSeen}`)).toEqual(['b.js open 2026-01-01'])
    await rm(join(root, 'b.js'))
    run(root, '2026-01-03', '--save')
    expect((await saved(root)).map((p) => p.status)).toEqual(['removed'])
  })
  test('not called fixed when the file or the check was not read', async () => {
    const root = await project({ 'a.js': EVAL, 'z.js': '1' })
    run(root, '2026-01-01', '--save')
    await writeFile(join(root, 'a.js'), `${EVAL}}}} not code`)
    run(root, '2026-01-02', '--save')
    expect((await saved(root)).map((p) => p.status)).toEqual(['open'])
    await writeFile(join(root, 'a.js'), '1')
    run(root, '2026-01-02', '--save', '--only', 'secrets')
    expect((await saved(root)).map((p) => p.status)).toEqual(['open'])
  })
  test('accepting needs a reason and a known id, and ends when the code changes', async () => {
    const root = await project({ 'a.js': EVAL })
    run(root, '2026-01-01', '--save')
    const { id } = (await saved(root))[0]!
    expect(() => run(root, '2026-01-01', '--accept', id!)).toThrow()
    expect(() => run(root, '2026-01-01', '--accept', 'nope', '--reason', 'x')).toThrow()
    run(root, '2026-01-01', '--accept', id!, '--reason', 'only admins')
    run(root, '2026-01-02', '--save')
    expect((await saved(root)).map((p) => [p.status, p.reason])).toEqual([['accepted', 'only admins']])
    await writeFile(join(root, 'a.js'), 'function f(x) { eval(x + other + more) }\n')
    run(root, '2026-01-03', '--save')
    expect((await saved(root)).filter((p) => p.status === 'open')).toHaveLength(1)
  })
  test('holds no code, and keeps what the agent found out of git', async () => {
    const root = await project({ 'a.js': EVAL }, { git: true })
    await writeFile(join(root, 'found.json'), JSON.stringify([{ file: 'a.js', line: 1, severity: 'high', plainProblem: 'Anyone can read orders' }]))
    run(root, '2026-01-01', '--save', '--found', join(root, 'found.json'))
    expect(await readFile(join(root, '.holecheck/history.json'), 'utf8')).not.toMatch(/eval|orders/)
    expect(await readFile(join(root, '.holecheck/private.json'), 'utf8')).toContain('Anyone can read orders')
    expect(() => execFileSync('git', ['check-ignore', '-q', '.holecheck/private.json'], { cwd: root })).not.toThrow()
    expect(() => execFileSync('git', ['check-ignore', '-q', '.holecheck/history.json'], { cwd: root })).toThrow()
  })
  test('report names what is open, fixed and accepted, and promises nothing', async () => {
    const root = await project({ 'a.js': EVAL, 'b.js': EVAL })
    run(root, '2026-01-01', '--save')
    await writeFile(join(root, 'b.js'), '1')
    const { id } = (await saved(root)).find((p) => p.file === 'a.js')!
    run(root, '2026-01-02', '--accept', id!, '--reason', 'only admins')
    await writeFile(join(root, 'found.json'), JSON.stringify([{ file: 'a.js', line: 1, severity: 'high', plainProblem: 'Anyone can read orders' }]))
    run(root, '2026-01-02', '--found', join(root, 'found.json'))
    const open = JSON.parse(await readFile(join(root, '.holecheck/private.json'), 'utf8')).problems[0]
    const text = run(root, '2026-01-03', '--report')
    expect(text).toContain('Anyone can read orders')
    expect(text).toContain('only admins')
    expect(text).toMatch(/Fixed[\s\S]*b\.js/)
    expect(text).toMatch(/not a promise/i)
    expect(text).not.toMatch(/certified|is secure|is safe/i)
    run(root, '2026-01-04', '--fixed', open.id)
    expect(JSON.parse(await readFile(join(root, '.holecheck/private.json'), 'utf8')).problems[0].status).toBe('fixed')
  })
  test('a broken history file is never overwritten', async () => {
    const root = await project({ 'a.js': EVAL, '.holecheck/history.json': '<<<<<<< mine' })
    expect(() => run(root, '2026-01-01', '--save')).toThrow()
    expect(await readFile(join(root, '.holecheck/history.json'), 'utf8')).toBe('<<<<<<< mine')
  })
})
