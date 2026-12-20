import { spawnSync } from 'node:child_process'
import { symlink, writeFile } from 'node:fs/promises'
import { existsSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, test } from 'vitest'
import { parse } from '../src/ast.ts'
import { loadProject } from '../src/files.ts'
import { makeFinding, redact } from '../src/finding.ts'
import { scan } from '../src/scan.ts'
import type { Check } from '../src/types.ts'
import { git, project } from './helpers.ts'

const paths = async (root: string) => (await loadProject(root)).project.files.map((f) => f.path)
const base = { rule: 'raw-html', category: 'input', severity: 'high', file: 'a.js', evidence: 'eval(x)', needsReview: true } as const
const none: Check = async () => ({ findings: [], skipped: [] })
const quiet = { secrets: none, access: none, input: none, packages: none }

describe('files', () => {
  test('respects gitignore', async () => {
    const root = await project({ '.gitignore': 'out/', 'out/a.js': '1', 'src/a.js': '1' }, { git: true })
    const p = await paths(root)
    expect(p).toContain('src/a.js')
    expect(p).not.toContain('out/a.js')
  })

  test('keeps ignored env files but does not call them tracked', async () => {
    const root = await project({ '.gitignore': '.env*', '.env.local': 'A=1', 'a.js': '1' }, { git: true })
    const { project: p } = await loadProject(root)
    expect(p.files.map((f) => f.path)).toContain('.env.local')
    expect(p.tracked!.has('.env.local')).toBe(false)
    expect(p.tracked!.has('a.js')).toBe(true)
  })

  test('works without git in a path with spaces', async () => {
    const root = await project({ 'src/a.js': '1' }, { dirName: 'my app' })
    const { project: p } = await loadProject(root)
    expect(p.files.map((f) => f.path)).toEqual(['src/a.js'])
    expect(p.tracked).toBeNull()
  })

  test.each([true, false])('always skips dependencies and build output (git: %s)', async (useGit) => {
    const root = await project(
      { 'node_modules/x/i.js': '1', '.next/a.js': '1', 'dist/a.js': '1', 'a.js': '1' }, { git: useGit })
    expect(await paths(root)).toEqual(['a.js'])
  })

  test('skips big and minified files with a reason', async () => {
    const root = await project({ 'big.js': '//\n'.repeat(400_000), 'min.js': 'a;'.repeat(2501), 'a.js': '1' })
    const { project: p, skipped } = await loadProject(root)
    expect(p.files.map((f) => f.path)).toEqual(['a.js'])
    expect(skipped.map((s) => s.what).sort()).toEqual(['big.js', 'min.js'])
    expect(skipped.every((s) => s.reason.length > 0)).toBe(true)
  })

  test('reads lockfiles however large', async () => {
    const root = await project({ 'package-lock.json': JSON.stringify({ pad: 'x'.repeat(1_200_000) }) })
    expect(await paths(root)).toEqual(['package-lock.json'])
  })

  test.each([true, false])('does not follow symlinks out of the project (git: %s)', async (useGit) => {
    const outside = await project({ 'secret.js': '1' })
    const root = await project({ 'a.js': '1' })
    await symlink(join(outside, 'secret.js'), join(root, 'link.js'))
    await symlink(outside, join(root, 'linkdir'))
    if (useGit) { git(root, 'init', '-q'); git(root, 'add', '-A') }
    expect(await paths(root)).toEqual(['a.js'])
  })

  test('does not run commands from a hostile git config', async () => {
    const root = await project({ 'a.js': '1' }, { git: true })
    const marker = join(root, 'pwned')
    await writeFile(join(root, 'evil.sh'), `#!/bin/sh\ntouch "${marker}"\n`, { mode: 0o755 })
    git(root, 'config', 'core.fsmonitor', join(root, 'evil.sh'))
    await loadProject(root)
    expect(existsSync(marker)).toBe(false)
  })
})

describe('parsing', () => {
  test('survives broken source', () => {
    expect(parse({ path: 'a.ts', text: 'const = ;;{' })).toBeNull()
  })
  test('parses TypeScript casts and JSX', () => {
    expect(parse({ path: 'a.ts', text: 'const a = <string>b' })).not.toBeNull()
    expect(parse({ path: 'a.tsx', text: 'const a: JSX.Element = <div/>' })).not.toBeNull()
    expect(parse({ path: 'a.js', text: 'const a = <div/>' })).not.toBeNull()
  })
  test('broken source is reported as skipped, not as a failure', async () => {
    const r = await scan(await project({ 'a.ts': 'const = ;;{' }), { offline: true }, quiet)
    expect(r.skipped.map((s) => s.what)).toContain('a.ts')
    expect(r.incomplete).toBe(false)
  })
})

describe('findings', () => {
  test('ids survive line shifts', () => {
    expect(makeFinding({ ...base, line: 3 }).id).toBe(makeFinding({ ...base, line: 9 }).id)
  })
  test('repeats in one file get different ids', async () => {
    const twice: Check = async () => ({ findings: [makeFinding({ ...base, line: 1 }), makeFinding({ ...base, line: 2 })], skipped: [] })
    const r = await scan(await project({ 'a.js': '1' }), { offline: true }, { ...quiet, input: twice })
    expect(new Set(r.findings.map((f) => f.id)).size).toBe(2)
  })
  test('redacts secrets', () => {
    expect(redact('sk_live_' + 'a'.repeat(20) + '9f2c')).toBe('sk_live_...9f2c')
    expect(redact('hunter2')).toBe('...')
    expect(redact('correct-horse-battery')).not.toContain('horse')
  })
})

describe('scan', () => {
  test('only limits what is checked', async () => {
    const r = await scan(await project({ 'a.js': '1' }), { offline: true, only: ['secrets', 'input'] }, quiet)
    expect(r.checked).toEqual(['secrets', 'input'])
  })
  test('one failing check does not lose the others', async () => {
    const boom: Check = async () => { throw new Error('boom') }
    const ok: Check = async () => ({ findings: [makeFinding({ ...base, line: 1 })], skipped: [] })
    const r = await scan(await project({ 'a.js': '1' }), { offline: true }, { ...quiet, access: boom, input: ok })
    expect(r.findings).toHaveLength(1)
    expect(r.incomplete).toBe(true)
    expect(r.checked).not.toContain('access')
    expect(r.skipped.map((s) => s.what)).toContain('access')
  })
})

describe('command line', () => {
  const cli = join(import.meta.dirname, '../skills/check-app-security/scripts/scan.mjs')
  const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8' })

  test('clean project exits 0 with a JSON report', async () => {
    const r = run(await project({ 'a.js': 'export const a = 1' }), '--offline')
    expect(r.status).toBe(0)
    expect(JSON.parse(r.stdout)).toMatchObject({ version: 1, findings: [], incomplete: false })
  })
  test('bad arguments exit 2 with a message', async () => {
    const root = await project({ 'a.js': '1' })
    for (const args of [[root, '--only', 'bogus'], ['/no/such/dir'], [root, '--wat'], []]) {
      const r = run(...args)
      expect(r.status).toBe(2)
      expect(r.stderr).not.toBe('')
    }
  })
})
