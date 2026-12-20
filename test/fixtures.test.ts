import { mkdirSync, mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, test } from 'vitest'
import { makeFixture } from '../scripts/make-fixture.mjs'
import { readLockfile } from '../src/lockfiles.ts'
import { scan } from '../src/scan.ts'

function fixture(name: string) {
  const root = join(mkdtempSync(join(tmpdir(), 'holecheck-')), name)
  mkdirSync(root)
  makeFixture(name, root)
  const expected = JSON.parse(readFileSync(join(import.meta.dirname, '../fixtures', name, 'expected.json'), 'utf8'))
  return { root, planted: expected.critical as { rule: string | null; file: string }[] }
}

describe('sample apps', () => {
  test.each(['leaky-next-supabase', 'unsafe-express', 'leaky-fastapi', 'unsafe-flask'])('%s: every planted hole with a rule is found', async (name) => {
    const { root, planted } = fixture(name)
    const { findings } = await scan(root, { offline: true })
    const found = findings.map((f) => `${f.rule} ${f.file}`)
    // Packages need the network, so here we only check that the lockfile gives the vulnerable version.
    for (const p of planted.filter((x) => x.rule && x.rule !== 'vulnerable-package')) expect(found).toContain(`${p.rule} ${p.file}`)
  })
  test('unsafe-express locks the vulnerable lodash', () => {
    const { root } = fixture('unsafe-express')
    const deps = readLockfile({ path: 'package-lock.json', text: readFileSync(join(root, 'package-lock.json'), 'utf8') })
    expect(deps).toContainEqual(expect.objectContaining({ name: 'lodash', version: '4.17.15' }))
  })
  test('unsafe-flask locks the vulnerable PyYAML', () => {
    const text = readFileSync(join(fixture('unsafe-flask').root, 'requirements.txt'), 'utf8')
    expect(readLockfile({ path: 'requirements.txt', text })).toContainEqual(expect.objectContaining({ name: 'pyyaml', version: '5.3.1' }))
  })
  test('clean-django: nothing serious, and only the login limit to review', async () => {
    const { findings } = await scan(fixture('clean-django').root, { offline: true })
    expect(findings.map((f) => `${f.rule} ${f.severity} ${f.evidence}`)).toEqual(['login-without-limit medium LoginView has no visible limit on attempts'])
  })
  test('clean-next: nothing serious, and only the public announcements to review', async () => {
    const { findings } = await scan(fixture('clean-next').root, { offline: true })
    expect(findings.map((f) => `${f.rule} ${f.severity}`)).toEqual(['policy-always-true medium'])
  })
})
