import { execFileSync } from 'node:child_process'
import { existsSync, mkdtempSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { describe, expect, test } from 'vitest'
import { parse as parseYaml } from 'yaml'
import { CWE } from '../src/cwe.ts'

const root = join(import.meta.dirname, '..')
const skill = join(root, 'skills/check-app-security')
const read = (...p: string[]) => readFileSync(join(...p), 'utf8')
const BRIEFS = ['secrets.md', 'access-and-login.md', 'unsafe-input.md', 'sessions-leaks-settings.md', 'packages.md']

describe('check-app-security skill', () => {
  test('has valid frontmatter', () => {
    const meta = parseYaml(read(skill, 'SKILL.md').split('---')[1]!)
    expect(meta.name).toBe('check-app-security')
    expect(meta.description.length).toBeGreaterThan(50)
    expect(meta.description.length).toBeLessThanOrEqual(1024)
  })

  test('stays short and links only to files that exist', () => {
    const text = read(skill, 'SKILL.md')
    expect(text.split('\n').length).toBeLessThan(200)
    const links = [...text.matchAll(/`((?:references|scripts)\/[\w.-]+)`/g)].map((m) => m[1]!)
    expect(new Set(links)).toEqual(new Set([...BRIEFS.map((b) => `references/${b}`), 'references/fixing.md', 'references/full-audit.md', 'references/automatic-checks.md', 'scripts/scan.mjs']))
    for (const link of links) expect(existsSync(join(skill, link)), link).toBe(true)
  })

  test('every scanner rule is explained in exactly one brief', () => {
    const rules = Object.keys(CWE)
    expect(rules).toHaveLength(38)
    for (const rule of rules) {
      expect(BRIEFS.filter((b) => read(skill, 'references', b).includes(`\`${rule}\``)), rule).toHaveLength(1)
    }
  })

  test('the workflow it offers is valid and can only read', () => {
    const flow = parseYaml(/```yaml\n([\s\S]*?)```/.exec(read(skill, 'references/automatic-checks.md'))![1]!)
    expect(flow.permissions).toEqual({ contents: 'read' })
    expect(flow.jobs.holecheck.steps[0].with['fetch-depth']).toBe(0)
    const inputs = parseYaml(read(root, 'action.yml')).inputs
    for (const name of ['folder', 'never-fail', 'offline']) expect(inputs, name).toHaveProperty(name)
  })

  test('the committed scanner matches the source', () => {
    const out = join(mkdtempSync(join(tmpdir(), 'holecheck-')), 'scan.mjs')
    execFileSync('node', ['build.mjs', out], { cwd: root })
    expect(read(out) === read(skill, 'scripts/scan.mjs')).toBe(true)
  })
})
