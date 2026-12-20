import { existsSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, test } from 'vitest'

const root = join(import.meta.dirname, '..')
const read = (p: string) => readFileSync(join(root, p), 'utf8')
const json = (p: string) => JSON.parse(read(p))

describe('packaging', () => {
  test.each(['.claude-plugin/plugin.json', 'plugin.json'])('%s matches package.json', (p) => {
    expect(json(p)).toMatchObject({ name: 'holecheck', version: json('package.json').version, license: 'MIT' })
  })
  test('both marketplaces offer the plugin from the repo root, where the skill is', () => {
    expect(json('.claude-plugin/marketplace.json').plugins).toMatchObject([{ name: 'holecheck', source: './' }])
    expect(json('.agents/plugins/marketplace.json').plugins).toMatchObject([{ name: 'holecheck', source: { source: 'local', path: './' } }])
    expect(existsSync(join(root, 'skills/check-app-security/SKILL.md'))).toBe(true)
  })
  test('the README makes honest claims', () => {
    const text = read('README.md')
    expect(text).toContain('we never receive your code')
    expect(text).toContain('--offline')
    expect(text).not.toMatch(/100% secure|guarantee[sd]?\b|your code never leaves/i)
  })
})
