import { readdirSync, readFileSync } from 'node:fs'
import { join } from 'node:path'
import { describe, expect, it } from 'vitest'
import { CWE } from '../src/cwe.ts'
import { makeFinding } from '../src/finding.ts'

const source = (dir: string): string[] => readdirSync(dir, { withFileTypes: true })
  .flatMap((e) => (e.isDirectory() ? source(join(dir, e.name)) : [readFileSync(join(dir, e.name), 'utf8')]))

describe('weakness numbers', () => {
  it('puts the number of its rule on every finding', () => {
    const f = makeFinding({ rule: 'sql-from-string', category: 'input', severity: 'critical', file: 'a.js', line: 1, evidence: 'x', needsReview: true })
    expect(f.cwe).toBe('CWE-89')
  })

  it('lists only rules the scanner uses', () => {
    const code = source('src/checks').join('\n')
    expect(Object.keys(CWE).filter((rule) => !code.includes(`'${rule}'`))).toEqual([])
  })
})
