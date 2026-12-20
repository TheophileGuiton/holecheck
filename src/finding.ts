import { createHash } from 'node:crypto'
import { CWE } from './cwe.ts'
import type { Finding } from './types.ts'

/** `subject` names what is affected, for rules whose evidence text can change while the hole stays open. */
export type Draft = Omit<Finding, 'id' | 'cwe'> & { subject?: string }

export function makeFinding({ subject, ...f }: Draft): Finding {
  const id = createHash('sha256').update(`${f.rule}|${f.file}|${subject ?? f.evidence}`).digest('hex').slice(0, 12)
  return { id, cwe: CWE[f.rule], ...f }
}

const PREFIX = /^(?:sb_secret_|[srp]k_(?:live|test)_|AKIA|ASIA|gh[opsu]_|github_pat_|sk-proj-|sk-ant-|whsec_|xox[abps]-|-----BEGIN [A-Z ]*PRIVATE KEY-----)/

/** Keeps just enough of a secret for its owner to recognise it. */
export function redact(secret: string): string {
  if (secret.length < 12) return '...'
  const prefix = PREFIX.exec(secret)?.[0] ?? ''
  return `${prefix}...${secret.slice(-4)}`
}

export function lineOf(text: string, index: number): number {
  let line = 1
  for (let i = text.indexOf('\n'); i !== -1 && i < index; i = text.indexOf('\n', i + 1)) line++
  return line
}
