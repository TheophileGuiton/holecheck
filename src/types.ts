import type { Rule } from './cwe.ts'

export const CATEGORIES = ['secrets', 'access', 'input', 'settings', 'packages'] as const
export type Category = (typeof CATEGORIES)[number]
export type Severity = 'critical' | 'high' | 'medium' | 'low'

export interface Finding {
  /** Stays the same when lines move or unrelated code changes. A label, not proof that a fix worked. */
  id: string
  rule: Rule
  cwe: string
  category: Category
  severity: Severity
  file: string
  line: number
  evidence: string
  /** True when a person or agent must read the code to know whether it is real. */
  needsReview: boolean
}

export interface Skipped { what: string; reason: string }

/** `path` is POSIX-style and relative to the project root. */
export interface SourceFile { path: string; text: string }

export interface Project {
  root: string
  files: SourceFile[]
  /** Paths tracked by git, or null when the project has no git. */
  tracked: Set<string> | null
}

export interface CheckResult { findings: Finding[]; skipped: Skipped[]; incomplete?: boolean }
export type Check = (project: Project, options: { offline: boolean }) => Promise<CheckResult>

export interface Report {
  version: 1
  /** How many files were actually read. */
  filesRead: number
  checked: Category[]
  skipped: Skipped[]
  incomplete: boolean
  findings: Finding[]
  /** Places where the outside world reaches the code, as far as the scanner recognises them. */
  waysIn: { file: string; line: number; name: string }[]
}
