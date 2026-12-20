import type { Rule } from './cwe.ts'
import type { Finding } from './types.ts'

/**
 * Rules that may stop a change. Each was right at least 80% of the time, over at least 10 findings,
 * on the benchmark's practice apps. See docs/benchmark.md.
 */
const PYTHON: Rule[] = [
  'dynamic-code', 'shell-with-variable', 'predictable-token', 'sql-from-string', 'weak-hash', 'unsafe-load', 'debug-mode',
  'xml-external-entities', 'request-to-user-url', 'encryption-check-off', 'protective-header-off', 'open-cors', 'nosql-from-visitor',
]
const JAVASCRIPT: Rule[] = ['shell-with-variable', 'sent-without-encryption', 'weak-password-hash']
/** The benchmark has no examples of these. They state a fact instead of judging code. */
const ANYWHERE: Rule[] = ['table-without-rls', 'service-role-in-client', 'secret-in-public-env', 'env-file-tracked', 'vulnerable-package']

/**
 * A key whose own shape gives it away, such as `sk_live_...`. Names like `password` are only a guess, database
 * addresses in code are mostly samples, and tests are full of made-up keys.
 */
const isKnownKey = (f: Finding) => f.rule === 'secret-in-code' && !f.needsReview && !f.evidence.startsWith('Database password')
  && !/(?:^|\/)(?:__tests__|__mocks__|tests?|spec|e2e|fixtures?|examples?)\/|\.(?:test|spec)\.\w+$|(?:^|\/)test_\w+\.py$|\.env\.(?:example|sample|template)/.test(f.file)

export const isSure = (f: Finding) =>
  ANYWHERE.includes(f.rule) || isKnownKey(f) || (/\.pyw?$/.test(f.file) ? PYTHON : /\.[cm]?[jt]sx?$/.test(f.file) ? JAVASCRIPT : []).includes(f.rule)
export const isSerious = (f: Finding) => f.severity === 'critical' || f.severity === 'high'
