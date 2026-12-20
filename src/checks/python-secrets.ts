import { lineOf, makeFinding, redact } from '../finding.ts'
import { argOf, argsOf, assignmentOf, parsePython, isPython, isTest, stringValue, type PyFile, type SyntaxNode } from '../python/ast.ts'
import type { CheckResult, Finding, Project } from '../types.ts'
import { findKeys } from './secrets.ts'

const SECRET_NAME = /(?:^|_)(?:secret|secret_?key|password|passwd|api_?key|access_?key|private_?key|(?:access|auth|api|bot|secret)_?token|client_secret|jwt_(?:secret|key)\w*|signing_key|encryption_key)$/i
/** For keys that sign logins, even a placeholder is the key in use. */
const SIGNING_NAME = /secret_?key$|jwt|signing|session_secret/i
const NOT_A_VALUE = /^(?:$|[A-Z][A-Z0-9]*(?:_[A-Z0-9]+)+$|X-|https?:|\/|\.|[{<]|password$|secret$|api_?key$|token$)|\s/i

const ENV_CALL = /^(?:os\.(?:getenv|environ\.get)|config|env(?:\.str)?|decouple\.config)$/

/** Passwords and signing keys written in Python code, recognised by the name they are given. */
export async function checkPythonSecrets(project: Project): Promise<CheckResult> {
  const findings = project.files.filter((f) => isPython(f.path) && !isTest(f.path)).flatMap((f) => checkFile(parsePython(f)))
  return { findings, skipped: [] }
}

function checkFile(py: PyFile): Finding[] {
  const out: Finding[] = []
  const check = (name: string, node: SyntaxNode | null | undefined, signs = false) => {
    if (!node || (!signs && !SECRET_NAME.test(name))) return
    if (/^(?:BinaryExpression|ParenthesizedExpression)$/.test(node.name)) {
      for (let c = node.firstChild; c; c = c.nextSibling) check(name, c)
      return
    }
    const value = stringValue(py, node)
    const signing = signs || SIGNING_NAME.test(name)
    if (value === null || NOT_A_VALUE.test(value) || value.length < (signing ? 1 : 6)) return
    // A key with a known shape is already reported by the general check.
    if (findKeys(value).length || (!signing && /your|example|placeholder|xxx|change.?me|dummy|test/i.test(value))) return
    out.push(makeFinding({
      rule: signs ? 'signing-key-in-code' : 'secret-in-code', category: 'secrets', severity: 'high', file: py.path, line: lineOf(py.text, node.from),
      evidence: `${name} is written in the code (${redact(value)})`, needsReview: true,
    }))
  }

  const envName = (node: SyntaxNode | null) => node?.name === 'CallExpression' && ENV_CALL.test(py.qualified(node.firstChild))
    ? stringValue(py, argOf(argsOf(py, node), 0)) : null

  for (const a of py.assigns) {
    const { targets, value } = assignmentOf(a)
    for (const t of targets) check(/(\w+)\W*$/.exec(py.textOf(t))?.[1] ?? '', value)
    // `os.environ.get("SECRET_KEY") or "fallback"`
    if (value?.name === 'BinaryExpression') check(envName(value.firstChild) ?? '', value.lastChild)
  }
  for (const c of py.calls) {
    const args = argsOf(py, c)
    if (/^(?:jose\.)?jwt\.(?:encode|decode)$/.test(py.qualified(c.firstChild))) check('token key', argOf(args, 1, 'key'), true)
    const name = envName(c)
    if (name !== null) {
      check(name, argOf(args, 1, 'default'))
    } else {
      for (const a of args) if (a.name) check(a.name, a.value)
    }
  }
  return [...new Map(out.map((f) => [f.id, f])).values()]
}
