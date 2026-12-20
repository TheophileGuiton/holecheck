import { basename, dirname } from 'node:path/posix'
import { isCode, parse } from '../ast.ts'
import { lineOf, makeFinding, redact } from '../finding.ts'
import type { CheckResult, Finding, Project, SourceFile } from '../types.ts'

const KEY_PATTERNS: [name: string, pattern: RegExp][] = [
  ['Stripe secret key', /\b[sr]k_live_[A-Za-z0-9_]{16,}/g],
  ['AWS access key', /\b(?:AKIA|ASIA)[A-Z0-9]{16}\b/g],
  ['GitHub token', /\b(?:gh[opsu]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{36,})/g],
  ['OpenAI key', /\bsk-proj-[A-Za-z0-9_-]{20,}/g],
  ['Anthropic key', /\bsk-ant-[A-Za-z0-9_-]{20,}/g],
  ['Supabase secret key', /\bsb_secret_[A-Za-z0-9_-]{20,}/g],
  ['Slack token', /\bxox[abps]-[A-Za-z0-9-]{20,}/g],
  ['OpenAI key', /\bsk-[A-Za-z0-9]{40,}/g],
  ['Stripe webhook secret', /\bwhsec_[A-Za-z0-9+/=]{24,}/g],
  ['Resend key', /\bre_[A-Za-z0-9]{8}_[A-Za-z0-9]{20,}/g],
  ['SendGrid key', /\bSG\.[\w-]{22}\.[\w-]{43}/g],
  ['Private key', /-----BEGIN [A-Z ]*PRIVATE KEY-----(?:\s|\\n)+[A-Za-z0-9+/=]{16,}/g],
]
const JWT = /\beyJ[\w-]{10,}\.(eyJ[\w-]{10,})\.[\w-]{10,}/g
const GOOGLE_KEY = /\bAIza[\w-]{35}/g
const DATABASE_URL = /\b(?:postgres(?:ql)?|mysql|mongodb(?:\+srv)?|rediss?|amqps?)(?:\+\w+)?:\/\/[^\s:@/"'`]{0,100}:([^\s:@/"'`$<{]{1,200})@([^\s"'`/:]{1,200})/g

const PUBLIC_PREFIX = '(?:NEXT_PUBLIC|NUXT_PUBLIC|VITE|REACT_APP|EXPO_PUBLIC|GATSBY|PUBLIC)_'
const PAID_SERVICE = '(?:OPENAI|ANTHROPIC|CLAUDE|GEMINI|GROQ|MISTRAL|DEEPSEEK|OPENROUTER|REPLICATE|ELEVENLABS|PERPLEXITY|HUGGINGFACE|RESEND|SENDGRID|MAILGUN|POSTMARK|TWILIO|GITHUB)'
const PUBLIC_SECRET_NAME = new RegExp(
  `\\b${PUBLIC_PREFIX}\\w*?(?:SECRET|PRIVATE|SERVICE_ROLE|PASSWORD\\b|${PAID_SERVICE}\\w*(?:KEY|TOKEN))\\w*`, 'g')
const HARMLESS_NAME = new RegExp(`^(?:${PUBLIC_PREFIX}\\w+|NODE_ENV|PORT|HOST)$`)

const isEnv = (path: string) => basename(path).startsWith('.env')
const isEnvExample = (path: string) => isEnv(path) && /example|sample|template/i.test(basename(path))

function isPlaceholder(value: string): boolean {
  if (/your|example|placeholder|xxx|changeme|</i.test(value)) return true
  return new Set(value.replace(/^[A-Za-z]+[_-](?:live_|proj-|ant-)?/, '')).size < 6
}

/** Non-empty `NAME=value` lines of an env file. */
function envValues(file: SourceFile): { name: string; value: string; line: number }[] {
  return file.text.split(/\r?\n/).flatMap((text, i) => {
    const m = /^\s*(?:export\s+)?(\w+)\s*=\s*(.*?)\s*$/.exec(text)
    const value = m?.[2]!.replace(/^(["'])(.*)\1$/, '$2')
    return m && value && !value.startsWith('#') ? [{ name: m[1]!, value, line: i + 1 }] : []
  })
}

interface Key { name: string; shown: string; index: number; maybePublic: boolean }

/** Everything in the text that has the shape of a real secret. */
export function findKeys(text: string): Key[] {
  const keys: Key[] = []
  for (const [name, pattern] of KEY_PATTERNS) {
    for (const m of text.matchAll(pattern)) {
      if (!isPlaceholder(m[0])) keys.push({ name, shown: redact(m[0]), index: m.index, maybePublic: false })
    }
  }
  for (const m of text.matchAll(JWT)) {
    // Supabase's public (anon) key has the same shape; only the role inside tells them apart.
    if (/"role"\s*:\s*"service_role"/.test(Buffer.from(m[1]!, 'base64url').toString())) {
      keys.push({ name: 'Supabase service-role key', shown: redact(m[0]), index: m.index, maybePublic: false })
    }
  }
  for (const m of text.matchAll(GOOGLE_KEY)) {
    keys.push({ name: 'Google API key', shown: redact(m[0]), index: m.index, maybePublic: true })
  }
  for (const m of text.matchAll(DATABASE_URL)) {
    const [, password, host] = m
    if (!host!.includes('.') || /^127\.|example\./.test(host!) || /^(?:postgres|root|admin|pass(?:word)?|secret)$/i.test(password!) || isPlaceholderValue(password!)) continue
    keys.push({ name: 'Database password', shown: `for ${host}`, index: m.index, maybePublic: false })
  }
  return keys
}

export const isMarkedClient = (file: SourceFile) =>
  parse(file)?.program.directives.some((d) => d.value.value === 'use client') ?? false

const SERVER_PATH = /(?:^|\/)(?:server|api|backend|functions)\/|\.server\.\w+$|(?:^|\/)server\.\w+$/
const SERVER_IMPORT = /(?:from\s+|require\()['"](?:node:|(?:express|fastify|hono|koa|pg|mysql2|fs|http|child_process|server-only)['"/])/

/** A best guess at whether the file's code is sent to the browser. */
export function isClientFile(file: SourceFile, project: Project): boolean {
  if (!isCode(file.path)) return false
  if (isMarkedClient(file)) return true
  if (SERVER_PATH.test(file.path) || SERVER_IMPORT.test(file.text)) return false
  return project.files.some((f) => {
    if (basename(f.path) !== 'package.json' || !/"vite"\s*:/.test(f.text)) return false
    const dir = dirname(f.path)
    return file.path.startsWith(dir === '.' ? 'src/' : `${dir}/src/`)
  })
}

export async function checkSecrets(project: Project): Promise<CheckResult> {
  const findings: Finding[] = []
  const add = (f: Omit<Finding, 'id' | 'cwe' | 'category'> & { subject?: string }) => findings.push(makeFinding({ category: 'secrets', ...f }))

  for (const file of project.files) {
    const env = isEnv(file.path)

    if (!env || isEnvExample(file.path)) {
      for (const key of findKeys(file.text)) {
        add({
          rule: 'secret-in-code', severity: key.maybePublic ? 'high' : 'critical', file: file.path,
          line: lineOf(file.text, key.index), evidence: `${key.name} ${key.shown}`, needsReview: key.maybePublic,
        })
      }
    }

    if (env) {
      const values = envValues(file).filter((v) => !isPlaceholderValue(v.value))
      for (const v of values) {
        const isPublic = new RegExp(`^${PUBLIC_PREFIX}`).test(v.name)
        if (v.name.match(PUBLIC_SECRET_NAME) || (isPublic && findKeys(v.value).some((k) => !k.maybePublic))) {
          add({ rule: 'secret-in-public-env', severity: 'critical', file: file.path, line: v.line, evidence: `${v.name}=${redact(v.value)}`, needsReview: false })
        }
      }
      const hidden = values.filter((v) => !HARMLESS_NAME.test(v.name))
      if (hidden[0] && project.tracked?.has(file.path) && !isEnvExample(file.path)) {
        add({ rule: 'env-file-tracked', subject: '', severity: 'high', file: file.path, line: hidden[0].line, evidence: `${hidden.length} value(s) saved in git: ${hidden.map((v) => v.name).join(', ')}`, needsReview: true })
      }
    } else if (isCode(file.path)) {
      const seen = new Set<string>()
      for (const m of file.text.matchAll(PUBLIC_SECRET_NAME)) {
        if (seen.has(m[0])) continue
        seen.add(m[0])
        add({ rule: 'secret-in-public-env', severity: 'critical', file: file.path, line: lineOf(file.text, m.index), evidence: m[0], needsReview: true })
      }
      const role = /SERVICE_ROLE/i.exec(file.text)
      if (role && isClientFile(file, project)) {
        add({ rule: 'service-role-in-client', severity: 'critical', file: file.path, line: lineOf(file.text, role.index), evidence: 'Supabase service-role key used in browser code', needsReview: true })
      }
    }
  }

  const skipped = project.tracked ? [] : [{ what: 'env-file-tracked', reason: 'this project does not use git' }]
  return { findings, skipped }
}

/** Env values can be short, so only the wording marks them as placeholders. */
function isPlaceholderValue(value: string): boolean {
  return /^(?:your|example|placeholder|x{3,}|changeme|<)/i.test(value)
}
