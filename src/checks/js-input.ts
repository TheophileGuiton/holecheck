import type { File, Node } from '@babel/types'
import { isCode, parse, visit } from '../ast.ts'
import type { Rule } from '../cwe.ts'
import { lineOf, makeFinding } from '../finding.ts'
import { flowOf, isFunction, plain, type Flow } from '../flow.ts'
import { calleeName } from '../routes.ts'
import type { CheckResult, Finding, Project, Severity, Skipped, SourceFile } from '../types.ts'
import { codeWithoutText, isFixed, textOf, valuesOf } from '../values.ts'

const FILE_CALL = /^(?:readFile|writeFile|appendFile|createReadStream|createWriteStream|unlink|rm|rmdir|readdir|copyFile|rename|open|sendFile|download|readFileSync|writeFileSync|appendFileSync|unlinkSync|rmSync|readdirSync|copyFileSync|renameSync|openSync|outputFile|readJson)$/
const FILE_OWNER = /^(?:fs|fsp|fse|promises|fsPromises|res|reply|response|\w*[fF]s)$/
const MONGO = /^(?:find|findOne|findOneAndUpdate|findOneAndDelete|updateOne|updateMany|deleteOne|deleteMany|countDocuments|findOneAndReplace)$/
const SAVES = /^(?:create|update|insert|insertOne|insertMany|updateOne|updateMany|upsert|findByIdAndUpdate|findOneAndUpdate|set|values|merge|assign|build|save|patch|createMany|\$set)$/
const CLEAN_HTML = /escape|sanitize|purify|encode|clean|strip/i
const CLEAN_PATH = /^basename$|sanitize|slugify|safe/i
const CLEAN_URL = /safe|allow|valid|sanitize|internal/i

const isServerless = (p: string) => /\.(?:vue|svelte|astro|ejs|hbs|handlebars|pug|html?)$/.test(p)

export async function checkMoreJsInput(project: Project): Promise<CheckResult> {
  const flow = flowOf(project)
  const findings: Finding[] = []
  const skipped: Skipped[] = []
  for (const file of project.files) {
    if (isServerless(file.path)) findings.push(...checkMarkup(file))
    const ast = isCode(file.path) ? parse(file) : null
    if (!ast) continue
    try {
      findings.push(...checkFile(file, ast, flow))
    } catch {
      skipped.push({ what: file.path, reason: 'too complex to check for unsafe input' })
    }
  }
  return { findings, skipped, incomplete: skipped.length > 0 }
}

function checkFile(file: SourceFile, ast: File, flow: Flow): Finding[] {
  const out: Finding[] = []
  const add = (rule: Rule, severity: Severity, node: Node) => out.push(makeFinding({
    rule, category: 'input', severity, file: file.path, line: node.loc?.start.line ?? 1,
    evidence: codeWithoutText(file.text, ast, node), needsReview: true,
  }))
  const usesFiles = /['"](?:node:)?(?:fs|fs\/promises|fs-extra)['"]|sendFile|\.download\(/.test(file.text)

  visit(ast.program, (n, ancestors) => {
    const bad = (node: Node | null | undefined, cleaned?: RegExp) => !!node && flow.fromVisitor(node, ancestors, cleaned)

    if (n.type === 'AssignmentExpression' && n.left.type === 'MemberExpression' && n.left.property.type === 'Identifier') {
      if (/^(?:innerHTML|outerHTML)$/.test(n.left.property.name) && unsafeHtml(n.right, ancestors)) add('raw-html', 'high', n)
    }
    if (n.type === 'ObjectProperty' && n.key.type === 'Identifier' && n.value.type === 'BooleanLiteral' && n.value.value
      && /^(?:noent|resolveExternalEntities|dtdload)$/.test(n.key.name)) add('xml-external-entities', 'high', n)
    if (n.type === 'NewExpression' && /^(?:Response|NextResponse)$/.test(calleeName(n.callee)) && n.arguments[0]) {
      if (/<[a-z!]/i.test(textOf(plain(n.arguments[0]), ancestors)) && bad(n.arguments[0], CLEAN_HTML)) add('raw-html', 'high', n)
    }
    if (n.type !== 'CallExpression') return

    const name = calleeName(n.callee)
    const object = n.callee.type === 'MemberExpression' ? plain(n.callee.object) : null
    const owner = object?.type === 'Identifier' ? object.name : object ? calleeName(object) : ''
    const [first, second] = n.arguments
    if (!first) return

    if (usesFiles && FILE_CALL.test(name) && (!object || FILE_OWNER.test(owner)) && bad(first, CLEAN_PATH) && !staysInside(file, ancestors) && !hasNoSlash(file, ancestors)) add('file-from-user-path', 'high', n)

    if (name === 'redirect' || name === 'permanentRedirect') {
      const target = first.type === 'NumericLiteral' ? second : first
      if (target && choosesSite(target, ancestors, flow)) add('open-redirect', 'medium', n)
    }
    if (/^(?:setHeader|set|header|append)$/.test(name) && first.type === 'StringLiteral' && /^location$/i.test(first.value) && second && choosesSite(second, ancestors, flow)) add('open-redirect', 'medium', n)

    if (object && MONGO.test(name) && isMongoOwner(object) && isOpenFilter(first, ancestors, flow)) add('nosql-from-visitor', 'critical', n)
    if (object && SAVES.test(name) && !(name === 'set' && n.arguments.length > 1) && !/service$/i.test(owner || lastName(object)) && !/^(?:localStorage|sessionStorage|cache|redis|map|cookies|headers|searchParams|params)$/i.test(owner)) {
      if (n.arguments.some((a) => savesEverything(a, ancestors, name === 'assign'))) add('mass-assignment', 'high', n)
    }

    const isTemplate = (/^(?:ejs|pug|nunjucks|eta|Eta|Mustache|mustache|env|doT|_|lodash|Handlebars|handlebars|hbs|Sqrl|engine|liquid)$/.test(owner) && /^(?:render|renderString|compile|template|parseAndRender|renderStringAsync|renderAsync)$/.test(name))
    if (isTemplate && bad(first)) add('dynamic-code', 'critical', n)
    if (/^(?:runInNewContext|runInContext|runInThisContext|compileFunction)$/.test(name) && !isFixed(first, ancestors)) add('dynamic-code', 'critical', n)

    if (object && /^(?:send|end|write|html|type)$/.test(name) && /^(?:res|reply|response|c|ctx|status|type|code|header)$/.test(owner)) {
      if (/<[a-z!]/i.test(htmlText(first, ancestors)) && bad(first, CLEAN_HTML)) add('raw-html', 'high', n)
    }
    if (/^(?:bypassSecurityTrust(?:Html|Script|Url|ResourceUrl)|insertAdjacentHTML)$/.test(name) || (name === 'write' && owner === 'document')) {
      if (unsafeHtml(name === 'insertAdjacentHTML' ? (second ?? first) : first, ancestors)) add('raw-html', 'high', n)
    }
  })
  return out
}

const lastName = (n: Node) => (n.type === 'MemberExpression' && n.property.type === 'Identifier' ? n.property.name : '')
/** A Mongoose model (`User`), a `collection(...)`, or something named like one. */
function isMongoOwner(n: Node): boolean {
  if (n.type === 'Identifier') return /^[A-Z]|collection$|model$/i.test(n.name) && (/^[A-Z]/.test(n.name) || /collection|model/i.test(n.name))
  if (n.type === 'CallExpression') return /^(?:collection|model)$/.test(calleeName(n.callee))
  return /^[A-Z]|collection$|Model$/.test(lastName(n))
}

const htmlText = (node: Node, ancestors: Node[]) => textOf(plain(node), ancestors)

function unsafeHtml(node: Node, ancestors: Node[]): boolean {
  const value = plain(node)
  if (isFixed(value, ancestors)) return false
  if (value.type === 'CallExpression' && CLEAN_HTML.test(calleeName(value.callee))) return false
  if (value.type === 'TemplateLiteral') return value.expressions.some((e) => unsafeHtml(e, ancestors))
  return true
}

/** True when a visitor can pick which site an address leads to, not just a page on this one. */
function choosesSite(raw: Node, ancestors: Node[], flow: Flow, depth = 0): boolean {
  const node = plain(raw)
  if (depth > 6) return false
  const again = (n: Node) => choosesSite(n, ancestors, flow, depth + 1)
  if (node.type === 'TemplateLiteral') return node.quasis[0]?.value.raw === '' && !!node.expressions[0] && again(node.expressions[0])
  if (node.type === 'BinaryExpression') return again(node.left)
  if (node.type === 'LogicalExpression') return again(node.left) || again(node.right)
  if (node.type === 'ConditionalExpression') return false
  if (node.type === 'NewExpression' && calleeName(node.callee) === 'URL') return !!node.arguments[0] && again(node.arguments[0])
  // `new URL(path, request.url)` and `request.nextUrl` stay on this site.
  if (node.type === 'MemberExpression' && node.property.type === 'Identifier' && /^(?:url|nextUrl|originalUrl|pathname|origin)$/.test(node.property.name)) return false
  if (node.type === 'Identifier') {
    const values = valuesOf(node.name, ancestors)
    if (values?.length) return values.some((v) => (v.type === 'Identifier' && v.name === node.name ? false : again(v)))
  }
  return flow.fromVisitor(node, ancestors, CLEAN_URL)
}

/** A database filter where a visitor can send an object such as `{ $ne: null }` instead of text. */
function isOpenFilter(raw: Node, ancestors: Node[], flow: Flow): boolean {
  const filter = plain(raw)
  const open = (n: Node): boolean => {
    const v = plain(n)
    if (v.type === 'Identifier' || v.type === 'MemberExpression') return flow.fromVisitor(v, ancestors, /^(?:String|toString|trim|parse|safeParse|toLowerCase|get|ObjectId|escapeRegExp)$/)
    return v.type === 'ObjectExpression' && v.properties.some((p) => p.type === 'ObjectProperty' && open(p.value))
  }
  if (filter.type !== 'ObjectExpression') return open(filter)
  // Prisma, TypeORM and Sequelize put filters under `where` and treat values as plain text.
  if (filter.properties.some((p) => p.type === 'ObjectProperty' && p.key.type === 'Identifier' && p.key.name === 'where')) return false
  return filter.properties.some((p) => p.type === 'ObjectProperty' && open(p.value))
}

/** The whole of what a visitor sent: `req.body`, `await request.json()` or `Object.fromEntries(form)`. */
function isWholeBody(raw: Node, ancestors: Node[], depth = 0): boolean {
  const n = plain(raw)
  if (depth > 6) return false
  if (n.type === 'MemberExpression') return n.property.type === 'Identifier' && n.property.name === 'body' && n.object.type === 'Identifier' && /^(?:req|request|ctx)$/.test(n.object.name)
  if (n.type === 'CallExpression') {
    const name = calleeName(n.callee)
    const object = n.callee.type === 'MemberExpression' ? plain(n.callee.object) : null
    if (name === 'json' && object?.type === 'Identifier') return /^(?:req|request)$/.test(object.name)
    return name === 'readBody' || (name === 'fromEntries' && !!n.arguments[0])
  }
  if (n.type !== 'Identifier') return false
  for (let i = ancestors.length - 1; i >= 0; i--) {
    const fn = ancestors[i]!
    if (!isFunction(fn)) continue
    for (const p of fn.params) {
      if (p.type !== 'Identifier' || p.name !== n.name) continue
      const decorated = p.decorators?.find((d) => d.expression.type === 'CallExpression' && calleeName(d.expression.callee) === 'Body')
      // A NestJS class lists the allowed fields; `any` and plain shapes don't.
      return !!decorated && !/Dto$/.test(typeName(p.typeAnnotation))
    }
  }
  const values = valuesOf(n.name, ancestors) ?? []
  return values.some((v) => isWholeBody(v, ancestors, depth + 1)) && !values.some((v) => plain(v).type === 'ObjectExpression')
}

function typeName(annotation: Node | null | undefined): string {
  const type = annotation?.type === 'TSTypeAnnotation' ? annotation.typeAnnotation : null
  return type?.type === 'TSTypeReference' && type.typeName.type === 'Identifier' ? type.typeName.name : ''
}

function savesEverything(raw: Node, ancestors: Node[], assigning: boolean): boolean {
  const n = plain(raw)
  if (n.type !== 'ObjectExpression') return isWholeBody(n, ancestors) && (assigning || n.type !== 'CallExpression' || calleeName(n.callee) !== 'fromEntries')
  return n.properties.some((p) => {
    if (p.type === 'SpreadElement') return isWholeBody(p.argument, ancestors)
    return p.type === 'ObjectProperty' && p.key.type === 'Identifier' && /^(?:data|\$set|set|update|create|values)$/.test(p.key.name) && savesEverything(p.value, ancestors, true)
  })
}

/** The function checks that the final path is still inside its folder. */
function staysInside(file: SourceFile, ancestors: Node[]): boolean {
  const fn = ancestors.findLast(isFunction)
  return !!fn && /\.startsWith\(\s*(?!['"`](?:\/|\.)['"`])|\brelative\(/.test(file.text.slice(fn.start!, fn.end!))
}

/** `if (!name.includes('/'))` around the line. */
const hasNoSlash = (file: SourceFile, ancestors: Node[]) => ancestors.some((a, i) => a.type === 'IfStatement'
  && a.consequent === ancestors[i + 1] && /^!\s*\w+\.includes\(\s*(['"`])\/\1\s*\)$/.test(file.text.slice(a.test.start!, a.test.end!)))

/** Templates that print text as page code: `v-html`, `<%- x %>`, `{{{ x }}}`. */
function checkMarkup(file: SourceFile): Finding[] {
  const kind = /\.(\w+)$/.exec(file.path)![1]!
  const patterns: RegExp[] = [/\bv-html\s*=\s*"([^"]{1,300})"/g]
  if (kind === 'svelte') patterns.push(/\{@html\s+([^}]{1,300})\}/g)
  if (kind === 'astro') patterns.push(/\bset:html=\{([^}]{1,300})\}/g)
  if (kind === 'ejs' || kind === 'html') patterns.push(/<%-\s*(?!include\b)([^%]{1,300})%>/g)
  if (/^(?:hbs|handlebars|html)$/.test(kind)) patterns.push(/\{\{\{\s*(?!body\b|>)([^{}]{1,300})\}\}\}/g)
  if (kind === 'pug') patterns.push(/(?:^[ \t]*[\w.#-]*(?:\([^)\n]*\))?!=[ \t]*|!\{)([^\n}]{1,300})/gm)
  return patterns.flatMap((p) => [...file.text.matchAll(p)])
    .filter((m) => !CLEAN_HTML.test(m[1]!) && !/^\s*(?:include|yield|block|['"][^'"]*['"]\s*$)/.test(m[1]!) && !/stringify/.test(m[1]!))
    // The slot a layout leaves for the page itself.
    .filter((m) => !(/(?:^|[/_-])layouts?[./]/i.test(file.path) && /^\s*body\s*-?$/.test(m[1]!)))
    .map((m) => makeFinding({
      rule: 'raw-html', category: 'input', severity: 'high', file: file.path, line: lineOf(file.text, m.index),
      evidence: m[0].trim().replace(/(['`]).*?\1/g, "'...'").replace(/\s+/g, ' ').slice(0, 160), needsReview: true,
    }))
}
