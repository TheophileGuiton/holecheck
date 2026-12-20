import { execFileSync } from 'node:child_process'
import { join } from 'node:path'
import { describe, expect, test } from 'vitest'
import { loadProject } from '../src/files.ts'
import { waysIn } from '../src/ways-in.ts'
import { project } from './helpers.ts'

const ways = async (files: Record<string, string>) =>
  waysIn((await loadProject(await project(files))).project).map((w) => `${w.file}:${w.line} ${w.name}`)

describe('ways in', () => {
  test('Express routes, also when the handler is in another file', async () => {
    expect(await ways({ 'server.js': `const express = require('express')\nconst app = express()\napp.get('/a', list)\napp.post('/b', requireAuth, orders.create)\nmap.get('/no')` }))
      .toEqual(['server.js:3 GET /a', 'server.js:4 POST /b'])
  })
  test('Fastify routes whose address is written with options', async () => {
    expect(await ways({ 'r.ts': `import type { FastifyInstance } from 'fastify'\nexport default async (app: FastifyInstance) => {\n  app.post('/x', { preHandler: [app.auth] }, async () => 1)\n  app.route({ method: 'PUT', url: '/y', handler })\n}` }))
      .toEqual(['r.ts:3 POST /x', 'r.ts:4 PUT /y'])
  })
  test('NestJS controllers', async () => {
    expect(await ways({ 'a.controller.ts': `@Controller('users')\nexport class A {\n  @Get(':id')\n  one() {}\n  helper() {}\n}` }))
      .toEqual(['a.controller.ts:3 GET /users/:id (one)'])
  })
  test('Next.js routes, server actions and Remix loaders', async () => {
    expect(await ways({
      'app/api/x/route.ts': `export async function GET() {}\nexport const POST = async () => {}\nexport const dynamic = 'force-dynamic'`,
      'app/actions.ts': `'use server'\nexport async function save() {}`,
      'app/routes/notes.tsx': `import { json } from '@remix-run/node'\nexport async function loader() {}\nexport const action = async () => {}`,
      'lib/plain.ts': `export async function GET() {}`,
    })).toEqual([
      'app/actions.ts:2 server action save',
      'app/api/x/route.ts:1 GET', 'app/api/x/route.ts:2 POST',
      'app/routes/notes.tsx:2 loader', 'app/routes/notes.tsx:3 action',
    ])
  })
  test('FastAPI, Flask and Django', async () => {
    expect(await ways({
      'main.py': `from fastapi import FastAPI\napp = FastAPI()\n@app.get("/a")\ndef a(): pass\n`,
      'urls.py': `from django.urls import path\nfrom . import views\nurlpatterns = [path("b/", views.b)]\n`,
      'views.py': `def b(request): pass\ndef unused(request): pass\n`,
    })).toEqual(['main.py:4 GET /a (a)', 'views.py:1 b/ (b)'])
  })
  test('leaves out tests', async () => {
    expect(await ways({ 'test/a.test.js': `const app = require('express')()\napp.get('/a', x)`, 'b.js': '1' })).toEqual([])
  })
})

test('--text lists every candidate and way in, one short line each', async () => {
  const root = await project({ 'server.js': `const app = require('express')()\napp.get('/a', (req, res) => { eval(req.query.x) })\n` })
  const out = execFileSync('node', [join(import.meta.dirname, '../skills/check-app-security/scripts/scan.mjs'), root, '--offline', '--text'], { encoding: 'utf8' })
  expect(out).toMatch(/^Candidates: \d+$/m)
  expect(out).toMatch(/^ {2}2 critical dynamic-code CWE-94 /m)
  expect(out).toMatch(/^Ways in: 1$/m)
  expect(out).toMatch(/^ {2}2 GET \/a$/m)
  expect(out).toMatch(/^Checked: /m)
  expect(Math.max(...out.split('\n').map((l) => l.length))).toBeLessThanOrEqual(200)
})
