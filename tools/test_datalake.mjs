// Offline tests for the optional data-lake mirror: node --test tools/test_datalake.mjs
// A local fake lake stands in for the hosted service. No network, no credential, no chain.
import test from 'node:test'
import assert from 'node:assert/strict'
import { createServer } from 'node:http'
import { execFile } from 'node:child_process'
import { promisify } from 'node:util'
import { mkdtempSync, writeFileSync, readFileSync } from 'node:fs'
import { tmpdir } from 'node:os'
import { join } from 'node:path'
import { fileURLToPath } from 'node:url'
import { DatalakeError, SANDBOX_SCHEMA, client, fetchVerified, historicalPayloads, isSynthetic, mirror, redact, settings, summarize, syntheticPayloads, xyoHash } from './datalake.mjs'

const TOKEN = 'sandbox-test-token-7f3a9c'
const TOOL = fileURLToPath(new URL('./datalake.mjs', import.meta.url))
// Asynchronous on purpose: the fake lake runs in this process and must keep answering.
const run = async (args, env) => (await promisify(execFile)(process.execPath, [TOOL, ...args], { env, encoding: 'utf8' })).stdout

/** A fake lake speaking the SDK's REST protocol. mode: honest | tamper | echo-token-error */
async function fakeLake(mode = 'honest') {
  const store = new Map()
  const seen = []
  const server = createServer((req, res) => {
    seen.push({ method: req.method, url: req.url, auth: req.headers.authorization })
    if (req.headers.authorization !== `Bearer ${TOKEN}`) { res.writeHead(401); return res.end('unauthorized') }
    if (mode === 'echo-token-error') { res.writeHead(500); return res.end(`internal error for credential ${TOKEN}`) }
    const m = req.url.match(/^\/dataLake\/get\/([0-9a-f]{64})$/)
    if (req.method === 'GET' && m) {
      if (!store.has(m[1])) { res.writeHead(400); return res.end() }
      const p = store.get(m[1])
      res.writeHead(200, { 'content-type': 'application/json' })
      return res.end(JSON.stringify(mode === 'tamper' ? { ...p, label: 'changed by the lake' } : p))
    }
    if (req.method === 'POST' && req.url === '/dataLake/insert') {
      let body = ''
      req.on('data', (c) => { body += c })
      return req.on('end', () => {
        let items
        try { items = JSON.parse(body) } catch { items = null }
        if (!Array.isArray(items) || !items.every((p) => p && typeof p.schema === 'string')) { res.writeHead(400); return res.end('invalid payloads') }
        for (const p of items) store.set(xyoHash(p), p)
        res.writeHead(200, { 'content-type': 'application/json' }); res.end(JSON.stringify(items))
      })
    }
    res.writeHead(404); res.end()
  })
  await new Promise((r) => server.listen(0, '127.0.0.1', r))
  const endpoint = `http://127.0.0.1:${server.address().port}/dataLake`
  return { endpoint, store, seen, close: () => new Promise((r) => { server.closeAllConnections(); server.close(r) }) }
}
const cfgFor = (endpoint, extra = {}) => ({ ...settings({ OXYON_DATALAKE_ENABLED: '1', OXYON_DATALAKE_TOKEN: TOKEN }, endpoint), ...extra })

test('every historical payload keeps its original fingerprint (no transformation needed)', () => {
  const items = historicalPayloads()
  assert.ok(items.length >= 13)
  for (const it of items) assert.equal(it.hash, it.expected, `${it.kind} ${it.path}`)
})

test('disabled by default: no endpoint is contacted without OXYON_DATALAKE_ENABLED=1', () => {
  assert.throws(() => client(settings({}, 'https://example.invalid/dataLake')), /disabled/)
  assert.throws(() => client(settings({ OXYON_DATALAKE_ENABLED: '1' }, 'http://example.com/dataLake')), /https/)
  assert.throws(() => client(settings({ OXYON_DATALAKE_ENABLED: '1' }, 'https://x.example/dataLake?key=abc')), /OXYON_DATALAKE_TOKEN/)
})

test('synthetic payloads are unmistakable and can never pass as evidence records', () => {
  const ps = syntheticPayloads(3, { runId: 'r1', now: 1 })
  assert.equal(new Set(ps.map((p) => xyoHash(p))).size, 3)
  for (const p of ps) {
    assert.equal(p.schema, SANDBOX_SCHEMA); assert.ok(isSynthetic(p)); assert.match(p.label, /^SYNTHETIC/)
    for (const f of ['authorization', 'issuer', 'anchoredBy']) assert.equal(p[f], undefined, f)
  }
  for (const it of historicalPayloads()) assert.equal(isSynthetic(it.payload), false)
})

test('insert, retrieve by hash, verify independently, then detect duplicates', async () => {
  const lake = await fakeLake()
  try {
    const c = client(cfgFor(lake.endpoint))
    const ps = syntheticPayloads(3, { runId: 'r2', now: 2 })
    const dry = await mirror(ps, c)
    assert.deepEqual(dry.map((r) => r.status), ['would-insert', 'would-insert', 'would-insert'])
    assert.equal(lake.store.size, 0, 'a dry run writes nothing')
    const sent = await mirror(ps, c, { send: true })
    assert.deepEqual(sent.map((r) => r.status), ['inserted-verified', 'inserted-verified', 'inserted-verified'])
    const again = await mirror([...ps, ps[0]], c, { send: true })
    assert.deepEqual(again.map((r) => r.status), ['duplicate', 'duplicate', 'duplicate', 'duplicate'])
    const got = await fetchVerified(c, xyoHash(ps[1]))
    assert.equal(got.status, 'verified'); assert.deepEqual(got.payload, ps[1])
    assert.equal((await fetchVerified(c, 'a'.repeat(64))).status, 'missing')
  } finally { await lake.close() }
})

test('real evidence is refused for writing; a lake that alters content is caught', async () => {
  const lake = await fakeLake('tamper')
  try {
    const c = client(cfgFor(lake.endpoint))
    const real = historicalPayloads()[0].payload
    await assert.rejects(mirror([real], c, { send: true }), /only oxyon\.sandbox\.synthetic\.v1/)
    assert.equal(lake.store.size, 0)
    const [p] = syntheticPayloads(1, { runId: 'r3', now: 3 })
    const res = await mirror([p], c, { send: true })
    assert.equal(res[0].status, 'inserted-mismatch')
    assert.equal((await fetchVerified(c, xyoHash(p))).status, 'mismatch')
  } finally { await lake.close() }
})

test('the credential is sent only as a header and never appears in errors, reports or output', async () => {
  const lake = await fakeLake('echo-token-error')
  try {
    const c = client(cfgFor(lake.endpoint))
    const err = await c.get('b'.repeat(64)).catch((e) => e)
    assert.ok(err instanceof DatalakeError)
    assert.ok(!err.message.includes(TOKEN)); assert.match(err.message, /\[redacted\]/)
    assert.ok(lake.seen.every((s) => !s.url.includes(TOKEN)))
    assert.equal(redact(`https://h.example/x?key=${TOKEN} ${TOKEN}`, [TOKEN]), 'https://h.example/x?[redacted] [redacted]')
  } finally { await lake.close() }
  const dir = mkdtempSync(join(tmpdir(), 'oxyon-dl-'))
  const fresh = await fakeLake()
  try {
    const synth = join(dir, 'synth.json'), rep = join(dir, 'report.json')
    writeFileSync(synth, JSON.stringify(syntheticPayloads(2, { runId: 'cli', now: 4 })))
    const env = { ...process.env, OXYON_DATALAKE_ENABLED: '1', OXYON_DATALAKE_ENDPOINT: fresh.endpoint, OXYON_DATALAKE_TOKEN: TOKEN }
    const out = await run(['mirror', '--in', synth, '--sandbox', '--send', '--report', rep], env)
    const report = readFileSync(rep, 'utf8')
    assert.ok(!out.includes(TOKEN) && !report.includes(TOKEN))
    assert.deepEqual(JSON.parse(report).summary, { 'inserted-verified': 2 })
    const clean = await run(['cleanup', '--report', rep], env)
    assert.match(clean, /2 of 2 synthetic payloads still present/)
    await assert.rejects(run(['mirror', '--in', synth, '--send'], env), /--sandbox is required/)
    const off = { ...env, OXYON_DATALAKE_ENABLED: '' }
    await assert.rejects(run(['probe', '--network', 'mainnet'], off), /disabled/)
  } finally { await fresh.close() }
})

test('trial: refuses an unconfirmed host, then establishes absent/present behavior and anonymous reads', async () => {
  const { trial } = await import('./datalake.mjs')
  const lake = await fakeLake()
  try {
    const c = client(cfgFor(lake.endpoint))
    await assert.rejects(trial(c, { confirmHost: 'other.example', token: TOKEN }), /confirm-sandbox-host/)
    const dry = await trial(c, { confirmHost: c.host, token: TOKEN })
    assert.equal(lake.store.size, 0, 'without send nothing is written')
    assert.equal(dry.steps.find((s) => s.name === 'known-absent get (with credential)').status, 400)
    const r = await trial(c, { confirmHost: c.host, send: true, token: TOKEN })
    const f = r.steps.find((s) => s.name === 'findings')
    assert.match(f.absentMeansMissing, /^established: present 200, absent 400/)
    assert.match(f.readWithoutCredential, /^no \(HTTP 401\)/)     // the fake lake requires the credential for reads
    assert.deepEqual(summarize(r.steps.find((s) => s.name === 'duplicate re-insert').results), { duplicate: 3 })
    assert.ok(!JSON.stringify(r).includes(TOKEN))
    assert.ok([...lake.store.values()].every(isSynthetic), 'only synthetic payloads were written')
  } finally { await lake.close() }
})
