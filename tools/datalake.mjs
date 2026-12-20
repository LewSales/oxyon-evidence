// Optional XYO Data Lake mirror for Oxyon evidence (sandbox stage). Node 20+, no packages.
//
// GitHub (this repository) stays the authoritative copy. A data lake is only an extra place to fetch payloads
// by hash; a payload found there proves nothing by itself. Authenticity still comes from the rules in VERIFY.md
// (authorization, signatures, revocation, the anchoring block).
//
// DISABLED BY DEFAULT. Every network call needs OXYON_DATALAKE_ENABLED=1 and an endpoint. Writes also need
// --sandbox and --send, and only synthetic payloads (schema oxyon.sandbox.synthetic.v1) can be written: real
// evidence is refused in this version (production mirroring is not authorized).
//
//   node tools/datalake.mjs compat [--sdk <payload-builder dist/neutral/index.mjs>]   offline hash check
//   node tools/datalake.mjs synth  --count 3 --out synth.json                          offline
//   node tools/datalake.mjs probe  --network mainnet|sequence [--endpoint URL]         read-only
//   node tools/datalake.mjs get    --hash <h> [--hash <h> …]                           read-only
//   node tools/datalake.mjs mirror --in synth.json --sandbox [--send] [--report r.json]
//   node tools/datalake.mjs cleanup --report r.json                                    read-only re-check
//   node tools/datalake.mjs trial --sandbox --confirm-sandbox-host <host> [--send] --report r.json
//        the Founder-authorized synthetic test sequence; without --send only read-only checks and the dry run
//
// Environment: OXYON_DATALAKE_ENABLED=1, OXYON_DATALAKE_ENDPOINT, OXYON_DATALAKE_TOKEN (never printed),
// OXYON_DATALAKE_AUTH_HEADER (default Authorization), OXYON_DATALAKE_AUTH_SCHEME (default Bearer; "" = raw).
// Wire protocol (as in @xyo-network/xl1-protocol-sdk RestDataLake*): GET {endpoint}/get/{hash} (400/404 =
// absent) and POST {endpoint}/insert with a JSON array of payloads. The SDK's REST client implements no delete.
import { createHash, randomBytes } from 'node:crypto'
import { readFileSync, writeFileSync } from 'node:fs'
import { dirname, join, resolve } from 'node:path'
import { fileURLToPath, pathToFileURL } from 'node:url'

export const ROOT = resolve(dirname(fileURLToPath(import.meta.url)), '..')
export const SANDBOX_SCHEMA = 'oxyon.sandbox.synthetic.v1'
export const PUBLIC_LAKES = { mainnet: 'https://api.archivist.xyo.network/dataLake', sequence: 'https://beta.api.archivist.xyo.network/dataLake' }
const HASH = /^[0-9a-f]{64}$/

export class DatalakeError extends Error {}

/** Evidence spec v1 §1.2: identical to xyoHash() in evidence.mjs and xyo_hash() in verify_evidence.py. */
export function xyoHash(obj, { data = false } = {}) {
  const deep = (v) => Array.isArray(v) ? v.map(deep)
    : v && typeof v === 'object' ? Object.fromEntries(Object.keys(v).sort().map((k) => [k, deep(v[k])])) : v
  const top = Object.fromEntries(Object.entries(obj).filter(([k]) => !k.startsWith('_') && !(data && k.startsWith('$'))))
  return createHash('sha256').update(JSON.stringify(deep(top)), 'utf8').digest('hex')
}

/** Replace every secret (and any URL query string) in text. */
export function redact(text, secrets = []) {
  let s = String(text ?? '').replace(/(https?:\/\/[^\s?"']+)\?[^\s"']*/g, '$1?[redacted]')
  for (const x of secrets) if (x && String(x).length >= 4) s = s.split(String(x)).join('[redacted]')
  return s
}

/** The historical payloads committed by our anchor and authorize transactions, each checked against index.json. */
export function historicalPayloads(root = ROOT) {
  const idx = JSON.parse(readFileSync(join(root, 'index.json'), 'utf8'))
  const out = []
  const add = (kind, network, obj, expected, path) => {
    const hash = xyoHash(obj)
    out.push({ kind, network, hash, expected, matches: hash === expected, path, payload: obj })
  }
  for (const r of idx.records ?? []) {
    const f = JSON.parse(readFileSync(join(root, r.path), 'utf8'))
    add('record', r.network, f.record, r.record, r.path)
    add('batch', r.network, f.batch, r.batch, r.path)
  }
  for (const a of idx.authorizations ?? []) {
    const f = JSON.parse(readFileSync(join(root, a.path), 'utf8'))
    add('authorization', a.network, f.authorization, a.authorization ?? a.hash, a.path)
  }
  return out
}

/** Synthetic payloads: a schema of their own, so the evidence verifier can never accept them as records. */
export function syntheticPayloads(count = 3, { runId = randomBytes(6).toString('hex'), now = Date.now() } = {}) {
  return Array.from({ length: count }, (_, i) => {
    const sample = { synthetic: true, runId, n: i + 1, note: 'Synthetic test content. Not an Oxyon record.' }
    const bytes = Buffer.from(JSON.stringify(sample))
    return {
      schema: SANDBOX_SCHEMA,
      synthetic: true,
      label: 'SYNTHETIC: test data for the Oxyon Evidence data-lake sandbox; not Oxyon evidence',
      runId,
      claim: { type: 'oxyon.sandbox.synthetic', statement: `Synthetic sandbox payload ${i + 1} of ${count}.` },
      subject: { kind: 'synthetic', id: `sandbox-${String(i + 1).padStart(4, '0')}` },
      content: { mediaType: 'application/json', algorithm: 'sha256', sha256: createHash('sha256').update(bytes).digest('hex'), bytes: bytes.length },
      sample,
      createdAt: now,
      establishes: 'Nothing. It exists to test storage and retrieval by hash.',
      doesNotEstablish: 'Anything about Oxyon, its producers, games or records. It was never anchored or authorized.',
      version: 1,
    }
  })
}

export const isSynthetic = (p) => p && p.schema === SANDBOX_SCHEMA && p.synthetic === true

/** Settings from the environment. Disabled unless OXYON_DATALAKE_ENABLED=1. */
export function settings(env = process.env, endpointArg) {
  const endpoint = String(endpointArg ?? env.OXYON_DATALAKE_ENDPOINT ?? '').replace(/\/+$/, '')
  return {
    enabled: env.OXYON_DATALAKE_ENABLED === '1',
    endpoint,
    token: env.OXYON_DATALAKE_TOKEN || '',
    authHeader: env.OXYON_DATALAKE_AUTH_HEADER || 'Authorization',
    authScheme: env.OXYON_DATALAKE_AUTH_SCHEME ?? 'Bearer',
  }
}

export function client(cfg, { fetchFn = globalThis.fetch } = {}) {
  if (!cfg.enabled) throw new DatalakeError('the data-lake integration is disabled (set OXYON_DATALAKE_ENABLED=1)')
  let url
  try { url = new URL(cfg.endpoint) } catch { throw new DatalakeError('no valid data-lake endpoint (OXYON_DATALAKE_ENDPOINT or --endpoint)') }
  const local = ['localhost', '127.0.0.1', '[::1]'].includes(url.hostname)
  if (url.protocol !== 'https:' && !(local && url.protocol === 'http:')) throw new DatalakeError('the endpoint must use https')
  if (url.search) throw new DatalakeError('put the credential in OXYON_DATALAKE_TOKEN, not in the endpoint URL')
  const secrets = [cfg.token]
  const headers = { 'content-type': 'application/json', 'user-agent': 'oxyon-evidence-datalake' }
  if (cfg.token) headers[cfg.authHeader] = cfg.authScheme ? `${cfg.authScheme} ${cfg.token}` : cfg.token
  const fail = async (what, res) => {
    const body = await res.text().catch(() => '')
    throw new DatalakeError(redact(`${what}: HTTP ${res.status} ${body.slice(0, 200)}`, secrets))
  }
  const call = async (what, ...args) => {
    try { return await fetchFn(...args) } catch (e) { throw new DatalakeError(redact(`${what}: ${e.message}`, secrets)) }
  }
  const raw = async (method, path, { body, auth = true } = {}) => {
    const h = { ...headers }
    if (!auth) delete h[cfg.authHeader]
    const res = await call(`${method} ${path}`, `${cfg.endpoint}${path}`, { method, headers: h, body: body === undefined ? undefined : JSON.stringify(body) })
    const text = await res.text().catch(() => '')
    return { status: res.status, body: redact(text.slice(0, 300), secrets), full: text }
  }
  return {
    host: url.host,
    secrets,
    raw,
    async get(hash) {
      if (!HASH.test(hash)) throw new DatalakeError(`not a 64-character lowercase hash: ${hash}`)
      const res = await call('get', `${cfg.endpoint}/get/${hash}`, { headers })
      if (res.status === 400 || res.status === 404) return undefined
      if (!res.ok) await fail(`get ${hash}`, res)
      return res.json()
    },
    async insert(payloads) {
      const res = await call('insert', `${cfg.endpoint}/insert`, { method: 'POST', headers, body: JSON.stringify(payloads) })
      if (!res.ok) await fail('insert', res)
      return res.json()
    },
  }
}

/** Fetch by hash and recompute the hash locally: the lake is never trusted for integrity. */
export async function fetchVerified(lake, hash) {
  const payload = await lake.get(hash)
  if (payload === undefined || payload === null) return { hash, status: 'missing' }
  const actual = xyoHash(payload)
  return actual === hash ? { hash, status: 'verified', payload } : { hash, status: 'mismatch', actual }
}

/** Insert synthetic payloads: skip duplicates, refuse conflicts, read every insert back and re-hash it. */
export async function mirror(payloads, lake, { send = false } = {}) {
  const results = []
  const pending = []
  for (const p of payloads) {
    if (!isSynthetic(p)) throw new DatalakeError(`refused: only ${SANDBOX_SCHEMA} payloads may be written in this version (got ${p?.schema})`)
    const hash = xyoHash(p)
    const existing = await fetchVerified(lake, hash)
    if (existing.status === 'verified') results.push({ hash, status: 'duplicate' })
    else if (existing.status === 'mismatch') results.push({ hash, status: 'conflict', lakeHash: existing.actual })
    else if (pending.some((x) => x.hash === hash)) results.push({ hash, status: 'duplicate-in-input' })
    else pending.push({ hash, payload: p })
  }
  if (!send) return [...results, ...pending.map(({ hash }) => ({ hash, status: 'would-insert' }))]
  if (pending.length) await lake.insert(pending.map((x) => x.payload))
  for (const { hash } of pending) {
    const back = await fetchVerified(lake, hash)
    results.push({ hash, status: back.status === 'verified' ? 'inserted-verified' : `inserted-${back.status}` })
  }
  return results
}

/**
 * The authorized sandbox test sequence. Establishes the hosted service's actual responses (known-absent vs
 * known-present, malformed, invalid data, unauthenticated reads) instead of assuming what a status means.
 * Writes only synthetic payloads, and only with send.
 */
export async function trial(lake, { confirmHost, send = false, count = 3, token = '' } = {}) {
  const steps = []
  const step = (name, data) => { const { full, ...shown } = data; steps.push({ name, ...shown }); return data }
  if (!confirmHost || confirmHost !== lake.host) {
    throw new DatalakeError(`refused: --confirm-sandbox-host must equal the endpoint host (${lake.host}), read from the console's Sandbox page`)
  }
  if (send && !token) throw new DatalakeError('refused: writes need OXYON_DATALAKE_TOKEN')
  step('preflight', { endpointHost: lake.host, confirmedAsSandboxBy: 'operator (--confirm-sandbox-host)', credentialConfigured: Boolean(token) })
  const absent = randomBytes(32).toString('hex')
  step('known-absent get (with credential)', await lake.raw('GET', `/get/${absent}`))
  step('known-absent get (no credential)', await lake.raw('GET', `/get/${absent}`, { auth: false }))
  step('malformed hash get', await lake.raw('GET', '/get/not-a-hash'))
  const payloads = syntheticPayloads(count)
  step('dry run', { results: await mirror(payloads, lake) })
  if (send) {
    step('invalid data: object without schema', await lake.raw('POST', '/insert', { body: [{ not: 'a payload' }] }))
    step('invalid data: not an array', await lake.raw('POST', '/insert', { body: { schema: SANDBOX_SCHEMA } }))
    step('insert synthetic', { results: await mirror(payloads, lake, { send: true }) })
    const h = xyoHash(payloads[0])
    const present = step('known-present get (with credential)', await lake.raw('GET', `/get/${h}`))
    const anon = step('known-present get (no credential)', await lake.raw('GET', `/get/${h}`, { auth: false }))
    let anonVerified = false
    try { anonVerified = anon.status === 200 && xyoHash(JSON.parse(anon.full)) === h } catch { /* not JSON */ }
    step('duplicate re-insert', { results: await mirror(payloads, lake, { send: true }) })
    const absentStatus = steps[1].status
    step('findings', {
      absentStatus, presentStatus: present.status,
      absentMeansMissing: present.status === 200 && absentStatus !== 200
        ? `established: present ${present.status}, absent ${absentStatus}` : 'NOT established',
      readWithoutCredential: anon.status === 200 ? (anonVerified ? 'yes, and the payload re-hashed correctly' : 'yes, but the content did not verify') : `no (HTTP ${anon.status})`,
      inserted: payloads.map((p) => xyoHash(p)),
    })
  }
  const report = { command: 'trial', mode: 'sandbox', sent: send, endpointHost: lake.host, steps }
  const text = JSON.stringify(report)
  if (token && text.includes(token)) throw new DatalakeError('refused to report: the credential appeared in the results')
  return report
}

export function summarize(results) {
  return results.reduce((acc, r) => ({ ...acc, [r.status]: (acc[r.status] ?? 0) + 1 }), {})
}

// ── command line ──
async function main(argv) {
  const [cmd, ...rest] = argv
  const opt = (n, f) => { const i = rest.indexOf(`--${n}`); return i >= 0 ? rest[i + 1] : f }
  const all = (n) => rest.flatMap((v, i) => rest[i - 1] === `--${n}` ? [v] : [])
  const flag = (n) => rest.includes(`--${n}`)
  const report = (obj) => {
    const out = opt('report')
    const text = JSON.stringify({ tool: 'tools/datalake.mjs', version: 1, at: new Date().toISOString(), ...obj }, null, 2)
    if (out) writeFileSync(out, text + '\n'); else console.log(text)
  }
  if (cmd === 'compat') {
    const items = historicalPayloads()
    let PayloadBuilder = null
    if (opt('sdk')) ({ PayloadBuilder } = await import(pathToFileURL(resolve(opt('sdk'))).href))
    for (const it of items) {
      it.sdk = PayloadBuilder ? String(await PayloadBuilder.hash(it.payload)) : null
      console.log(`${it.matches && (!it.sdk || it.sdk === it.hash) ? 'MATCH' : 'DIFF '} ${it.kind.padEnd(13)} ${it.network.padEnd(8)} ${it.hash}${it.sdk ? ` sdk=${it.sdk === it.hash ? 'same' : it.sdk}` : ''}`)
    }
    const ok = items.filter((i) => i.matches && (!i.sdk || i.sdk === i.hash)).length
    console.log(`${ok}/${items.length} historical payloads hash identically${PayloadBuilder ? ' under Evidence spec v1, index.json and the SDK PayloadBuilder' : ' under Evidence spec v1 and index.json'}. Nothing was changed.`)
    return ok === items.length ? 0 : 1
  }
  if (cmd === 'synth') {
    const out = opt('out') ?? (() => { throw new DatalakeError('--out is required') })()
    const payloads = syntheticPayloads(Number(opt('count', 3)))
    writeFileSync(out, JSON.stringify(payloads, null, 2) + '\n')
    console.log(`wrote ${payloads.length} synthetic payloads (run ${payloads[0].runId}) to ${out}:`)
    for (const p of payloads) console.log(`  ${xyoHash(p)}`)
    return 0
  }
  const net = opt('network')
  const cfg = settings(process.env, opt('endpoint') ?? (net && !process.env.OXYON_DATALAKE_ENDPOINT ? PUBLIC_LAKES[net] : undefined))
  const lake = client(cfg)
  if (cmd === 'probe') {
    const items = historicalPayloads().filter((i) => !net || i.network === net)
    const results = []
    for (const it of items) results.push({ kind: it.kind, network: it.network, ...(({ payload, ...r }) => r)(await fetchVerified(lake, it.hash)) })
    for (const r of results) console.log(`${r.status.padEnd(9)} ${r.kind.padEnd(13)} ${r.network.padEnd(8)} ${r.hash}`)
    report({ command: 'probe', endpointHost: lake.host, results, summary: summarize(results) })
    return 0
  }
  if (cmd === 'get') {
    const results = []
    for (const h of all('hash')) results.push(await fetchVerified(lake, h))
    for (const r of results) console.log(`${r.status.padEnd(9)} ${r.hash}${r.payload ? ` ${r.payload.schema}${isSynthetic(r.payload) ? ' (SYNTHETIC)' : ''}` : ''}`)
    report({ command: 'get', endpointHost: lake.host, results, summary: summarize(results) })
    return results.every((r) => r.status === 'verified') ? 0 : 1
  }
  if (cmd === 'mirror') {
    if (!flag('sandbox')) throw new DatalakeError('--sandbox is required: writes are allowed only to a Sandbox lake in this version')
    const payloads = JSON.parse(readFileSync(opt('in') ?? (() => { throw new DatalakeError('--in is required') })(), 'utf8'))
    const results = await mirror(payloads, lake, { send: flag('send') })
    for (const r of results) console.log(`${r.status.padEnd(18)} ${r.hash}`)
    if (!flag('send')) console.log('dry run: nothing written (add --send)')
    report({ command: 'mirror', mode: 'sandbox', sent: flag('send'), endpointHost: lake.host, results, summary: summarize(results),
      note: 'The SDK REST client has no delete: sandbox lakes are removed 24 h after creation, or from the console.' })
    return results.some((r) => r.status === 'conflict' || r.status.startsWith('inserted-m')) ? 1 : 0
  }
  if (cmd === 'cleanup') {
    const prior = JSON.parse(readFileSync(opt('report') ?? (() => { throw new DatalakeError('--report is required') })(), 'utf8'))
    const hashes = (prior.results ?? []).filter((r) => String(r.status).startsWith('inserted')).map((r) => r.hash)
    let remaining = 0
    for (const h of hashes) { const r = await fetchVerified(lake, h); if (r.status !== 'missing') remaining++; console.log(`${r.status === 'missing' ? 'gone     ' : 'present  '} ${h}`) }
    console.log(`${remaining} of ${hashes.length} synthetic payloads still present. The SDK REST client cannot delete: a Sandbox lake is removed 24 h after creation, or delete it in the console.`)
    return 0
  }
  if (cmd === 'trial') {
    if (!flag('sandbox')) throw new DatalakeError('--sandbox is required: the trial runs only against a Sandbox lake')
    if (!opt('report')) throw new DatalakeError('--report is required')
    const r = await trial(lake, { confirmHost: opt('confirm-sandbox-host'), send: flag('send'), count: Number(opt('count', 3)), token: cfg.token })
    for (const s of r.steps) console.log(`${s.name}: ${s.status ?? ''}${s.results ? JSON.stringify(summarize(s.results)) : ''}${s.absentMeansMissing ? ` absent→missing ${s.absentMeansMissing}; read without credential: ${s.readWithoutCredential}` : ''}`)
    if (!flag('send')) console.log('read-only checks and dry run only: nothing written (add --send)')
    report(r)
    return 0
  }
  throw new DatalakeError('usage: node tools/datalake.mjs compat | synth | probe | get | mirror | cleanup | trial (see the header of this file)')
}

if (process.argv[1] && resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  main(process.argv.slice(2)).then((code) => process.exit(code), (e) => {
    console.error(`✗ ${redact(e.message, [process.env.OXYON_DATALAKE_TOKEN])}`)
    process.exit(2)
  })
}
