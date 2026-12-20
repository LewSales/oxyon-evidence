#!/usr/bin/env python3
"""Verify an Oxyon evidence record without Oxyon's servers, JavaScript or APIs.

Python 3.9+ standard library only. Reads the evidence bundle (a local file, or a URL you
choose), the snapshot from GitHub at its pinned commit, and the chain from XYO's public
RPC and block CDN. Every hash is recomputed here.

    python verify_evidence.py bundle.json
    python verify_evidence.py bundle.json --plumbing-tx <sequence tx hash>   # chain checks on any real tx
    python verify_evidence.py records.json --authorization-tx <A hash> [--anchor-tx <C hash>]
    python verify/verify_evidence.py records/sequence/2026/10/09/<file>.json  # oxyon-evidence repository mode

bundle.json = {"authorization": {...}, "record": {...}, "batch": {...},
               "anchorTx": {"network": "sequence", "hash": "..."},          # optional until broadcast
               "authorizationTx": {"network": "sequence", "hash": "..."}}   # optional until broadcast

Exit codes: 0 no check failed ([pending] rows allowed, e.g. awaiting finality), 1 a check failed, 2 incomplete (a required file is
missing, or the evidence is malformed), 3 unavailable (a source could not be read after retries; nothing was concluded).

NOT checked here: secp256k1 signatures (the standard library has no secp256k1). This
script shows that the chain committed the hashes and that the producer's signed time
covers them. For signatures, run XYO's own validator (see independent-verification.md).
"""
import hashlib
import json
import sys
import urllib.error
import urllib.request

NETS = {
    'sequence': ('https://beta.api.chain.xyo.network/rpc', 'https://blocks.sequence.xyo.space'),
    'mainnet': ('https://api.chain.xyo.network/rpc', 'https://blocks.mainnet.xyo.space'),
}
UA = {'User-Agent': 'evidence-check/1', 'Content-Type': 'application/json'}


class Unavailable(Exception):
    """A source could not be read. Nothing about the evidence was concluded (exit 3)."""


def fetch(url, body=None, attempts=3):
    """GET (or POST `body`) with up to `attempts` tries on transient errors. A 404 is an
    answer and is raised as-is; anything still failing after the last try is Unavailable."""
    import time
    host = urllib.request.urlparse(url).netloc
    req = urllib.request.Request(url, data=None if body is None else json.dumps(body).encode(), headers=UA)
    for attempt in range(1, attempts + 1):
        try:
            with urllib.request.urlopen(req, timeout=30) as r:
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise
            last = f'HTTP {e.code}'
        except (urllib.error.URLError, OSError, ValueError) as e:  # refused, reset, DNS, TLS, timeout
            last = type(getattr(e, 'reason', None) or e).__name__
        if attempt < attempts:
            time.sleep(1.5 * attempt)
    raise Unavailable(f'{host} could not be read after {attempts} tries ({last})')


def rpc(net, method, params):
    try:
        out = json.loads(fetch(NETS[net][0], {'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}))
    except ValueError as e:
        raise Unavailable(f'{method} answered with something that is not JSON') from e
    if 'error' in out:
        raise RuntimeError(f"{method}: {out['error']}")
    return out['result']


def xyo_hash(obj, data=False):
    """XYO payload hash: SHA-256 of compact JSON, keys sorted at every level (inside arrays too),
    '_' fields removed; with data=True '$' fields are removed as well (the hash signatures cover)."""
    def deep(v):
        if isinstance(v, dict):
            return {k: deep(v[k]) for k in sorted(v)}
        if isinstance(v, list):
            return [deep(x) for x in v]
        return v
    top = {k: v for k, v in obj.items() if not k.startswith('_') and not (data and k.startswith('$'))}
    return hashlib.sha256(json.dumps(deep(top), separators=(',', ':'), ensure_ascii=False).encode()).hexdigest()


# Each network's chain id, as its own RPC reports it (finalizationViewer_head, 2026-10-29).
CHAIN_IDS = {
    'sequence': '4b43a753c8024c0e5000e8ac948ac0063ac624bc',
    'mainnet': '319e667ced10452a117472811130444ded357f26',
}
MAX_TX_WINDOW = 10000  # exp - nbf limit in XYO's TransactionDurationValidator
TRANSFER = 'network.xyo.transfer'


def tx_integrity(tx, payloads, net, tx_hash=None):
    """Check a hydrated transaction [tx, payloads] from its own bytes. Every hash is recomputed
    here; hash metadata that arrives with the data ('_hash', '_dataHash') is never trusted.

    Returns {'problems': [...], 'unverified': [...], 'transfers': [(from, to, atto)], 'elevated': n}.
    A problem means the data is not what the signed transaction commits to. 'unverified' lists
    what this script cannot decide alone. Unknown schemas, off-chain payloads and storage
    metadata are allowed: only what the signature covers is required to match.
    Integrity is not inclusion: whether and where the transaction landed is checked separately.
    """
    import re
    hex40, hex64 = re.compile(r'[0-9a-f]{40}'), re.compile(r'[0-9a-f]{64}')
    problems, unverified, transfers = [], [], []
    out = {'problems': problems, 'unverified': unverified, 'transfers': transfers, 'elevated': 0}
    if not isinstance(tx, dict) or not isinstance(payloads, list) or not all(isinstance(p, dict) for p in payloads):
        problems.append('not a [transaction, payloads] pair')
        return out
    try:
        is_list = lambda v, pat: isinstance(v, list) and all(isinstance(x, str) and pat.fullmatch(x) for x in v)
        if tx.get('schema') != 'network.xyo.boundwitness':
            problems.append(f"schema is {tx.get('schema')!r}, not a bound witness")
        if net not in CHAIN_IDS:
            problems.append(f'unknown network {net!r}')
        elif tx.get('chain') != CHAIN_IDS[net]:
            problems.append(f"chain {str(tx.get('chain'))[:12]}… is not {net} ({CHAIN_IDS[net][:12]}…)")
        mine = xyo_hash(tx)
        if tx_hash is not None and mine != str(tx_hash).lower():
            problems.append(f'transaction hashes to {mine[:16]}…, not {str(tx_hash)[:16]}… (edited, or another transaction)')
        if '_hash' in tx and tx['_hash'] != mine:
            problems.append("the transaction's _hash metadata does not match its content")
        addresses, hashes, schemas = tx.get('addresses'), tx.get('payload_hashes'), tx.get('payload_schemas')
        if not is_list(addresses, hex40) or not addresses:
            problems.append('addresses are missing or not 40-hex')
            addresses = []
        if not is_list(hashes, hex64):
            problems.append('payload_hashes are missing or not 64-hex')
            hashes = []
        if not isinstance(schemas, list) or len(schemas) != len(hashes):
            problems.append('payload_schemas do not line up with payload_hashes')
            schemas = [None] * len(hashes)
        if not isinstance(tx.get('$signatures'), list) or len(tx['$signatures']) != len(addresses):
            problems.append('one signature per address is required')
        sender = tx.get('from')
        if not (isinstance(sender, str) and hex40.fullmatch(sender) and sender in addresses):
            problems.append('from is not one of the signing addresses')
        nbf, exp = tx.get('nbf'), tx.get('exp')
        if not (isinstance(nbf, int) and isinstance(exp, int) and 0 <= nbf < exp and exp - nbf <= MAX_TX_WINDOW):
            problems.append(f'nbf/exp ({nbf}, {exp}) are not a valid window')
        fees = tx.get('fees')
        if not (isinstance(fees, dict) and all(isinstance(fees.get(k), str) and re.fullmatch(r'[0-9a-f]+', fees[k]) for k in ('base', 'gasLimit', 'gasPrice', 'priority'))):
            problems.append('fees are missing or not hex')

        committed = dict(zip(hashes, schemas))
        by_hash = {}
        for p in payloads:
            h = xyo_hash(p)
            by_hash[h] = p
            if '_hash' in p and p['_hash'] != h:
                problems.append(f"a {p.get('schema')} payload's _hash metadata does not match its content")
            if h not in committed:
                problems.append(f"a {p.get('schema')} payload ({h[:12]}…) is not committed by the signed transaction")
            elif committed[h] != p.get('schema'):
                problems.append(f"payload {h[:12]}… is committed as {committed[h]}, not {p.get('schema')}")

        script = tx.get('script', [])
        if not isinstance(script, list) or not all(isinstance(op, str) for op in script):
            problems.append('script is not a list of strings')
            script = []
        for op in script:
            if not op.startswith('elevate|'):
                continue  # other opcodes are not interpreted here
            h = op[len('elevate|'):]
            if not hex64.fullmatch(h):
                problems.append(f'malformed elevate operation {op[:24]}…')
                continue
            out['elevated'] += 1
            if h not in committed:
                problems.append(f'elevated hash {h[:12]}… is not in payload_hashes')
            p = by_hash.get(h)
            if p is None:
                problems.append(f'elevated payload {h[:12]}… is missing or does not match its hash')
                continue
            if p.get('schema') != TRANSFER:
                continue
            # XL1 transfers move the chain's native token; the chain id above fixes which one.
            src, moves = p.get('from'), p.get('transfers')
            if not (isinstance(src, str) and hex40.fullmatch(src)) or not isinstance(moves, dict) or not moves:
                problems.append(f'transfer {h[:12]}… has no valid sender or recipients')
                continue
            if src != sender:
                unverified.append(f'transfer {h[:12]}… is from {src[:8]}…, not the signer; XYO allows that only under a signer authorization this script does not check')
            for to, amount in moves.items():
                if not (isinstance(to, str) and hex40.fullmatch(to) and isinstance(amount, str) and re.fullmatch(r'(0x)?[0-9a-f]+', amount)):
                    problems.append(f'transfer {h[:12]}… has a malformed recipient or amount')
                    continue
                transfers.append((src, to, int(amount, 16)))
    except Exception as e:  # malformed input must fail the check, never crash the verifier
        problems.append(f'unreadable transaction ({type(e).__name__})')
    return out


def tx_on_chain(net, tx_hash):
    head = rpc(net, 'finalizationViewer_head', [])[0]
    found = rpc(net, 'transactionViewer_byHash', [tx_hash])
    if not found:
        return {'found': False}
    tx = found[0]
    block = payloads = None
    for n in range(tx['nbf'], tx['exp'] + 1):  # a transaction can only land in nbf..exp
        try:
            bw, ps = json.loads(fetch(f"{NETS[net][1]}/block/number/{n}.json"))
        except urllib.error.HTTPError:
            continue  # 404: no such block (yet). An unreachable CDN is Unavailable, not "not found".
        if tx_hash in bw['payload_hashes']:
            block, payloads = bw, ps
            break
    clock = next((p for p in payloads or [] if p.get('schema') == 'network.xyo.time'), None)
    return {
        'found': True, 'tx': tx, 'head': head, 'block': block,
        'integrity': tx_integrity(tx, found[1] if len(found) > 1 else [], net, tx_hash),
        'inWindow': bool(block) and tx['nbf'] <= block['block'] <= tx['exp'],
        'txHashOk': xyo_hash(tx) == tx_hash,
        'blockHashOk': bool(block) and xyo_hash(block) == block['_hash'],
        'clockSigned': bool(clock) and xyo_hash(clock) in block['payload_hashes'],
        'time': clock['epoch'] if clock else None,
        'final': bool(block) and block['block'] <= head['block'],
        # Awaiting finality (not a failure): in a block above the finalized head XYO RPC reports, or in no
        # block yet while its nbf..exp window still reaches above that head, so it can still land.
        'pending': (block['block'] > head['block']) if block else tx['exp'] > head['block'],
        'sameChain': head['chain'] == tx['chain'],
        'producer': block['addresses'][0] if block else None,
    }


REVOCATION_SCHEMA = 'oxyon.evidence.revocation.v1'
DIRECT_SCAN_LIMIT = 5000
REVOCATION_DEFINITION = ('a revocation counts only as a transaction of the block (listed in the block\'s own payload_hashes, '
                         'so validated by the chain) whose sender and first signer are the issuer, on the same chain, binding an '
                         'oxyon.evidence.revocation.v1 record whose revokes field is this authorization\'s hash. Its signature '
                         'is accepted as the chain validated it; this script does not check secp256k1 signatures')


def revocations_in_block(bw, ps, issuer, auth_hash, chain_id, lookup=None):
    """(revoked, unreadable, issuer_txs) for one block under the clarified definition (Sprint 012). A bound witness that
    is not a transaction of the block (for example an elevated payload), or whose sender or first signer is not the
    issuer, never counts. Oxyon commits records by hash, so a revocation record is read from the block's payloads or,
    failing that, from `lookup(hash)` (the published copy, accepted only if it re-hashes to the committed hash). A
    qualifying transaction whose record cannot be read is unreadable: its target is unknown."""
    top = set(bw.get('payload_hashes') or [])
    by_hash = {xyo_hash(p): p for p in ps if isinstance(p, dict)}
    revoked, unreadable = False, []
    issuer_txs = sum(1 for p in ps if isinstance(p, dict) and p.get('schema') == 'network.xyo.boundwitness'
                     and xyo_hash(p) in top and p.get('from') == issuer and (p.get('addresses') or [None])[0] == issuer)
    for p in ps:
        if not isinstance(p, dict) or p.get('schema') != 'network.xyo.boundwitness':
            continue
        schemas = p.get('payload_schemas') or []
        if REVOCATION_SCHEMA not in schemas:
            continue
        h = xyo_hash(p)
        signers = p.get('addresses') or []
        if h not in top or p.get('from') != issuer or not signers or signers[0] != issuer or p.get('chain') != chain_id:
            continue
        hashes = p.get('payload_hashes') or []
        for i, s in enumerate(schemas):
            if s != REVOCATION_SCHEMA:
                continue
            want = hashes[i] if i < len(hashes) else None
            rec = by_hash.get(want) if want else None
            if rec is None and want and lookup:
                rec = lookup(want)
                rec = rec if isinstance(rec, dict) and xyo_hash(rec) == want else None
            if rec is None or not well_formed_revocation(rec):
                unreadable.append(h)  # absent, not matching its hash, or malformed: its target cannot be read
            elif rec['revokes'] == auth_hash:
                revoked = True
    return revoked, unreadable, issuer_txs


def well_formed_revocation(rec):
    """A revocation record names its schema and exactly one target: a 64-hex authorization hash."""
    t = rec.get('revokes')
    return (rec.get('schema') == REVOCATION_SCHEMA and isinstance(t, str) and len(t) == 64
            and all(c in '0123456789abcdef' for c in t))


def block_matches_view(bw, n, chain_id):
    """The block read is the one asked for, on the expected chain, and its hash recomputes (Sprint 012b)."""
    return (isinstance(bw, dict) and bw.get('block') == n and bw.get('chain') == chain_id
            and isinstance(bw.get('_hash'), str) and xyo_hash(bw) == bw['_hash'])


class HistoryIncomplete(Exception):
    """XYO's balance history cannot be relied on for this interval: the revocation check is not evaluated."""


def issuer_outgoing_blocks(net, issuer, lo, hi):
    """Blocks in lo..hi where the issuer SENT a transaction, from XYO RPC's balance history. Every transaction pays its fee
    as a transfer from its sender, so every issuer transaction is listed, as complete as XYO's history. Raises
    HistoryIncomplete unless the reported range covers the whole interval and every entry is well formed."""
    try:
        r = rpc(net, 'accountBalanceViewer_qualifiedAccountBalanceHistories', [[issuer], {}])
    except (Unavailable, RuntimeError) as e:
        raise HistoryIncomplete(f'balance history unavailable ({str(e)[:80]})')
    if not (isinstance(r, list) and len(r) == 2 and isinstance(r[0], dict) and isinstance(r[1], dict)):
        raise HistoryIncomplete('balance history malformed')
    span = r[1].get('range')
    if not (isinstance(span, list) and len(span) == 2 and all(isinstance(x, int) for x in span) and span[0] <= lo and span[1] >= hi):
        raise HistoryIncomplete(f'balance history covers {span}, not #{lo}–#{hi}')
    entries = r[0].get(issuer)
    if not isinstance(entries, list):
        raise HistoryIncomplete('balance history has no entry list for the issuer')
    out = set()
    for e in entries:
        if not (isinstance(e, list) and len(e) == 3 and isinstance(e[0], dict) and isinstance(e[0].get('block'), int) and isinstance(e[2], dict)):
            raise HistoryIncomplete('balance history entry malformed')
        if e[2].get('from') == issuer and lo <= e[0]['block'] <= hi:
            out.add(e[0]['block'])
    return sorted(out), span, r[1].get('head')


def published_revocation(root, net):
    """Reads keys/<net>/revocations/<hash>.json from the evidence repository, if present (re-hashed by the caller)."""
    import os
    def lookup(h):
        if not (is_hex64(h) and is_network(net)):
            return None
        try:
            with open(inside(root, 'keys', net, 'revocations', f'{h}.json'), encoding='utf-8') as f:
                return json.load(f)
        except (OSError, ValueError, RepositoryError):
            return None
    return lookup if root else None


def revocation_check(net, issuer, auth_hash, chain_id, lo, hi, lookup=None, facts=None):
    """(ok, detail): True only after a complete check found no qualifying revocation; False when one revokes this
    authorization; None when the check could not be completed (never a pass). `facts` (a dict) receives the history
    views used, for the receipt. XYO's API offers no atomic snapshot, so none is claimed: the history is read before
    and after the block reads and must list the same issuer blocks, and every block read must match the chain view."""
    facts = {} if facts is None else facts
    try:
        direct = hi - lo <= DIRECT_SCAN_LIMIT
        if direct:
            blocks, how, span = list(range(lo, hi + 1)), f'scanned every block #{lo}–#{hi} on chain', None
        else:
            blocks, span, head = issuer_outgoing_blocks(net, issuer, lo, hi)
            facts['history'] = [{'head': head, 'range': span, 'issuerBlocks': blocks}]
            how = (f"interval of {hi - lo:,} blocks: checked the issuer's {len(blocks)} outgoing-transaction block(s) in "
                   f"#{lo}–#{hi}, as listed by XYO RPC's balance history (complete as XYO reports it, #{span[0]}–#{span[1]})")
        found, unreadable = [], []
        for n in blocks:
            try:
                raw = json.loads(fetch(f"{NETS[net][1]}/block/number/{n}.json"))
                bw, ps = raw
            except urllib.error.HTTPError:
                return None, f'block #{n} could not be read, so the revocation check is incomplete; not evaluated'
            except (TypeError, ValueError):
                return None, f'block #{n} is malformed, so the revocation check is incomplete; not evaluated'
            if not block_matches_view(bw, n, chain_id):
                return None, (f'block #{n} as served is not block #{n} of this chain with a hash that recomputes, so the chain '
                              'view is inconsistent; not evaluated')
            rev, unk, txs = revocations_in_block(bw, ps, issuer, auth_hash, chain_id, lookup)
            if not direct and not txs:
                return None, (f'the balance history lists an issuer transfer in block #{n}, but that block has no transaction '
                              'sent and signed by the issuer, so the history is inconsistent; not evaluated')
            if rev:
                found.append(n)
            unreadable += [(n, u) for u in unk]
        if not direct:
            again, span2, head2 = issuer_outgoing_blocks(net, issuer, lo, hi)
            facts['history'].append({'head': head2, 'range': span2, 'issuerBlocks': again})
            if again != blocks:
                return None, (f"XYO RPC's balance history changed during the check (issuer blocks {blocks} then {again}), "
                              'so no single view was checked; not evaluated')
        if found:
            return False, f'{how}; revocation of this authorization in #{found}'
        if unreadable:
            return None, (f'{how}; an issuer revocation transaction in #{unreadable[0][0]} commits a record that is not in the block, '
                          'not published in keys/<network>/revocations/ under its hash, or malformed, so its target cannot be '
                          'read; not evaluated')
        return True, f'{how}; {REVOCATION_DEFINITION}'
    except HistoryIncomplete as e:
        return None, f'interval #{lo}–#{hi} is longer than {DIRECT_SCAN_LIMIT:,} blocks and {e}; not evaluated'
    except Unavailable as e:
        return None, f'revocation check incomplete ({str(e)[:80]}); not evaluated'


# ── WinLEW airdrop records (snapshot on XL1, payouts on Solana) ───────────────
AIRDROP_SNAPSHOT, AIRDROP_DISTRIBUTION = 'winlew.airdrop.snapshot.v1', 'winlew.airdrop.distribution.v1'
SOLANA_RPC = 'https://api.mainnet-beta.solana.com'
SOLSCAN_TX = 'https://solscan.io/tx/'


def _is_sol_address(s):
    import re
    return isinstance(s, str) and re.fullmatch(r'[1-9A-HJ-NP-Za-km-z]{32,44}', s) is not None


def _is_raw(s):
    import re
    return isinstance(s, str) and re.fullmatch(r'0|[1-9][0-9]*', s) is not None


def airdrop_snapshot_problems(c):
    """Structural problems in a winlew.airdrop.snapshot.v1 artifact (an empty list means well formed)."""
    p = []
    if not isinstance(c, dict) or c.get('schema') != AIRDROP_SNAPSHOT:
        return ['not a winlew.airdrop.snapshot.v1 artifact']
    tok = c.get('token') or {}
    if not _is_sol_address(tok.get('mint')) or not isinstance(tok.get('decimals'), int):
        p.append('token mint or decimals missing')
    rs = c.get('recipients')
    if not isinstance(rs, list) or not rs:
        return p + ['no recipients']
    wallets = [r.get('wallet') if isinstance(r, dict) else None for r in rs]
    if not all(_is_sol_address(w) for w in wallets):
        p.append('a recipient is not a Solana address')
    if len(set(wallets)) != len(wallets):
        p.append('a wallet is listed twice')
    if wallets != sorted(wallets, key=lambda w: w or ''):
        p.append('recipients are not in wallet order')
    if not all(isinstance(r, dict) and _is_raw(r.get('amountRaw')) and r['amountRaw'] != '0' for r in rs):
        p.append('an amount is not a positive integer in base units')
    else:
        total = sum(int(r['amountRaw']) for r in rs)
        t = c.get('totals') or {}
        if t.get('recipients') != len(rs) or t.get('amountRaw') != str(total):
            p.append(f'totals do not add up ({len(rs)} recipients, {total} base units)')
    ex = {e.get('wallet') for e in c.get('excluded') or [] if isinstance(e, dict)}
    if ex & set(wallets) or (c.get('treasury') and c['treasury'] in wallets):
        p.append('an excluded or treasury address is also a recipient')
    return p


# ── Source provenance (2026-12-20) ───────────────────────────────────────────────────────────────────────
# Content integrity (the bytes hash to the committed SHA-256) and source provenance (those bytes are the file
# at the declared repository, commit and path) are separate claims. A matching hash never establishes
# provenance: the declared fields must agree with each other and with the URL, by strict parsing, and the
# bytes must actually be retrieved from that URL with no redirect leaving it.

SOURCE_HOST, REPOSITORY_HOST = 'raw.githubusercontent.com', 'github.com'


class SourceRedirect(Exception):
    """The source server redirected away from the declared pinned URL."""


def _name_ok(seg):
    import re
    return isinstance(seg, str) and re.fullmatch(r'[A-Za-z0-9_.-]{1,100}', seg) is not None and seg not in ('.', '..')


def _strict_https(url, host):
    """Path segments of an https URL on exactly `host` (no port, credentials, query or fragment), else None."""
    from urllib.parse import urlsplit
    if not isinstance(url, str) or any(c.isspace() or ord(c) < 32 for c in url) or '\\' in url or '%' in url:
        return None
    try:
        u = urlsplit(url)
        port = u.port
    except ValueError:
        return None
    if u.scheme != 'https' or u.hostname != host or u.netloc != host or port is not None or u.query or u.fragment or '?' in url or '#' in url:
        return None
    if not u.path.startswith('/') or '//' in u.path:
        return None
    return u.path[1:].split('/')


def source_provenance(record):
    """(kind, problems, canonical_url). kind is 'pinned' (a public file at a commit) or 'archived' (the
    archived copy is the only source). problems is a list; empty means the declared fields agree."""
    import re
    src = record.get('source') if isinstance(record.get('source'), dict) else {}
    want = (record.get('content') or {}).get('sha256')
    if not src.get('url'):
        expect = f'blobs/sha256/{want[:2]}/{want}.json' if is_hex64(want) else None
        problems = [] if expect and src.get('path') == expect else [f"the archived source should be named {expect or 'by a valid SHA-256'}, not {str(src.get('path'))[:80]!r}"]
        if src.get('repository') or src.get('commit'):
            problems.append('an archived-source record also declares a repository or commit')
        return 'archived', problems, None
    problems = []
    repo = _strict_https(src.get('repository'), REPOSITORY_HOST)
    if not (repo and len(repo) == 2 and all(_name_ok(x) for x in repo)):
        problems.append('repository is not https://github.com/<owner>/<name>')
        repo = None
    commit = src.get('commit')
    if not (isinstance(commit, str) and re.fullmatch(r'[0-9a-f]{40}', commit)):
        problems.append('commit is not a full 40-character lowercase SHA')
        commit = None
    path = src.get('path')
    if not (isinstance(path, str) and path and all(_name_ok(x) for x in path.split('/'))):
        problems.append('path is not a safe repository path')
        path = None
    canonical = f'https://{SOURCE_HOST}/{repo[0]}/{repo[1]}/{commit}/{path}' if repo and commit and path else None
    if canonical and src.get('url') != canonical:
        problems.append(f'url is not the one its repository, commit and path define ({canonical})')
    elif not canonical and _strict_https(src.get('url'), SOURCE_HOST) is None:
        problems.append(f'url is not a plain https URL on {SOURCE_HOST}')
    return 'pinned', problems, (canonical if not problems else None)


def fetch_pinned(canonical, attempts=3):
    """The bytes at exactly `canonical`. A redirect is followed only to the same URL; anywhere else raises
    SourceRedirect, and the final address is checked again after the response."""
    import time

    class Pinned(urllib.request.HTTPRedirectHandler):
        def redirect_request(self, req, fp, code, msg, headers, newurl):
            if newurl != canonical:
                raise SourceRedirect(f'redirected (HTTP {code}) away from the pinned URL')
            return super().redirect_request(req, fp, code, msg, headers, newurl)
    opener = urllib.request.build_opener(Pinned)
    last = 'no answer'
    for attempt in range(1, attempts + 1):
        try:
            with opener.open(urllib.request.Request(canonical, headers=UA), timeout=30) as r:
                if r.geturl() != canonical:
                    raise SourceRedirect('the response came from another address')
                return r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                raise Unavailable(f'{SOURCE_HOST} answered 404 for the pinned file')
            last = f'HTTP {e.code}'
        except (urllib.error.URLError, OSError, ValueError) as e:
            if isinstance(getattr(e, 'reason', None), SourceRedirect):
                raise e.reason
            last = type(getattr(e, 'reason', None) or e).__name__
        if attempt < attempts:
            time.sleep(1.5 * attempt)
    raise Unavailable(f'{SOURCE_HOST} could not be read after {attempts} tries ({last})')


def source_rows(record, read_archived, fetcher=None):
    """(rows, raw, where): the source checks as (ok, title, detail) rows, the bytes the content check used,
    and where they were read from (stated as it happened: the pinned URL, or the archived copy and why).
    Content integrity and source provenance are separate rows; a matching hash never stands in for provenance."""
    import hashlib as _h
    fetcher = fetcher or fetch_pinned
    src = record.get('source') if isinstance(record.get('source'), dict) else {}
    want = (record.get('content') or {}).get('sha256')
    kind, problems, canonical = source_provenance(record)
    rows, retrieved, why = [], False, ''
    raw = None
    if kind == 'pinned':
        rows.append((not problems, 'Source provenance: repository, commit, path and URL agree',
                     f"{src.get('repository')} @ {str(src.get('commit'))[:10]}, file {src.get('path')}" if not problems else '; '.join(problems)))
        if canonical:
            try:
                raw, retrieved = fetcher(canonical), True
                where = f'{SOURCE_HOST} at commit {canonical.split("/")[5][:10]}'
            except (Unavailable, SourceRedirect) as e:
                why = str(e)
        else:
            why = 'the declared source is inconsistent, so it was not read'
        if raw is None:
            a = read_archived()
            raw, where = (a, f'the archived copy ({why})') if a is not None else (b'', f'nowhere ({why}; no archived copy)')
    else:
        rows.append((not problems, 'The archived source is addressed by its SHA-256', src.get('path') if not problems else '; '.join(problems)))
        a = read_archived()
        raw, where = (a, "the archived copy, this record's only source") if a is not None else (b'', 'nowhere: the archived copy is missing')
    sha = _h.sha256(raw).hexdigest()
    rows.append((sha == want and len(raw) == (record.get('content') or {}).get('bytes'),
                 'Snapshot bytes match the record', f"{len(raw)} bytes from {where}, sha256 {sha[:16]}…"))
    if kind == 'pinned' and not problems:
        # Integrity from the archived copy does not show that the bytes are the file at the declared source.
        rows.append((True if retrieved and sha == want else False if retrieved else None,
                     'Source provenance: these bytes were read from the pinned URL',
                     canonical if retrieved else f'not established ({why}); integrity may still hold from the archived copy, provenance is not shown'))
    return rows, raw, where


def find_record_bundle(root, record_hash):
    """The published bundle of an Oxyon record, located through index.json and re-hashed (None if absent or wrong)."""
    import os
    try:
        def read(rel, mode='rb'):
            with open(inside(root, rel), mode) as f:
                return f.read()
        idx = json.loads(read('index.json'))
        entry = next(e for e in idx.get('records', []) if e.get('record') == record_hash)
        b = json.loads(read(entry['path']))
        sha = b['record']['content']['sha256']
        if not is_hex64(sha):
            return None
        raw = read(os.path.join('blobs', 'sha256', sha[:2], sha + '.json'))
    except (OSError, ValueError, StopIteration, KeyError, TypeError, RepositoryError):
        return None
    if xyo_hash(b['record']) != record_hash or hashlib.sha256(raw).hexdigest() != b['record']['content']['sha256']:
        return None
    return b, raw


def solana_rpc(url, method, params):
    out = json.loads(fetch(url, {'jsonrpc': '2.0', 'id': 1, 'method': method, 'params': params}))
    if 'error' in out:
        raise RuntimeError(f"{method}: {str(out['error'])[:120]}")
    return out.get('result')


def solana_mint_deltas(tx, mint):
    """{owner: post - pre} for one mint's token balances in a parsed Solana transaction, and the decimals seen."""
    meta = tx.get('meta') or {}
    bal, decimals = {}, set()
    for sign, key in ((-1, 'preTokenBalances'), (1, 'postTokenBalances')):
        for b in meta.get(key) or []:
            if b.get('mint') != mint:
                continue
            amt = (b.get('uiTokenAmount') or {})
            decimals.add(amt.get('decimals'))
            bal[b.get('owner')] = bal.get(b.get('owner'), 0) + sign * int(amt.get('amount', '0'))
    return {k: v for k, v in bal.items() if v}, decimals


def solana_payout_problems(tx, expected, mint, decimals, treasury):
    """Why one Solana transaction does not pay exactly `expected` ({wallet: raw}) of `mint` from `treasury`."""
    if not tx:
        return ['not found on Solana at finalized commitment']
    if (tx.get('meta') or {}).get('err') is not None:
        return ['the transaction failed on Solana']
    deltas, seen = solana_mint_deltas(tx, mint)
    p = []
    if seen - {decimals}:
        p.append(f'token decimals {sorted(seen, key=str)} differ from the snapshot ({decimals})')
    for w, amt in expected.items():
        if deltas.get(w, 0) != amt:
            p.append(f'{w[:6]}… received {deltas.get(w, 0)}, expected {amt}')
    total = sum(expected.values())
    senders = {o: -d for o, d in deltas.items() if d < 0}
    if treasury and senders.get(treasury) != total:
        p.append(f'the treasury sent {senders.get(treasury, 0)}, expected {total}')
    elif not treasury and (len(senders) != 1 or sum(senders.values()) != total):
        p.append('not a single sender of exactly the listed total')
    extra = [o for o, d in deltas.items() if d > 0 and o not in expected]
    if extra:
        p.append(f'{len(extra)} other wallet(s) also received this token in the same transaction')
    return p


def check_airdrop_distribution(c, root, solana_url, add, state):
    """The distribution pays exactly the anchored snapshot, every payout is on Solana as listed, and the snapshot was
    committed on XL1 before the first payout."""
    if not isinstance(c, dict) or c.get('schema') != AIRDROP_DISTRIBUTION:
        add(False, 'Airdrop distribution is well formed', 'not a winlew.airdrop.distribution.v1 artifact')
        return
    ref = (c.get('snapshot') or {}).get('record')
    found = find_record_bundle(root, ref) if isinstance(ref, str) else None
    if not found:
        add(None, 'The snapshot it pays is published', f'snapshot record {str(ref)[:16]}… is not in this repository (or does not re-hash); not evaluated')
        return
    sb, sraw = found
    try:
        snap = json.loads(sraw.decode('utf-8'))
    except ValueError:
        snap = None
    probs = airdrop_snapshot_problems(snap)
    add(not probs and sb['record']['claim']['type'] == 'winlew.airdrop.snapshot', 'The snapshot it pays is published and well formed',
        f"snapshot record {ref[:16]}…, {len(snap['recipients'])} recipients" if not probs else '; '.join(probs[:3]))
    if probs:
        return
    want = {r['wallet']: r['amountRaw'] for r in snap['recipients']}
    ts = c.get('transfers') if isinstance(c.get('transfers'), list) else []
    got = {}
    for t in ts:
        if isinstance(t, dict) and t.get('wallet') not in got:
            got[t.get('wallet')] = t.get('amountRaw')
    exact = (len(ts) == len(want) == len(got) and got == want and c.get('token') == snap['token'] and c.get('treasury') == snap.get('treasury')
             and all(isinstance(t.get('signature'), str) for t in ts))
    add(exact, 'Payouts match the snapshot exactly',
        f'{len(ts)} transfers to {len(want)} snapshot recipients, same amounts, token and treasury' if exact
        else 'the transfer list differs from the snapshot (missing, extra, duplicated or different amounts, token or treasury)')
    if not exact:
        return
    by_sig = {}
    for t in ts:
        by_sig.setdefault(t['signature'], {})[t['wallet']] = int(t['amountRaw'])
    mint, dec, treasury = snap['token']['mint'], snap['token']['decimals'], snap.get('treasury')
    bad, times, unavailable = [], [], None
    for i, (sig, expected) in enumerate(sorted(by_sig.items())):
        try:
            tx = solana_rpc(solana_url, 'getTransaction', [sig, {'encoding': 'jsonParsed', 'commitment': 'finalized', 'maxSupportedTransactionVersion': 0}])
        except (Unavailable, RuntimeError, ValueError) as e:
            unavailable = str(e)[:100]
            break
        pr = solana_payout_problems(tx, expected, mint, dec, treasury)
        if pr:
            bad.append((sig, pr))
        elif tx.get('blockTime') is not None:
            times.append(tx['blockTime'] * 1000)
        if i % 10 == 9:
            import time
            time.sleep(0.5)  # public RPC rate limits
    if unavailable:
        add(None, 'Every payout is on Solana as listed', f'Solana RPC could not be read ({unavailable}); not evaluated')
        return
    add(not bad, 'Every payout is on Solana as listed',
        f'{len(by_sig)} transaction(s), finalized as {solana_url} reports, each moving exactly the listed amounts of {mint[:6]}… from the treasury'
        if not bad else f"{len(bad)} transaction(s) differ, e.g. {bad[0][0][:12]}…: {'; '.join(bad[0][1][:2])}")
    state('Check any payout yourself (a statement, not a check)', f'{SOLSCAN_TX}<signature>, e.g. {SOLSCAN_TX}{ts[0]["signature"]}')
    srec = sb.get('receipt') or {}
    if srec.get('tx') and times and len(times) == len(by_sig):
        leg = tx_on_chain(sb['record']['subject']['network'], srec['tx'])
        if leg.get('found') and leg.get('time') is not None and leg.get('final'):
            add(leg['time'] <= min(times), 'The snapshot was on XL1 before the first payout',
                f"snapshot anchored at {leg['time']} (XL1 block #{leg['block']['block']}), first payout at {min(times)} (Solana block time)")
        else:
            add(None, 'The snapshot was on XL1 before the first payout', 'the snapshot anchor is not final on XL1 yet; not evaluated')
    else:
        add(None, 'The snapshot was on XL1 before the first payout', 'no anchored snapshot transaction or payout times to compare; not evaluated')


def leg_verdict(c, signer, commits):
    """One on-chain leg: (True, None) final and intact; (False, None) an actual failure; (None, why) pending.

    FAILED stays for integrity failures: wrong chain, wrong hash, wrong signer, missing commitments, a bad block
    hash or clock, a block outside nbf..exp, or a window that has passed with the transaction in none of its
    blocks. Only an intact transaction still awaiting XYO RPC's reported finality is pending. Finality here is
    always as reported by XYO RPC, never established independently."""
    if not (c['sameChain'] and c['txHashOk'] and c['tx']['addresses'][0] == signer and commits):
        return False, None
    head = c['head']['block']
    if c['block']:
        if not (c['blockHashOk'] and c['clockSigned'] and c['inWindow']):
            return False, None
        if c['final']:
            return True, None
        return None, (f"Pending: block #{c['block']['block']} is above the finalized head reported by XYO RPC "
                      f"(#{head}); not a failure, re-run later")
    if c['pending']:
        return None, (f"Pending: not yet in a block at or below the finalized head reported by XYO RPC (#{head}); "
                      f"its window runs to #{c['tx']['exp']}; not a failure, re-run later")
    return False, None


# ── Repository boundary (2026-12-20) ──────────────────────────────────────────────────────────────────────
# One place decides which folder is the evidence repository, and every evidence file is opened through
# inside(), which refuses a path that resolves (through "..", a symbolic link or a junction) outside it.
# A folder that passes is only structurally an oxyon-evidence clone: that says nothing about authenticity,
# which still rests on the hash, signature, authorization, revocation and chain checks below.

class RepositoryError(Exception):
    """The repository boundary could not be established or would be left. Reported as INCOMPLETE."""


REPOSITORY_MARKERS = ('index.json', 'keys/', 'verify/verify_evidence.py')


def _real(path):
    import os
    return os.path.realpath(os.path.abspath(path))


def is_hex64(v):
    import re
    return isinstance(v, str) and re.fullmatch(r'[0-9a-f]{64}', v) is not None


def is_network(v):
    import re
    return isinstance(v, str) and re.fullmatch(r'[a-z0-9-]{1,32}', v) is not None


def within(base, path):
    """True if `path`, fully resolved, is `base` or below it."""
    import os
    b, p = os.path.normcase(_real(base)), os.path.normcase(_real(path))
    try:
        return os.path.commonpath([b, p]) == b
    except ValueError:  # different drives
        return False


def is_repository_root(folder):
    """All three markers together: index.json, keys/ and the verifier at verify/verify_evidence.py."""
    import os
    return (os.path.isfile(os.path.join(folder, 'index.json')) and os.path.isdir(os.path.join(folder, 'keys'))
            and os.path.isfile(os.path.join(folder, 'verify', 'verify_evidence.py')))


def resolve_root(path, explicit=None):
    """The validated repository root (canonical path) for the evidence file at `path`, or None.
    An explicit --root must pass the same structural check as a discovered one. Without it, the nearest
    folder above the file that holds all the markers; a folder with only some of them (a stray keys/ or
    blobs/) is never taken for the repository."""
    import os
    if explicit is not None:
        r = _real(explicit)
        if not (os.path.isdir(r) and is_repository_root(r)):
            raise RepositoryError(f'--root {explicit} is not an oxyon-evidence repository '
                                  f'(it needs {", ".join(REPOSITORY_MARKERS)} together)')
        return r
    d = os.path.dirname(_real(path))
    while True:
        if is_repository_root(d):
            return d
        parent = os.path.dirname(d)
        if parent == d:
            return None
        d = parent


def inside(base, *parts):
    """The resolved path of `parts` under `base`; RepositoryError if it would resolve outside `base`."""
    import os
    p = _real(os.path.join(base, *parts))
    if not within(base, p):
        raise RepositoryError(f"{'/'.join(str(x) for x in parts)} resolves outside {base}")
    return p


def archive_base(path, root):
    """Bundle mode: where blobs/ is read. Inside a repository, the nearest folder from the bundle up to the
    root that holds blobs/ (never above the root). Outside any repository, the bundle's own folder only."""
    import os
    here = os.path.dirname(_real(path))
    if root is None:
        return here
    d = here
    while within(root, d):
        if os.path.isdir(os.path.join(d, 'blobs')):
            return d
        if os.path.normcase(d) == os.path.normcase(_real(root)):
            break
        d = os.path.dirname(d)
    return _real(root)


def member_identifiers(value, path='content'):
    """Anything in a WinLEW record's content that looks like a person: a 17-20 digit Discord id,
    or a 40-hex XL1/EVM address. Salted commitments are 64-hex, so they never match."""
    import re
    found = []
    if isinstance(value, dict):
        for k, v in value.items():
            found += member_identifiers(v, f'{path}.{k}')
    elif isinstance(value, list):
        for i, v in enumerate(value):
            found += member_identifiers(v, f'{path}[{i}]')
    elif isinstance(value, (str, int)) and not isinstance(value, bool):
        t = str(value)
        if re.fullmatch(r'\d{17,20}', t):
            found.append(f'{path} (a Discord-style id)')
        elif re.fullmatch(r'(0x)?[0-9a-fA-F]{40}', t):
            found.append(f'{path} (an address)')
    return found


def same_match_records(root, record_hash, session):
    """Other winlew.game.result records in this repository that commit to the same match
    (the same sessionCommitment). One match should have one record: a second one, whoever
    issued it, is a duplicate claim about the same play. Every record file is read, not only
    the index, so a record missing from the index is still found."""
    import glob
    import os
    import re
    others = []
    for path in glob.glob(os.path.join(root, 'records', '**', '*.json'), recursive=True):
        if not within(root, path):  # a link out of the repository is not one of its records
            continue
        try:
            doc = json.load(open(path, encoding='utf-8'))
        except (ValueError, OSError):
            continue
        # A malformed file (not an object, or an odd record) is skipped, never fatal to the check.
        rec = doc.get('record') if isinstance(doc, dict) else None
        if not isinstance(rec, dict) or not isinstance(rec.get('claim'), dict) or rec['claim'].get('type') != 'winlew.game.result':
            continue
        if not isinstance(rec.get('content'), dict):
            continue
        h = xyo_hash(rec)
        if h == record_hash:
            continue
        sha = rec['content'].get('sha256')
        # Only a well-formed SHA-256 names an archived file: anything else (a number, a path) is skipped.
        if not isinstance(sha, str) or not re.fullmatch(r'[0-9a-f]{64}', sha):
            continue
        try:
            blob = inside(root, 'blobs', 'sha256', sha[:2], sha + '.json')
            other = json.loads(open(blob, 'rb').read().decode('utf-8'))
        except (ValueError, OSError, RepositoryError):
            continue
        if isinstance(other, dict) and other.get('sessionCommitment') == session:
            others.append(h)
    return sorted(others)


def load_repo_record(path, explicit_root=None):
    """Repository mode: a published record file {record, batch, receipt}. The authorization and its
    receipt are found in keys/ by hash; the transaction hashes come from the receipts, which are
    Oxyon's claims and are re-checked against the chain below."""
    import os
    doc = json.load(open(path, encoding='utf-8'))
    root = resolve_root(path, explicit_root)
    if root is None:
        print('[INCOMPLETE] Cannot find the repository root (no folder above the record holds index.json, keys/ and '
              'verify/verify_evidence.py together), so the authorization cannot be followed. Run it from a clone of '
              'oxyon-evidence, or name one with --root. Nothing was concluded; this is not VERIFIED.')
        sys.exit(2)
    net = doc['record']['subject']['network']
    if not is_network(net):
        raise ValueError(f'subject.network is not a network name: {str(net)[:40]!r}')
    if not is_hex64(doc['record']['authorization']):
        raise ValueError('record.authorization is not a 64-hex hash')
    auth_path = inside(root, 'keys', net, 'authorizations', doc['record']['authorization'] + '.json')
    if not os.path.exists(auth_path):
        return {'root': root, 'missing': f"authorization file keys/{net}/authorizations/{doc['record']['authorization'][:16]}….json", 'record': doc['record'], 'batch': doc['batch']}
    auth_doc = json.load(open(auth_path, encoding='utf-8'))
    return {
        'root': root, 'authorization': auth_doc['authorization'], 'record': doc['record'], 'batch': doc['batch'],
        'anchorTx': {'network': net, 'hash': doc['receipt']['tx']}, 'authorizationTx': {'network': net, 'hash': auth_doc['receipt']['tx']},
        'receipts': {'anchorTx': doc['receipt'], 'authorizationTx': auth_doc['receipt']},
    }


def utf8_output():
    """Windows pipes and redirects default to the ANSI code page (cp1252), which cannot print
    the arrows and ellipses in the report and used to crash the verifier mid-report. Switch to
    UTF-8 whenever the current encoding cannot carry them; a capable stream is left alone."""
    for stream in (sys.stdout, sys.stderr):
        try:
            '→…≤'.encode(stream.encoding or 'ascii')
        except (UnicodeEncodeError, LookupError):
            if hasattr(stream, 'reconfigure'):  # a replaced stream without it is left as it is
                stream.reconfigure(encoding='utf-8')


def main():
    utf8_output()
    rows = []
    _RUN['rows'] = rows  # receipt layer reads the same rows that are printed; nothing else changes
    add = lambda ok, title, detail: rows.append((ok, title, detail))
    # A disclosure is a statement, not a check. Since 2026-11-14 it prints as [statement] (before: [ok]).
    # Its row index is recorded so the receipt can tell the two apart without matching text.
    _RUN['statements'] = statements = set()
    state = lambda title, detail: (statements.add(len(rows)), rows.append((True, title, detail)))
    explicit_root = sys.argv[sys.argv.index('--root') + 1] if '--root' in sys.argv[2:-1] else None
    if '--root' in sys.argv and explicit_root is None:
        raise RepositoryError('--root needs a folder, after the evidence file')
    bundle = json.load(open(sys.argv[1], encoding='utf-8'))
    if 'receipt' in bundle:
        bundle = load_repo_record(sys.argv[1], explicit_root)
        if 'missing' in bundle:
            print(f"[INCOMPLETE] Required file missing: {bundle['missing']}. The evidence chain cannot be followed end to end; nothing else was checked.")
            sys.exit(2)
    elif isinstance(bundle, dict):
        bundle.pop('root', None)  # where evidence is read from is decided here, never by the evidence file
    for flag, field in (('--authorization-tx', 'authorizationTx'), ('--anchor-tx', 'anchorTx')):
        if flag in sys.argv:
            bundle[field] = {'network': bundle['record']['subject']['network'], 'hash': sys.argv[sys.argv.index(flag) + 1].lower()}
    auth, record, batch = bundle['authorization'], bundle['record'], bundle['batch']

    import os
    # The archive (blobs/) sits at the validated repository root. A standalone bundle reads the nearest
    # blobs/ between itself and its repository's root, or, outside any repository, only its own folder.
    root = bundle.get('root') or archive_base(sys.argv[1], resolve_root(sys.argv[1], explicit_root))
    want = record['content']['sha256']
    src = record.get('source') or {}
    # A malformed hash names no archived file (the bytes check below then fails as before); a well-formed
    # one is opened only inside the boundary.
    blob = inside(root, 'blobs', 'sha256', want[:2], want + '.json') if is_hex64(want) else None
    archived_copy = lambda: open(blob, 'rb').read() if blob and os.path.exists(blob) else None
    source_checks, raw, where = source_rows(record, archived_copy)
    for r in source_checks:
        add(*r)
    sha = hashlib.sha256(raw).hexdigest()

    # WinLEW claims describe members' activity, so their published content may carry only
    # salted commitments -- never a Discord ID, a WinLEW account id or a wallet address.
    if record['claim']['type'].startswith('winlew.') and raw:
        try:
            leaks = member_identifiers(json.loads(raw.decode('utf-8')))
        except ValueError:
            leaks = ['content is not JSON']
        airdrop = record['claim']['type'].startswith('winlew.airdrop.')
        add(not leaks, 'No member identifiers in the published content',
            ('no Discord ids or XL1/EVM addresses; the recipients are Solana wallets, which Solscan shows publicly once paid'
             if airdrop else 'only salted commitments') if not leaks else f"found: {', '.join(leaks[:3])}")

    # WinLEW airdrop: the snapshot freezes who is paid and how much; the distribution is checked against Solana.
    if record['claim']['type'] in ('winlew.airdrop.snapshot', 'winlew.airdrop.distribution') and raw:
        try:
            content = json.loads(raw.decode('utf-8'))
        except ValueError:
            content = None
        if record['claim']['type'] == 'winlew.airdrop.snapshot':
            probs = airdrop_snapshot_problems(content)
            add(not probs, 'Airdrop snapshot is well formed',
                f"{len(content['recipients'])} recipients, {content['totals']['amountRaw']} base units of {content['token']['mint'][:6]}…, "
                f"unique wallets in order, totals add up" if not probs else '; '.join(probs[:3]))
            if not probs:
                state("The airdrop rule (Oxyon's statement, not a check)", content.get('rule', ''))
        else:
            sol = (sys.argv[sys.argv.index('--solana-rpc') + 1] if '--solana-rpc' in sys.argv
                   else os.environ.get('SOLANA_RPC', SOLANA_RPC))
            check_airdrop_distribution(content, root, sol, add, state)

    # One match, one record: a game result is identified by its salted session commitment.
    if record['claim']['type'] == 'winlew.game.result' and raw:
        try:
            session = json.loads(raw.decode('utf-8')).get('sessionCommitment')
        except (ValueError, AttributeError):
            session = None
        if not session:
            add(False, 'One match, one record', 'the game result names no sessionCommitment, so duplicates cannot be ruled out')
        else:
            others = same_match_records(root, xyo_hash(record), session)
            add(not others, 'One match, one record',
                'no other record in this repository commits to the same match' if not others
                else f"also recorded by {len(others)} other record(s): {', '.join(o[:16] + '…' for o in others[:3])}")

    rh, bh, ah = xyo_hash(record), xyo_hash(batch), xyo_hash(auth)
    _RUN['evidence'] = {'recordHash': rh, 'batchHash': bh, 'authorizationHash': ah,
                        'network': record['subject'].get('network'), 'chainId': record['subject'].get('chainId'),
                        'claimType': record['claim']['type'],
                        'source': {'url': src.get('url'), 'commit': src.get('commit'), 'readFrom': where,
                                   'expectedSha256': want, 'observedSha256': sha, 'bytes': len(raw)}}
    add(rh in batch['proofHashes'], 'Record is in the batch', f'record {rh[:16]}…')
    add(record['authorization'] == ah, 'Record cites this authorization', f'authorization {ah[:16]}…')
    scope = auth['scope']
    add(auth['issuer'] == record['issuer'] and auth['delegate'] == record['anchoredBy']
        and scope['network']['chainId'] == record['subject']['chainId'] and record['claim']['type'] in scope['claims'],
        'Authorization covers this record', f"{auth['issuer'][:8]}… → {auth['delegate'][:8]}… for {record['claim']['type']}")

    legs = [('anchorTx', 'Anchor committed on chain by the anchoring key', record['anchoredBy'], [bh, rh]),
            ('authorizationTx', 'Authorization committed on chain by Oxyon', auth['issuer'], [ah])]
    times = {}
    for key, title, signer, hashes in legs:
        ref = bundle.get(key)
        if not ref:
            add(None, title, 'not broadcast yet')
            continue
        c = tx_on_chain(ref['network'], ref['hash'])
        _RUN.setdefault('legs', {})[key] = _leg_facts(ref, c)  # values already fetched above; no new reads
        if not c['found']:
            add(False, title, 'XYO RPC does not know this transaction')
            continue
        elevated = xyo_hash({'schema': 'network.xyo.hash', 'hash': hashes[0]})
        commits = all(h in c['tx']['payload_hashes'] for h in hashes + [elevated]) and ('elevate|' + elevated) in c['tx'].get('script', [])
        ok, pending = leg_verdict(c, signer, commits)
        integrity = c['integrity']
        add(not integrity['problems'], f'Transaction integrity ({key})',
            '; '.join(integrity['problems'][:3]) if integrity['problems'] else
            f"{len(c['tx']['payload_hashes'])} commitments, {integrity['elevated']} elevated payload(s) re-hashed here, chain is {ref['network']}, landed inside nbf..exp={c['inWindow']}")
        for note in integrity['unverified']:
            add(None, f'Not decided by this script ({key})', note)
        if c['time'] is not None:
            times[key] = c['time']
        elif ok is None:
            times.setdefault('_pending', []).append(key)
        if c['block']:
            bundle.setdefault('_blocks', {})[key] = c['block']['block']
        add(ok, title, pending or f"block #{c['block']['block'] if c['block'] else '?'}, signed time {c['time']}, final={c['final']}, commits={commits}")
        claimed = bundle.get('receipts', {}).get(key)
        if claimed and c['block']:
            facts = {'block': c['block']['block'], 'blockHash': c['block']['_hash'], 'blockTime': c['time'], 'blockProducer': c['producer'], 'chainId': c['tx']['chain']}
            wrong = [k for k, v in facts.items() if claimed.get(k) != v]
            add(not wrong, f"Published receipt matches the chain ({key})", 'block, block hash, signed time, block producer and chain all match' if not wrong else f"differs: {', '.join(wrong)}")
            if c['producer'] in (record['subject'].get('address'), auth['issuer'], auth['delegate']):
                state(f'Disclosure ({key})', f"included by {c['producer'][:8]}…, a party to this evidence; inclusion is not verification")
            if claimed.get('inclusionNote'):
                state(f"Oxyon's disclosure ({key}, a statement, not a check)", claimed['inclusionNote'])

    if bundle.get('_blocks', {}).keys() >= {'anchorTx', 'authorizationTx'}:
        lo, hi = bundle['_blocks']['authorizationTx'], bundle['_blocks']['anchorTx']
        net = record['subject']['network']
        _RUN['revocation'] = {'interval': [lo, hi], 'method': 'direct' if hi - lo <= DIRECT_SCAN_LIMIT else 'issuerHistory'}
        ok, detail = revocation_check(net, auth['issuer'], ah, record['subject'].get('chainId'), lo, hi,
                                      published_revocation(root, net), _RUN['revocation'])
        add(ok, 'No revocation by the issuer between authorization and anchor', detail)

    if 'anchorTx' in times:
        t = times['anchorTx']
        add(auth['validFrom'] <= t < auth['validUntil'], 'Anchor block time is inside the authorization window', f'{t}')
        if 'authorizationTx' in times:
            add(times['authorizationTx'] <= t, 'Authorization was on chain before the anchor', f"{times['authorizationTx']} ≤ {t}")
    elif 'anchorTx' in times.get('_pending', []):
        add(None, 'Anchor block time is inside the authorization window', 'not evaluated yet: the anchor is pending (no block time yet)')

    if '--plumbing-tx' in sys.argv:
        h = sys.argv[sys.argv.index('--plumbing-tx') + 1]
        c = tx_on_chain('sequence', h)
        _RUN.setdefault('legs', {})['plumbingTx'] = _leg_facts({'network': 'sequence', 'hash': h}, c)
        ok, pending = leg_verdict(c, c['tx']['addresses'][0], True) if c['found'] else (False, None)
        if c['found'] and c['integrity']['problems']:
            ok, pending = False, None
        add(ok, f'Chain plumbing on tx {h[:10]}…', pending or f"block #{c['block']['block'] if c.get('block') else '?'}, signed time {c.get('time')}, head #{c['head']['block'] if c.get('head') else '?'}")

    for i, row in enumerate(rows):
        print(render_row(i, row, statements))
    sys.exit(exit_code(rows))


def render_row(i, row, statements=()):
    """One printed row. Statements (disclosures) print as [statement]: they are never checks, never counted,
    and never change the exit code or the receipt outcome."""
    ok, title, detail = row
    tag = '[statement]' if i in statements else '[pending]' if ok is None else '[ok]' if ok else '[FAIL]'
    return f'{tag} {title}: {detail}'


def exit_code(rows):
    """The CLI verdict exit code: 1 if any check failed, else 0. Exit 0 ALSO covers [pending] rows (for example a
    transaction awaiting XYO RPC's reported finality), so exit 0 alone never means VERIFIED. A consumer that needs
    the verdict reads the printed rows (no [pending]) or the receipt's outcome.status (--receipt). Exit 2 (incomplete)
    and 3 (unavailable) are raised before any row is judged."""
    return 0 if all(ok is not False for ok, _, _ in rows) else 1


# ── Evidence receipt v0.1 (opt-in: --receipt <file>) ─────────────────────────────────────────
# An OUTPUT LAYER ONLY. It reads values main() and tx_on_chain() already computed; it makes no
# network request, changes no check, prints nothing to stdout and does not change exit codes.
# Without --receipt the verifier behaves exactly as before.
RECEIPT_SCHEMA = 'oxyon.evidence.verification-receipt'
RECEIPT_VERSION = '0.1'
PROCEDURE = 'oxyon.xl1.evidence-verify'
_RUN = {}


def _leg_facts(ref, c):
    """What one on-chain leg established, read from the chain-check result already in hand."""
    head, block = c.get('head') or {}, c.get('block') or {}
    return {
        'network': ref.get('network'), 'tx': ref.get('hash'),
        'rpc': NETS.get(ref.get('network'), (None, None))[0],
        'found': bool(c.get('found')),
        'block': block.get('block'), 'blockHash': block.get('_hash'),
        'finalizedHead': head.get('block'), 'final': bool(c.get('final')), 'pending': bool(c.get('pending')),
        'signedTime': c.get('time'), 'producerAddress': c.get('producer'),
    }


def _check_status(ok):
    return 'NOT_EVALUATED' if ok is None else 'VERIFIED' if ok else 'FAILED'


def _git_provenance(script_path, runner=None):
    """The git commit of the checkout holding the verifier, when it can be determined locally, and
    whether the verifier file itself differs from that commit. Never a network call. Anything that
    cannot be established is 'UNKNOWN'; the verifier's sha256 stays the authoritative identifier."""
    import os
    import re
    import subprocess
    runner = runner or subprocess.run
    out = {'gitCommit': 'UNKNOWN', 'verifierMatchesCommit': 'UNKNOWN',
           'basis': 'git metadata could not be read (not a git checkout, or git is unavailable)'}
    here = os.path.dirname(os.path.abspath(script_path))
    try:
        head = runner(['git', '-C', here, 'rev-parse', 'HEAD'], capture_output=True, text=True, timeout=5)
        commit = (head.stdout or '').strip()
        if head.returncode != 0 or not re.fullmatch(r'[0-9a-f]{40}', commit):
            return out
        out['gitCommit'] = commit
        st = runner(['git', '-C', here, 'status', '--porcelain', '--', os.path.basename(script_path)],
                    capture_output=True, text=True, timeout=5)
        if st.returncode == 0:
            out['verifierMatchesCommit'] = (st.stdout or '').strip() == ''
        out['basis'] = ('HEAD of the local checkout; verifierMatchesCommit compares only verify/verify_evidence.py '
                        'with that commit (the rest of the checkout is not checked)')
    except (OSError, subprocess.SubprocessError):
        pass
    return out


def build_receipt(run, exit_code, argv, performed_at, script_sha256, python_version, note=None, provenance=None):
    """The receipt as a plain dict. Pure: no I/O, no network. Values are strings, safe integers,
    booleans or null (the portable subset of oxyon-sjson-sha256/1)."""
    rows = run.get('rows') or []
    statements = set(run.get('statements') or ())
    # Rows recorded as statements (disclosures) are kept, word for word, but they are not checks:
    # they never count as verified and never decide the outcome.
    checks = [{'title': t, 'detail': str(d), 'kind': 'statement' if i in statements else 'check',
               'status': 'STATEMENT' if i in statements else _check_status(ok)}
              for i, (ok, t, d) in enumerate(rows)]
    real = [c for c in checks if c['kind'] == 'check']
    failed = sum(1 for c in real if c['status'] == 'FAILED')
    pending = sum(1 for c in real if c['status'] == 'NOT_EVALUATED')
    # Overall outcome. Only a run in which EVERY check passed and none was left undecided is
    # VERIFIED; the exit code alone is not enough (exit 0 also allows [pending] checks).
    if exit_code == 3:
        status, reason = 'NOT_EVALUATED', 'a source could not be read (exit 3, UNAVAILABLE); nothing was concluded'
    elif exit_code == 2:
        status, reason = 'INCONCLUSIVE', 'a required file is missing (exit 2, INCOMPLETE); the evidence chain could not be followed'
    elif exit_code == 1 or failed:
        status, reason = 'FAILED', f'{failed} check(s) failed (exit {exit_code})'
    elif exit_code != 0:
        status, reason = 'NOT_EVALUATED', f'the verifier stopped unexpectedly (exit {exit_code})'
    elif not real:
        status, reason = 'NOT_EVALUATED', 'no checks were run'
    elif pending:
        status, reason = 'INCONCLUSIVE', f'{pending} check(s) not evaluated; the run passed only what it could check'
    else:
        status, reason = 'VERIFIED', 'every check run by this procedure passed (scope limits below)'
    if note:
        reason = f'{reason}: {note}'
    legs = run.get('legs') or {}
    ev = run.get('evidence')
    # The original invocation, argument by argument (the --receipt pair already removed). A list is
    # the unambiguous form; the two strings are shell-quoted renderings of the same list.
    import shlex
    import subprocess
    rerun = ['python'] + [str(a) for a in argv]
    prov = provenance or {'gitCommit': 'UNKNOWN', 'verifierMatchesCommit': 'UNKNOWN', 'basis': 'not determined'}
    return {
        'schema': RECEIPT_SCHEMA, 'receiptVersion': RECEIPT_VERSION,
        'procedure': {'id': PROCEDURE, 'verifier': 'verify/verify_evidence.py', 'verifierSha256': script_sha256,
                      'python': python_version, 'standardLibraryOnly': True,
                      'gitCommit': prov['gitCommit'], 'verifierMatchesCommit': prov['verifierMatchesCommit'],
                      'provenanceBasis': prov['basis'],
                      'authoritativeIdentifier': 'verifierSha256 (the exact script bytes that ran)'},
        'performedAt': performed_at,
        'outcome': {'status': status, 'reason': reason, 'exitCode': exit_code,
                    'counts': {'verified': sum(1 for c in real if c['status'] == 'VERIFIED'),
                               'failed': failed, 'notEvaluated': pending,
                               'statements': len(checks) - len(real)}},
        'checks': checks,
        'scope': {
            'signatures': {'status': 'NOT_EVALUATED',
                           'reason': 'secp256k1 signatures are not checked by this standard-library verifier. '
                                     'Signature checks use XYO\'s own validator, separately (see VERIFY.md).'},
            'finality': {'rule': 'block height <= the finalized head reported by XYO RPC (finalizationViewer_head)',
                         'trustDependency': 'XYO RPC: finality is as reported by the RPC; XYO publishes no finality rule '
                                            'that this script checks independently',
                         'independentlyEstablished': False,
                         'legs': {k: {'block': v['block'], 'finalizedHead': v['finalizedHead'], 'final': v['final'],
                                      'pending': v.get('pending', False), 'rpc': v['rpc']} for k, v in legs.items()}},
            'producerAttribution': {'status': 'INFERRED',
                                    'basis': 'the first address that signed the block (block.addresses[0]) is treated as '
                                             'its producer; not cryptographically proven to be the producer',
                                    'legs': {k: v['producerAddress'] for k, v in legs.items()}},
            'chainCanonicity': {'status': 'INFERRED',
                                'basis': 'blocks are read from XYO\'s RPC and block CDN; their hashes are recomputed here, '
                                         'but which chain is canonical is as served by those endpoints'},
            **({'revocation': {**run['revocation'], 'definition': REVOCATION_DEFINITION,
                               'trustDependency': ('none beyond the block CDN: every block in the interval was read'
                                                   if run['revocation']['method'] == 'direct' else
                                                   'XYO RPC balance history (accountBalanceViewer_qualifiedAccountBalanceHistories) '
                                                   'is relied on to list every block in which the issuer sent a transaction')}}
               if run.get('revocation') else {}),
        },
        'evidence': ev,
        'chain': {k: {'network': v['network'], 'tx': v['tx'], 'found': v['found'], 'block': v['block'],
                      'blockHash': v['blockHash'], 'signedTime': v['signedTime']} for k, v in legs.items()},
        'reproduce': {
            'argv': rerun,
            'command': shlex.join(rerun),
            'commandWindows': subprocess.list2cmdline(rerun),
            'workingDirectory': 'run from the same directory as the original run: paths are as given on its command '
                                'line. Prefer argv (no shell parsing); command is quoted for POSIX shells, '
                                'commandWindows for Windows programs (cmd.exe metacharacters may need extra escaping)',
            'needs': 'Python 3.9+ standard library; read access to the record files, the pinned source, '
                     'and XYO\'s public RPC and block CDN',
            'deterministic': 'the outcome status, check titles and statuses, evidence hashes, block numbers, block '
                             'hashes and signed times should repeat on a re-run',
            'mayDiffer': 'performedAt, finalizedHead, availability of sources (exit 3) and the verifier hash if the '
                         'script changes. Receipts are not expected to be byte-identical between runs.',
            'pathPrivacy': 'arguments are recorded exactly as given, so absolute paths may show local folder or user '
                           'names; run with paths relative to the repository before sharing a receipt',
        },
    }


def _receipt_path_problem(path, inputs):
    """Why `path` must not be written, or None. Never overwrites anything: an existing path (a file, a
    directory, or any symbolic link, even a dangling one) is refused, and so is any path that is or
    resolves to one of the evidence inputs, however it is spelled (relative, '..', links)."""
    import os
    if os.path.lexists(path):
        target = os.path.realpath(path)
        for given in inputs:
            if os.path.exists(given) and os.path.realpath(given) == target:
                return f'{path} is the evidence file {given}; a receipt never overwrites evidence'
        return f'{path} already exists; a receipt never overwrites a file (choose a new name)'
    for given in inputs:
        if os.path.exists(given) and os.path.realpath(path) == os.path.realpath(given):
            return f'{path} resolves to the evidence file {given}; a receipt never overwrites evidence'
    return None


def _publish_receipt(path, text):
    """Creates `path` holding `text`, completely or not at all, and never over an existing file.

    The text goes to a temporary file in the SAME directory (same filesystem), is flushed to disk,
    and is then published with os.link: an atomic, exclusive step that fails if `path` exists, so a
    concurrent writer or a file that appeared meanwhile is never replaced. The temporary file is
    always removed. An interruption leaves either the complete receipt or no receipt at the final
    name; a hard kill can leave a hidden '.receipt-*.partial' file, never a partial receipt."""
    import os
    import tempfile
    directory = os.path.dirname(os.path.abspath(path))
    fd, tmp = tempfile.mkstemp(prefix='.receipt-', suffix='.partial', dir=directory)
    try:
        with os.fdopen(fd, 'w', encoding='utf-8', newline='\n') as fh:
            fh.write(text)
            fh.flush()
            os.fsync(fh.fileno())
        os.link(tmp, path)  # FileExistsError if anything is already at `path`
    finally:
        try:
            os.unlink(tmp)
        except OSError:
            pass


def _write_receipt(path, exit_code, note=None):
    """Writes the receipt. The verifier's exit code is the evidence verdict only; whether the receipt
    was written is reported on stderr with one of two stable prefixes:
        'receipt (<STATUS>) written to <path>'   success
        'receipt not written: <reason>'           failure (nothing at <path> was created or changed)
    A receipt problem never changes the exit code."""
    import datetime
    import platform
    try:
        problem = _receipt_path_problem(path, sys.argv[1:2])
        if problem:
            print(f'receipt not written: {problem}', file=sys.stderr)
            return
        with open(__file__, 'rb') as fh:
            script_sha = hashlib.sha256(fh.read()).hexdigest()
        receipt = build_receipt(_RUN, exit_code, sys.argv,
                                datetime.datetime.now(datetime.timezone.utc).strftime('%Y-%m-%dT%H:%M:%SZ'),
                                script_sha, platform.python_version(), note, _git_provenance(__file__))
        text = json.dumps(receipt, indent=2, sort_keys=True, ensure_ascii=False) + '\n'  # complete before any file exists
        _publish_receipt(path, text)
        print(f'receipt ({receipt["outcome"]["status"]}) written to {path}', file=sys.stderr)
    except FileExistsError:
        print(f'receipt not written: {path} already exists (created by something else meanwhile); '
              'a receipt never overwrites a file', file=sys.stderr)
    except Exception as e:  # the receipt must never alter the verification result
        print(f'receipt not written: {type(e).__name__}: {e}', file=sys.stderr)


def _take_receipt_arg():
    """Removes '--receipt <path>' from sys.argv before main() reads it. Returns the path or None."""
    if '--receipt' not in sys.argv:
        return None
    i = sys.argv.index('--receipt')
    if i + 1 >= len(sys.argv) or sys.argv[i + 1].startswith('--'):
        print('usage: --receipt <output file>', file=sys.stderr)
        sys.exit(4)  # usage error, only possible when the new flag is misused
    path = sys.argv[i + 1]
    del sys.argv[i:i + 2]
    return path


MALFORMED = (ValueError, KeyError, TypeError, IndexError, AttributeError)


def _malformed(e):
    """Evidence that cannot be read as expected is not a verdict either way: never VERIFIED, and not a failed
    check (no check ran on it). It is INCOMPLETE (exit 2), like a missing file, with the reason on stdout and the
    error type on stderr so that a verifier bug is still visible."""
    print(f'[INCOMPLETE] The evidence could not be read as expected ({type(e).__name__}: {str(e)[:200]}): '
          'malformed or unexpected structure. Nothing was concluded; this is not VERIFIED.')
    print(f'evidence not readable: {type(e).__name__}: {e}', file=sys.stderr)
    return 2


def _outside(e):
    """The repository could not be established, or an evidence file would be read from outside it."""
    print(f'[INCOMPLETE] Repository boundary: {e}. Nothing was read from outside the repository and nothing was '
          'concluded; this is not VERIFIED.')
    return 2


if __name__ == '__main__':
    receipt_path = _take_receipt_arg()
    if receipt_path is None:
        try:
            main()
        except Unavailable as e:
            # A network problem is not a verdict on the evidence: say so, and exit apart from 1 (fail).
            print(f'[UNAVAILABLE] {e}. Nothing was concluded about this evidence; run it again.')
            sys.exit(3)
        except MALFORMED as e:
            sys.exit(_malformed(e))
        except RepositoryError as e:
            sys.exit(_outside(e))
    else:
        code, note = 1, None
        try:
            main()
        except SystemExit as e:
            code = e.code if isinstance(e.code, int) else 1
        except Unavailable as e:
            print(f'[UNAVAILABLE] {e}. Nothing was concluded about this evidence; run it again.')
            code, note = 3, str(e)
        except MALFORMED as e:
            code, note = _malformed(e), f'malformed or unexpected evidence ({type(e).__name__})'
        except RepositoryError as e:
            code, note = _outside(e), 'repository boundary'
        except BaseException as e:
            _write_receipt(receipt_path, 99, f'{type(e).__name__}')
            raise
        _write_receipt(receipt_path, code, note)
        sys.exit(code)
