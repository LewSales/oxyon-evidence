"""Source provenance (2026-12-20): content integrity and source provenance are separate, and a matching hash
never establishes the declared source. Offline: sources are fakes or a local server; records are fabricated.

    python verify/test_source_provenance.py
"""
import hashlib
import http.server
import importlib.util
import json
import os
import threading
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(HERE)
spec = importlib.util.spec_from_file_location('verify_evidence', os.path.join(HERE, 'verify_evidence.py'))
ve = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ve)

C = '76b3489a817b58ddc7ac3dbada845dcacb156156'
BYTES = b'{"synthetic": true}'
SHA = hashlib.sha256(BYTES).hexdigest()
GOOD_URL = f'https://raw.githubusercontent.com/LewSales/xl1-status-data/{C}/windows.json'


def pinned(**over):
    src = {'url': GOOD_URL, 'repository': 'https://github.com/LewSales/xl1-status-data', 'commit': C, 'path': 'windows.json'}
    src.update(over)
    return {'source': src, 'content': {'sha256': SHA, 'bytes': len(BYTES)}}


def archived(path=None, **over):
    return {'source': {'path': path or f'blobs/sha256/{SHA[:2]}/{SHA}.json', **over}, 'content': {'sha256': SHA, 'bytes': len(BYTES)}}


def outcome(rows):
    """As the verifier reports: any False fails, any None is pending (never VERIFIED)."""
    oks = [ok for ok, _, _ in rows]
    return 'FAILED' if False in oks else 'NOT VERIFIED (pending)' if None in oks else 'VERIFIED'


class Declared(unittest.TestCase):
    def test_every_historical_record_is_consistent(self):
        with open(os.path.join(ROOT, 'index.json'), encoding='utf-8') as f:
            idx = json.load(f)
        kinds = []
        for r in idx['records']:
            with open(os.path.join(ROOT, r['path']), encoding='utf-8') as f:
                rec = json.load(f)['record']
            kind, problems, _ = ve.source_provenance(rec)
            self.assertEqual(problems, [], r['path'])
            kinds.append(kind)
        self.assertEqual(sorted(kinds), ['archived', 'archived', 'archived', 'pinned', 'pinned'])

    def test_consistent_source_gives_the_canonical_url(self):
        self.assertEqual(ve.source_provenance(pinned()), ('pinned', [], GOOD_URL))

    def test_inconsistent_or_unsafe_sources_are_rejected(self):
        other = f'https://raw.githubusercontent.com/someone/else/{C}/windows.json'
        cases = {
            'url to another repository': pinned(url=other),
            'url to another commit': pinned(url=GOOD_URL.replace(C, 'f' * 40)),
            'url to another file': pinned(url=GOOD_URL.replace('windows.json', 'linux.json')),
            'lookalike host': pinned(url=GOOD_URL.replace('raw.githubusercontent.com', 'raw.githubusercontent.com.evil.example')),
            'credentials in url': pinned(url=GOOD_URL.replace('https://', 'https://raw.githubusercontent.com@')),
            'port': pinned(url=GOOD_URL.replace('.com/', '.com:443/', 1)),
            'query': pinned(url=GOOD_URL + '?x=1'),
            'fragment': pinned(url=GOOD_URL + '#x'),
            'http': pinned(url=GOOD_URL.replace('https', 'http', 1)),
            'percent-encoding': pinned(url=GOOD_URL.replace('windows', 'w%69ndows'), path='windows.json'),
            'backslash': pinned(url=GOOD_URL.replace('/windows', '\\windows')),
            'uppercase host': pinned(url=GOOD_URL.replace('raw.githubusercontent.com', 'RAW.githubusercontent.com')),
            'short commit': pinned(commit=C[:7], url=GOOD_URL.replace(C, C[:7])),
            'branch name': pinned(commit='main', url=GOOD_URL.replace(C, 'main')),
            'repository on another host': pinned(repository='https://gitlab.com/LewSales/xl1-status-data'),
            'repository with extra segment': pinned(repository='https://github.com/LewSales/xl1-status-data/tree'),
            'path traversal': pinned(path='../secrets.json', url=GOOD_URL.replace('windows.json', '../secrets.json')),
            'dot segment': pinned(path='./windows.json'),
            'whitespace': pinned(url=GOOD_URL + ' '),
            'javascript scheme': pinned(url='javascript:alert(1)'),
        }
        for name, rec in cases.items():
            kind, problems, canonical = ve.source_provenance(rec)
            self.assertEqual(kind, 'pinned', name)
            self.assertTrue(problems, name)
            self.assertIsNone(canonical, name)

    def test_archived_sources(self):
        self.assertEqual(ve.source_provenance(archived())[1], [])
        self.assertTrue(ve.source_provenance(archived(path='blobs/sha256/00/other.json'))[1])
        self.assertTrue(ve.source_provenance(archived(repository='https://github.com/a/b'))[1])


class Rows(unittest.TestCase):
    def test_retrieved_from_the_pinned_url_is_verified(self):
        seen = []
        rows, raw, _ = ve.source_rows(pinned(), lambda: None, lambda url: (seen.append(url), BYTES)[1])
        self.assertEqual(seen, [GOOD_URL])
        self.assertEqual(outcome(rows), 'VERIFIED')
        self.assertEqual(len(rows), 3)

    def test_matching_hash_from_a_wrong_source_is_never_verified(self):
        fetched = []
        rows, raw, _ = ve.source_rows(pinned(url=f'https://raw.githubusercontent.com/someone/else/{C}/windows.json'),
                                   lambda: BYTES, lambda url: fetched.append(url))
        self.assertEqual(fetched, [], 'an inconsistent declared source is not fetched')
        self.assertEqual(raw, BYTES)
        content = [r for r in rows if r[1] == 'Snapshot bytes match the record'][0]
        self.assertTrue(content[0], 'integrity still holds from the archived copy ...')
        self.assertEqual(outcome(rows), 'FAILED', '... but provenance fails')

    def test_unavailable_or_redirected_source_is_pending_not_verified(self):
        for err in (ve.Unavailable('down'), ve.SourceRedirect('redirected away')):
            def fetcher(url, e=err):
                raise e
            rows, _, where = ve.source_rows(pinned(), lambda: BYTES, fetcher)
            self.assertEqual(outcome(rows), 'NOT VERIFIED (pending)', type(err).__name__)
            self.assertIn('the archived copy', rows[1][2])
            self.assertIn('the archived copy', where)

    def test_wrong_bytes_from_the_pinned_url_fail(self):
        rows, _, where = ve.source_rows(pinned(), lambda: None, lambda url: b'other bytes')
        self.assertEqual(outcome(rows), 'FAILED')

    def test_archived_record_unchanged_in_meaning(self):
        rows, raw, _ = ve.source_rows(archived(), lambda: BYTES)
        self.assertEqual(outcome(rows), 'VERIFIED')
        self.assertEqual([r[1] for r in rows], ['The archived source is addressed by its SHA-256', 'Snapshot bytes match the record'])


class Redirects(unittest.TestCase):
    """fetch_pinned follows no redirect away from the pinned address (a local server stands in for GitHub)."""
    def setUp(self):
        class H(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == '/pinned':
                    self.send_response(200); self.end_headers(); self.wfile.write(BYTES)
                elif self.path == '/moved':
                    self.send_response(302); self.send_header('Location', 'http://evil.example/pinned'); self.end_headers()
                elif self.path == '/relative':
                    self.send_response(301); self.send_header('Location', '/pinned'); self.end_headers()
                else:
                    self.send_response(404); self.end_headers()

            def log_message(self, *a):
                pass
        # The local server is reached directly even where a proxy is configured.
        self._no_proxy = {k: os.environ.get(k) for k in ('no_proxy', 'NO_PROXY')}
        os.environ['no_proxy'] = os.environ['NO_PROXY'] = '127.0.0.1'
        self.srv = http.server.HTTPServer(('127.0.0.1', 0), H)
        threading.Thread(target=self.srv.serve_forever, daemon=True).start()
        self.base = f'http://127.0.0.1:{self.srv.server_address[1]}'

    def tearDown(self):
        self.srv.shutdown(); self.srv.server_close()
        for k, v in self._no_proxy.items():
            if v is None:
                os.environ.pop(k, None)
            else:
                os.environ[k] = v

    def test_direct_answer_is_read(self):
        self.assertEqual(ve.fetch_pinned(self.base + '/pinned', attempts=1), BYTES)

    def test_redirect_elsewhere_is_refused(self):
        for path in ('/moved', '/relative'):
            with self.assertRaises(ve.SourceRedirect, msg=path):
                ve.fetch_pinned(self.base + path, attempts=1)

    def test_missing_file_is_unavailable(self):
        with self.assertRaises(ve.Unavailable):
            ve.fetch_pinned(self.base + '/gone', attempts=1)


if __name__ == '__main__':
    unittest.main()
