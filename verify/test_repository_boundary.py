"""Repository boundary (2026-12-20): one validated root, and no evidence file read from outside it.

Offline. Every repository, record and stray folder here is synthetic and lives in its own temporary tree.
In-process tests stop the root search at the edge of that tree, so no folder on the host above it is ever
looked at. Run: python verify/test_repository_boundary.py
"""
import importlib.util
import json
import os
import shutil
import subprocess
import sys
import tempfile
import unittest

HERE = os.path.dirname(os.path.abspath(__file__))
VERIFIER = os.path.join(HERE, 'verify_evidence.py')
spec = importlib.util.spec_from_file_location('verify_evidence', VERIFIER)
ve = importlib.util.module_from_spec(spec)
spec.loader.exec_module(ve)

H = 'ab' * 32  # a well-formed, fabricated hash


def make_repo(path):
    """A structurally valid (synthetic) evidence repository."""
    os.makedirs(os.path.join(path, 'keys', 'sequence', 'authorizations'), exist_ok=True)
    os.makedirs(os.path.join(path, 'verify'), exist_ok=True)
    with open(os.path.join(path, 'index.json'), 'w', encoding='utf-8') as f:
        json.dump({'records': [], 'authorizations': []}, f)
    with open(os.path.join(path, 'verify', 'verify_evidence.py'), 'w', encoding='utf-8') as f:
        f.write('# synthetic marker\n')
    return path


def fabricated_record(authorization=H, network='sequence'):
    """Repository-mode shape {record, batch, receipt}; never anchored, never evidence."""
    return {'record': {'schema': 'oxyon.evidence.record.v1', 'subject': {'network': network}, 'authorization': authorization,
                       'content': {'sha256': H, 'bytes': 1}, 'claim': {'type': 'synthetic.test'}},
            'batch': {'schema': 'oxyon.geoproof.anchor.batch.v1', 'proofHashes': []},
            'receipt': {'tx': H}}


def write(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    with open(path, 'w', encoding='utf-8') as f:
        json.dump(obj, f)
    return path


def link_dir(link, target):
    """A directory link without administrator rights: a junction on Windows, a symlink elsewhere."""
    if os.name == 'nt':
        r = subprocess.run(['cmd', '/c', 'mklink', '/J', link, target], capture_output=True, text=True)
        if r.returncode != 0:
            raise unittest.SkipTest(f'cannot create a junction: {r.stdout}{r.stderr}')
    else:
        os.symlink(target, link, target_is_directory=True)


def cli(*args):
    return subprocess.run([sys.executable, VERIFIER, *args], capture_output=True, text=True, encoding='utf-8')


class Boundary(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp(prefix='oxyon-boundary-')
        self.base = os.path.realpath(self.tmp)
        # Confine the root search to this synthetic tree: folders above it are reported "not a repository"
        # without being touched.
        real = ve.is_repository_root
        self.looked_at = []

        def confined(folder):
            if not ve.within(self.base, folder):
                return False
            self.looked_at.append(folder)
            return real(folder)
        ve.is_repository_root = confined
        self.addCleanup(setattr, ve, 'is_repository_root', real)

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def p(self, *parts):
        return os.path.join(self.base, *parts)

    # --- discovery ---
    def test_valid_repository_and_nested_record(self):
        repo = make_repo(self.p('repo'))
        rec = write(self.p('repo', 'records', 'sequence', '2026', '12', '20', 'r.json'), fabricated_record())
        self.assertEqual(ve.resolve_root(rec), os.path.realpath(repo))

    def test_record_copied_outside_a_repository(self):
        make_repo(self.p('repo'))
        rec = write(self.p('elsewhere', 'copy.json'), fabricated_record())
        self.assertIsNone(ve.resolve_root(rec))

    def test_unrelated_parent_with_keys_is_not_a_repository(self):
        os.makedirs(self.p('outer', 'keys', 'sequence', 'authorizations'))
        write(self.p('outer', 'keys', 'sequence', 'authorizations', H + '.json'), {'authorization': {'planted': True}})
        rec = write(self.p('outer', 'inner', 'copy.json'), fabricated_record())
        self.assertIsNone(ve.resolve_root(rec), 'a stray keys/ is not a repository')

    def test_unrelated_parent_with_blobs_is_not_used_for_bundles(self):
        os.makedirs(self.p('outer', 'blobs', 'sha256', H[:2]))
        write(self.p('outer', 'blobs', 'sha256', H[:2], H + '.json'), {'planted': True})
        bundle = write(self.p('outer', 'inner', 'bundle.json'), {'record': {}})
        self.assertEqual(ve.archive_base(bundle, ve.resolve_root(bundle)), os.path.realpath(self.p('outer', 'inner')),
                         'outside a repository only the bundle\'s own folder is read')

    def test_conflicting_markers_inside_a_repository(self):
        repo = make_repo(self.p('repo'))
        os.makedirs(self.p('repo', 'a', 'keys'))                         # keys/ alone
        write(self.p('repo', 'a', 'index.json'), {})                     # plus index.json, but no verifier
        os.makedirs(self.p('repo', 'a', 'b', 'blobs'))                   # blobs/ alone
        rec = write(self.p('repo', 'a', 'b', 'r.json'), fabricated_record())
        self.assertEqual(ve.resolve_root(rec), os.path.realpath(repo), 'partial markers never win')
        # Bundle mode keeps reading the nearest blobs/ below the validated root (the fixtures rely on it) ...
        self.assertEqual(ve.archive_base(rec, repo), os.path.realpath(self.p('repo', 'a', 'b')))
        # ... and never one above it.
        os.makedirs(self.p('blobs'))
        loose = write(self.p('repo', 'loose', 'bundle.json'), {})
        self.assertEqual(ve.archive_base(loose, repo), os.path.realpath(repo))

    def test_nearest_valid_repository_wins_when_nested(self):
        make_repo(self.p('outer'))
        inner = make_repo(self.p('outer', 'vendor', 'inner'))
        rec = write(self.p('outer', 'vendor', 'inner', 'records', 'r.json'), fabricated_record())
        self.assertEqual(ve.resolve_root(rec), os.path.realpath(inner))

    # --- explicit --root ---
    def test_valid_explicit_root(self):
        repo = make_repo(self.p('repo'))
        rec = write(self.p('downloads', 'copy.json'), fabricated_record())
        self.assertEqual(ve.resolve_root(rec, repo), os.path.realpath(repo))

    def test_invalid_explicit_roots_are_refused(self):
        make_repo(self.p('repo'))
        os.makedirs(self.p('only-keys', 'keys'))
        write(self.p('a-file'), {})
        rec = write(self.p('copy.json'), fabricated_record())
        for bad in (self.p('only-keys'), self.p('missing'), self.p('a-file'), self.p('repo', 'keys')):
            with self.assertRaises(ve.RepositoryError, msg=bad):
                ve.resolve_root(rec, bad)

    # --- staying inside the boundary ---
    def test_traversal_is_refused(self):
        repo = make_repo(self.p('repo'))
        write(self.p('secret.json'), {'outside': True})
        for parts in (('..', 'secret.json'), ('keys', '..', '..', 'secret.json'), ('keys', 'sequence', 'authorizations', '..', '..', '..', '..', 'secret.json')):
            with self.assertRaises(ve.RepositoryError, msg=parts):
                ve.inside(repo, *parts)
        self.assertTrue(ve.inside(repo, 'keys', 'sequence').startswith(os.path.realpath(repo)))
        self.assertFalse(ve.is_hex64('../' + H[3:]))
        self.assertFalse(ve.is_network('..'))
        self.assertFalse(ve.is_network('sequence/../..'))

    def test_index_path_and_revocation_lookup_cannot_leave_the_repository(self):
        repo = make_repo(self.p('repo'))
        write(self.p('outside-bundle.json'), {'record': {'content': {'sha256': H}}})
        write(self.p('repo', 'index.json'), {'records': [{'record': H, 'path': '../outside-bundle.json'}]})
        self.assertIsNone(ve.find_record_bundle(repo, H))
        os.makedirs(self.p('repo', 'keys', 'sequence', 'revocations'))
        write(self.p('repo', 'keys', 'sequence', 'revocations', H + '.json'), {'ok': True})
        lookup = ve.published_revocation(repo, 'sequence')
        self.assertEqual(lookup(H), {'ok': True})
        self.assertIsNone(lookup('../../outside-bundle'))
        self.assertIsNone(ve.published_revocation(repo, '..')(H))

    def test_link_or_junction_escape_is_refused(self):
        repo = make_repo(self.p('repo'))
        os.makedirs(self.p('outside', 'sha256', H[:2]))
        write(self.p('outside', 'sha256', H[:2], H + '.json'), {'planted': True})
        link_dir(self.p('repo', 'blobs'), self.p('outside'))
        with self.assertRaises(ve.RepositoryError):
            ve.inside(repo, 'blobs', 'sha256', H[:2], H + '.json')
        os.makedirs(self.p('outside-records'))
        write(self.p('outside-records', 'x.json'), {'record': {'claim': {'type': 'winlew.game.result'}, 'content': {'sha256': H}}})
        os.makedirs(self.p('repo', 'records'))
        link_dir(self.p('repo', 'records', 'linked'), self.p('outside-records'))
        self.assertEqual(ve.same_match_records(repo, H, 'session'), [], 'a linked folder outside is not read')


class Cli(unittest.TestCase):
    """End to end through the command line, on fabricated records in synthetic repositories."""
    def setUp(self):
        self.tmp = os.path.realpath(tempfile.mkdtemp(prefix='oxyon-boundary-cli-'))
        self.addCleanup(shutil.rmtree, self.tmp, True)

    def test_hostile_record_fields_are_incomplete_and_read_nothing_outside(self):
        repo = make_repo(os.path.join(self.tmp, 'repo'))
        for name, rec in (('auth.json', fabricated_record(authorization='../../../../outside')),
                          ('net.json', fabricated_record(network='../../..'))):
            r = cli(write(os.path.join(repo, 'records', name), rec))
            self.assertEqual(r.returncode, 2, r.stdout + r.stderr)
            self.assertIn('[INCOMPLETE]', r.stdout)
            self.assertNotIn('VERIFIED', r.stdout.replace('not VERIFIED', ''))

    def test_explicit_root_valid_and_invalid(self):
        repo = make_repo(os.path.join(self.tmp, 'repo'))
        rec = write(os.path.join(self.tmp, 'downloads', 'copy.json'), fabricated_record())
        ok = cli(rec, '--root', repo)
        self.assertEqual(ok.returncode, 2, ok.stdout + ok.stderr)
        self.assertIn('Required file missing: authorization file', ok.stdout, 'the valid root was used (its keys/ lacks the file)')
        os.makedirs(os.path.join(self.tmp, 'stray', 'keys'))
        bad = cli(rec, '--root', os.path.join(self.tmp, 'stray'))
        self.assertEqual(bad.returncode, 2)
        self.assertIn('[INCOMPLETE] Repository boundary: --root', bad.stdout)

    def test_a_bundle_cannot_choose_where_it_is_read_from(self):
        repo = make_repo(os.path.join(self.tmp, 'repo'))
        os.makedirs(os.path.join(self.tmp, 'elsewhere', 'blobs', 'sha256', H[:2]))
        with open(os.path.join(self.tmp, 'elsewhere', 'blobs', 'sha256', H[:2], H + '.json'), 'wb') as f:
            f.write(b'x')
        b = fabricated_record()
        del b['receipt']
        b['root'] = os.path.join(self.tmp, 'elsewhere')
        b['authorization'] = {}
        r = cli(write(os.path.join(repo, 'bundles', 'b.json'), b))
        self.assertNotIn('archived copy', r.stdout, 'the planted root was ignored')


if __name__ == '__main__':
    unittest.main()
