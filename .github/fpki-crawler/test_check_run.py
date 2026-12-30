"""Run with python -m unittest discover -s .github/fpki-crawler. Needs asn1crypto and OpenSSL."""
import io
import json
import subprocess
import tempfile
import unittest
from contextlib import redirect_stdout
from datetime import timedelta
from pathlib import Path
from unittest.mock import patch

import check_run
import incident

CRL_URL = 'http://crl.example/root.crl'
REJECTED = 'Path Built but could not be validated'
CONFIG = f"""
[req]
distinguished_name = name
[name]
[v3]
basicConstraints = CA:TRUE
subjectKeyIdentifier = hash
authorityKeyIdentifier = keyid
crlDistributionPoints = URI:{CRL_URL}
[ca]
default_ca = root
[root]
database = index.txt
default_md = sha256
default_crl_days = 30
"""


def openssl(folder, *args):
    subprocess.run(['openssl', *args], cwd=folder, check=True, capture_output=True)


class RemovalTest(unittest.TestCase):
    """A published bundle holds a root, a certificate that stays, and two that can go missing."""

    @classmethod
    def setUpClass(cls):
        temp = tempfile.TemporaryDirectory()
        cls.addClassCleanup(temp.cleanup)
        cls.folder = folder = Path(temp.name)
        (folder / 'openssl.cnf').write_text(CONFIG)
        openssl(folder, 'req', '-x509', '-newkey', 'rsa:2048', '-nodes', '-keyout', 'key.pem', '-out', 'Root.pem',
                '-subj', '/CN=Root', '-days', '900', '-config', 'openssl.cnf', '-extensions', 'v3')
        # The certificates share one key, since only names, serials and dates matter here.
        for serial, name in enumerate(('Stays', 'First CA', 'Second CA'), start=2):
            openssl(folder, 'req', '-new', '-key', 'key.pem', '-out', 'request.pem', '-subj', f'/CN={name}',
                    '-config', 'openssl.cnf')
            openssl(folder, 'x509', '-req', '-in', 'request.pem', '-CA', 'Root.pem', '-CAkey', 'key.pem',
                    '-set_serial', str(serial), '-days', '800' if name == 'Stays' else '400', '-out', f'{name}.pem',
                    '-extfile', 'openssl.cnf', '-extensions', 'v3')
        cls.certs = {}
        for name in ('Root', 'Stays', 'First CA', 'Second CA'):
            _, _, der = check_run.pem.unarmor((folder / f'{name}.pem').read_bytes())
            cls.certs[name] = check_run.x509.Certificate.load(der)
        cls.empty_list = cls.revocation_list('')
        cls.first_revoked = cls.revocation_list('R\t401231235959Z\t260101000000Z,superseded\t03\tunknown\t/CN=First CA\n')
        cls.last_day = cls.certs['First CA'].not_valid_after.date()
        cls.today = cls.last_day - timedelta(days=200)

    @classmethod
    def revocation_list(cls, entries):
        (cls.folder / 'index.txt').write_text(entries)
        openssl(cls.folder, 'ca', '-gencrl', '-config', 'openssl.cnf', '-keyfile', 'key.pem', '-cert', 'Root.pem',
                '-out', 'root.crl')
        return (cls.folder / 'root.crl').read_bytes()

    def setUp(self):
        temp = tempfile.TemporaryDirectory()
        self.addCleanup(temp.cleanup)
        self.runs = Path(temp.name)
        root = check_run.fingerprints(self.certs['Root'].dump())[1]
        for target, value in (('ROOT_SHA256', root), ('CORE', ('common_name:Root',))):
            patcher = patch.object(check_run, target, value)
            patcher.start()
            self.addCleanup(patcher.stop)
        self.baseline = self.crawl('published')
        self.attempts = []

    def crawl(self, folder, rejected=(), vanished=(), details=REJECTED):
        """Write the three crawler files for a run that lost the named certificates."""
        out = self.runs / folder
        out.mkdir()
        kept = [name for name in self.certs if name not in (*rejected, *vanished)]
        bundle = (self.folder / f'{name}.pem' for name in kept)
        openssl(self.folder, 'crl2pkcs7', '-nocrl', '-out', str(out / check_run.P7B),
                *(argument for path in bundle for argument in ('-certfile', str(path))))
        records = {}
        for name, cert in self.certs.items():
            issuer, serial = check_run.certificate_key(cert)
            records[name] = {'subject': f'common_name:{name}', 'issuer': issuer, 'serial-number': serial}
        report = {'anchor': 'root', 'valid-certs': [records[name] for name in kept],
                  'bad-certs': [records[name] | {'status': 'other', 'pathbuilder-result': {'details': details}}
                                for name in rejected]}
        (out / check_run.REPORT).write_text(json.dumps(report))
        (out / check_run.GEXF).write_text('<gexf><node id="root"/></gexf>')
        return out

    def attempt(self, crl=None, today=None, **lost):
        """Crawl and check once, passing on the earlier attempts the way the workflow does."""
        out = self.crawl(f'attempt-{len(self.attempts) + 1}', **lost)
        argv = ['check_run.py', str(out), str(self.baseline), '--today', str(today or self.today)]
        for earlier in self.attempts:
            argv += ['--earlier', str(earlier / 'summary.json')]
        self.attempts.append(out)

        def fetch(url):
            self.assertEqual(url, CRL_URL)
            if crl == 'unreachable':
                raise OSError('connection timed out')
            return crl or self.empty_list

        check = check_run.check
        with patch('sys.argv', argv), redirect_stdout(io.StringIO()), \
                patch.object(check_run, 'check', lambda *args, **kwargs: check(*args, fetch=fetch, **kwargs)):
            code = check_run.main()
        summary = json.loads((out / 'summary.json').read_text())
        self.assertEqual(summary['exit_code'], code)
        return summary

    def test_no_change(self):
        summary = self.attempt()
        self.assertEqual((summary['outcome'], summary['removed']), ('publish', []))

    def test_first_rejection_crawls_again(self):
        summary = self.attempt(rejected=['First CA'])
        self.assertEqual(summary['outcome'], 'rerun')
        self.assertIn('First CA', summary['rerun_reasons'][0])
        kind, reason = incident.describe(self.attempts[0], None)
        self.assertEqual(kind, 'validation')
        self.assertIn('a second crawl has not confirmed it: First CA', reason)

    def test_accepted_by_the_repeat_crawl(self):
        self.attempt(rejected=['First CA'])
        summary = self.attempt()
        self.assertEqual((summary['outcome'], summary['removed'], summary['review_reasons']), ('publish', [], []))

    def test_second_rejection_is_published_and_flagged(self):
        self.attempt(rejected=['First CA'])
        summary = self.attempt(rejected=['First CA'])
        self.assertEqual((summary['outcome'], summary['rerun_reasons']), ('publish', []))
        self.assertEqual(len(summary['review_reasons']), 1)
        body = (self.attempts[1] / 'pr-body.md').read_text()
        self.assertIn('**Check before merging:** The crawler rejected First CA, issued by Root, more than once', body)
        self.assertIn(f'rejected by the crawler ({REJECTED})', body)

    def test_each_certificate_needs_two_rejections(self):
        self.attempt(rejected=['First CA'])
        summary = self.attempt(rejected=['First CA', 'Second CA'])
        self.assertEqual(summary['outcome'], 'rerun')
        self.assertIn('Second CA', summary['rerun_reasons'][0])
        self.assertNotIn('First CA', summary['rerun_reasons'][0])
        # The two rejections do not have to be in consecutive attempts.
        self.assertEqual(self.attempt(rejected=['First CA'])['outcome'], 'publish')

    def test_broken_attempt_does_not_count_as_a_rejection(self):
        with patch.object(check_run, 'ROOT_SHA256', 'missing'):
            self.assertEqual(self.attempt(rejected=['First CA'])['outcome'], 'fail')
        self.assertEqual(self.attempt(rejected=['First CA'])['outcome'], 'rerun')

    def test_revoked_is_published_at_once(self):
        for lost in ('rejected', 'vanished'):
            with self.subTest(lost):
                summary = self.attempt(crl=self.first_revoked, **{lost: ['First CA']})
                self.assertEqual((summary['outcome'], summary['review_reasons']), ('publish', []))
                self.assertEqual(summary['removed'][0]['reason'], 'revoked by the issuer on 2026-01-01 (superseded)')

    def test_unreadable_revocation_list_explains_nothing(self):
        summary = self.attempt(crl='unreachable', rejected=['First CA'])
        self.assertEqual(summary['outcome'], 'rerun')
        self.assertIn('could not be read', summary['warnings'][0])

    def test_expired_is_published_at_once(self):
        for today in (self.last_day, self.last_day + timedelta(days=1)):
            with self.subTest(today):
                summary = self.attempt(today=today, rejected=['First CA'])
                self.assertEqual((summary['outcome'], summary['review_reasons']), ('publish', []))
        self.assertEqual(summary['removed'][0]['reason'], 'expired')

    def test_repeats_never_excuse_a_disappearance_or_helper_failure(self):
        for lost in ({'vanished': ['First CA']},
                     {'rejected': ['First CA'], 'details': check_run.HELPER_FAILURES[0]}):
            for _ in range(2):
                with self.subTest(lost):
                    summary = self.attempt(**lost)
                    self.assertEqual((summary['outcome'], len(summary['rerun_reasons'])), ('rerun', 1))


if __name__ == '__main__':
    unittest.main()
