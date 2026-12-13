import unittest
import main
import datetime as dt
import tempfile
from pathlib import Path
import json
import contextlib
import io

class RegressionTests(unittest.TestCase):
    def test_redaction(self):
        self.assertNotIn('abc123', main.redact('Authorization: Bearer abc123'))
        self.assertNotIn('two words', main.redact('password="two words"'))
    def test_signature(self):
        self.assertEqual(main.normalize_signature('peer 192.168.1.1'), 'peer <ip>')
    def test_classification(self):
        self.assertFalse(main.classify('pam_unix session opened'))
        self.assertFalse(main.classify('0 failed checks'))
    def test_empty_table(self):
        with contextlib.redirect_stdout(io.StringIO()):
            main.print_table(['A'], [])
    def test_sparse(self):
        events = [main.Event(dt.datetime(y,1,1,tzinfo=main.UTC), 6,'u','i','','b','m') for y in (2000,2026)]
        self.assertEqual(len(main.detect_anomalies(events, 1, 2)), 2)
    def test_offline(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'input'; p.write_text(json.dumps({'__REALTIME_TIMESTAMP':'1000000','MESSAGE':'hello','_HOSTNAME':'source'})+'\n'*2+json.dumps({'__REALTIME_TIMESTAMP':'2000000','MESSAGE':'world'})+'\n')
            args=main.build_parser().parse_args(['--input',str(p),'--max-records','1'])
            events, malformed=main.load_journal(args)
            self.assertTrue(args.truncated)
            self.assertEqual(events[0].priority,8)
            self.assertEqual(events[0].hostname,'source')
    def test_private_output(self):
        with tempfile.TemporaryDirectory() as d:
            p=Path(d)/'out'
            with main.private_output(p) as stream: stream.write('hello')
            self.assertEqual(p.stat().st_mode & 0o777,0o600)
    def test_terminal(self):
        self.assertNotIn('\x1b',main.safe_text('\x1b[2J'))
