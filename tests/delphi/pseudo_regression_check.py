import json
import tempfile
import unittest
from pathlib import Path

from pseudo_regression import load_source_limits, semantic_errors


class SourceLimitTests(unittest.TestCase):
    def setUp(self):
        self.frame = {'address': '0x1234', 'reason': 'external jump at 0x1240 to 0x4321 has no proven handler contract'}
        self.fallback = {'minimum_finally_count': 1, 'rejected_frames': [self.frame]}
        self.note = '// note: SEH frame at 0x1234: ' + self.frame['reason'] + '\n'
        self.body = 'procedure Example;\nbegin\n  try\n  finally\n  end;\nend;\n'

    def test_strict_and_reviewed_fallback(self):
        self.assertEqual([], semantic_errors(self.body, 1))
        self.assertTrue(semantic_errors(self.body, 2))
        self.assertEqual([], semantic_errors(self.note + self.body, 2, self.fallback))
        self.assertEqual([], semantic_errors(self.body, 1, self.fallback))

    def test_rejection_requires_exact_address_reason_and_header(self):
        for text in (self.note.replace('0x1234', '0x9999') + self.body, self.note.replace(self.frame['reason'], 'handler or stack balance is not proven') + self.body, self.body + self.note, self.body):
            with self.subTest(text=text):
                self.assertTrue(semantic_errors(text, 2, self.fallback))

    def test_fallback_keeps_structure_and_output_gates(self):
        for body in (self.body.replace('  finally\n', ''), self.body.replace('begin', 'begin\n  Value := fs:[0];'), self.body.replace('begin', 'begin\n  { asm: pop edx }'), self.body.replace('begin', 'begin\n  goto L_00401234;')):
            with self.subTest(body=body):
                self.assertTrue(semantic_errors(self.note + body, 2, self.fallback))

    def test_source_limits_accept_strict_and_reviewed_entries(self):
        items = [{'listing': 'strict.lst', 'old_finally_count': 2}, {'listing': 'fallback.lst', 'old_finally_count': 2, 'fallback': self.fallback}]
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'source-limits.json'
            path.write_text(json.dumps({'routines': items}), encoding='utf-8')
            self.assertEqual({item['listing']: item for item in items}, load_source_limits(path))

    def test_invalid_fallback_metadata_fails(self):
        invalid = [dict(self.fallback, minimum_finally_count=-1), dict(self.fallback, minimum_finally_count=2), dict(self.fallback, rejected_frames=[]), dict(self.fallback, rejected_frames=[self.frame, self.frame]), dict(self.fallback, rejected_frames=[dict(self.frame, address='1234')]), dict(self.fallback, rejected_frames=[dict(self.frame, reason='handler or stack balance is not proven')])]
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'source-limits.json'
            for fallback in invalid:
                with self.subTest(fallback=fallback):
                    path.write_text(json.dumps({'routines': [{'listing': 'example.lst', 'old_finally_count': 2, 'fallback': fallback}]}), encoding='utf-8')
                    with self.assertRaises(ValueError):
                        load_source_limits(path)


if __name__ == '__main__':
    unittest.main()
