"""Regression tests for the read-only law inspection commands."""
import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

if __package__:
    from . import inventory_laws as inventory
else:
    import inventory_laws as inventory


class InspectionTests(unittest.TestCase):
    def setUp(self):
        scratch = tempfile.TemporaryDirectory()
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        (self.root / 'planning').mkdir()
        (self.root / 'conformance').mkdir()
        (self.root / 'conformance/vectors.bend').write_text('')
        self.ledger = self.root / 'planning/law-evidence.json'
        self.ledger.write_bytes(b'unchanged')
        (self.root / 'LAWS.bend').write_text(
            'law test_one:\n  {0n == 0n : Nat}\n\n'
            'law test_any:\n  for n: Nat\n  {n == n : Nat}\n\n'
            'law test_cases:\n  for b: Bool\n  {b == b : Bool}\n')
        self.proofs = self.root / 'PROOF.bend'
        self.proofs.write_text(
            'def Laws.test_one():\n  {==}\n\n# A comment\n'
            'def Laws.test_any(n):\n  {==}\n\n'
            'def Laws.test_cases(b):\n  match b:\n'
            '    case True{}: {==}\n    case False{}: {==}\n')

    def inspect(self, *args):
        out = io.StringIO()
        with contextlib.redirect_stdout(out), contextlib.redirect_stderr(out):
            rc = inventory.main(['--repo-root', str(self.root), *args])
        self.assertEqual(self.ledger.read_bytes(), b'unchanged')
        return rc, out.getvalue()

    def test_scope_and_body_are_separate(self):
        rc, out = self.inspect('--scope-prefix=test_')
        self.assertEqual(rc, 0)
        counts = json.loads(out)
        self.assertEqual(counts['closed'], dict(laws=1, direct_reflexivity=1))
        self.assertEqual(counts['for'], dict(laws=2, direct_reflexivity=1))
        self.assertEqual(json.loads(self.inspect('--scope-prefix=test_any')[1])['closed']['laws'], 0)

    def test_bad_selection_or_unpaired_input_fails(self):
        self.assertEqual(self.inspect('--scope-prefix=absent')[0], 2)
        self.proofs.write_text('')
        self.assertEqual(self.inspect('--scope-prefix=')[0], 2)

    def test_summary_writes_only_to_explicit_destination(self):
        args = ['--print-summary', '--no-baseline']
        self.assertEqual(self.inspect(*args)[0], 0)
        report = self.root / 'report.json'
        self.assertEqual(self.inspect(*args, '--out', str(report))[0], 0)
        self.assertEqual(json.loads(report.read_bytes())['summary']['total_laws'], 3)


if __name__ == '__main__':
    unittest.main()
