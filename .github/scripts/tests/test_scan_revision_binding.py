"""Regression for Self-Hosted#147 run41367890055: event/API merge identity split."""
import copy
import json
import os
from pathlib import Path
import subprocess
import tempfile
import unittest

from scan_revision_fixture import WorkflowConsumer, twin_merges, admitted_metadata, workflow
from test_ci_scan_verdict import MODULE, PR, selection, analysis, evidence_for, run_git


class ScanRevisionBindingTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.repo = Path(temporary.name)
        self.base, self.head, self.event_merge, self.admitted_merge = twin_merges(self.repo)
        self.selection = selection(dict(semgrep_custom=True, semgrep_community=True, eslint=True, govulncheck=True))
        merge_base = run_git(self.repo, 'show', '-s', '--format=%P', self.admitted_merge).split()[0]
        self.selection.update(base_sha=self.base, head_sha=self.head, merge_sha=self.admitted_merge,
                              merge_base_sha=merge_base)
        self.pr = copy.deepcopy(PR)
        self.pr['head']['sha'] = self.head
        self.pr['head']['repo']['full_name'] = 'Concord-Voice/Self-Hosted'
        self.pr['base']['sha'] = self.base
        self.pr['merge_commit_sha'] = self.admitted_merge
        self.pr['labels'] = []
        self.pr['changed_files'] = 42
        admitted = admitted_metadata(self.repo, self.pr)
        self.assertEqual('true', admitted['valid'])
        self.assertEqual(self.head, admitted['head_sha'])
        self.assertEqual(self.base, admitted['base_sha'])
        self.assertEqual(self.admitted_merge, admitted['merge_sha'])
        self.assertEqual(merge_base, admitted['merge_base_sha'])
        self.selection.update(head_sha=admitted['head_sha'], base_sha=admitted['base_sha'],
                              merge_sha=admitted['merge_sha'], merge_base_sha=merge_base)
        self.assertNotEqual(self.event_merge, self.admitted_merge)
        self.assertEqual(run_git(self.repo, 'show', '-s', '--format=%P', self.event_merge),
                         run_git(self.repo, 'show', '-s', '--format=%P', self.admitted_merge))
        self.assertEqual(run_git(self.repo, 'rev-parse', self.event_merge + '^{tree}'),
                         run_git(self.repo, 'rev-parse', self.admitted_merge + '^{tree}'))

    def observed(self, *, ordinary_main=False, override=None):
        consumer = WorkflowConsumer(self.repo, self.selection, self.event_merge, ordinary_main=ordinary_main)
        for scanner in ('semgrep', 'eslint', 'govulncheck'):
            if ordinary_main and scanner == 'semgrep': continue  # no ordinary main Semgrep baseline contract
            consumer.run_scanner(scanner, overrides=override)
        return consumer

    def normalized(self, uploads):
        items = []
        for index, upload in enumerate(uploads):
            tool = {'semgrep': 'Semgrep OSS', 'eslint': 'ESLint', 'govulncheck': 'govulncheck'}[upload['scanner']]
            items.append(analysis(tool, upload['category'], aid=11 + index, sarif_id='upload-' + str(index),
                ref=upload['ref'], commit=upload['commit_sha']))
        self.assertEqual(4, len(items), 'all actual four upload actions must execute')
        evidence = evidence_for(items)
        evidence['run']['head_sha'] = self.head
        reports = {}
        for index, item in enumerate(items):
            own = evidence_for([item])['reports']
            for name, wrapper in own.items():
                if name in reports:
                    reports[name]['report']['uploads'].extend(wrapper['report']['uploads'])
                else:
                    wrapper['artifact']['id'] = 501 + index
                    reports[name] = wrapper
        evidence['reports'] = reports
        return evidence

    def verdict(self, evidence, *, pr=None):
        return MODULE.verify_verdict(self.selection,
            {'build': 'success', 'semgrep': 'success', 'eslint': 'success', 'govulncheck': 'success'},
            evidence, self.pr if pr is None else pr)

    def test_each_actual_scanner_checkout_consumes_admitted_merge_not_event_twin(self):
        consumer = self.observed()
        # ESLint checks out twice: the read-only scan job and the upload job.
        self.assertEqual(4, len(consumer.checkouts))
        for scanner, actual in consumer.checkouts:
            with self.subTest(scanner=scanner):
                self.assertEqual(self.admitted_merge, actual,
                    scanner + ' scanned event merge instead of admitted selected merge')

    def test_external_scanners_receive_distinct_api_and_merge_base_identities(self):
        """The protected selector must not replace API base identity with merge^1."""
        for scanner in ('semgrep', 'eslint', 'govulncheck'):
            with self.subTest(scanner=scanner):
                inputs = workflow('pr-ci.yml')['jobs'][scanner]['with']
                self.assertIn('selected-base-sha', inputs)
                self.assertIn("scan-selection || '{}').base_sha", inputs['selected-base-sha'])
                self.assertIn('selected-merge-base-sha', inputs)
                self.assertIn("scan-selection || '{}').merge_base_sha", inputs['selected-merge-base-sha'])

    def test_all_four_actual_uploads_bind_selected_merge_and_strict_verdict_accepts(self):
        consumer = self.observed()
        self.assertEqual({'semgrep-custom', 'semgrep-community', 'eslint', 'govulncheck'},
                         {upload['category'] for upload in consumer.uploads})
        for upload in consumer.uploads:
            with self.subTest(category=upload['category']):
                self.assertEqual(self.admitted_merge, upload['commit_sha'],
                    upload['category'] + ' upload inherited event SHA instead of selected merge')
                self.assertEqual('refs/pull/3691/merge', upload['ref'])
                self.assertEqual(self.admitted_merge, upload['checked_out'], 'upload must describe actually scanned revision')
        self.assertEqual([], self.verdict(self.normalized(consumer.uploads)))

    def test_fixture_normalization_positive_and_verifier_rejects_same_tree_other_object(self):
        # Positive control for real verifier fixture construction, independent of
        # the workflow regression, so malformed fake evidence cannot count as RED.
        uploads = [dict(scanner='semgrep' if category.startswith('semgrep') else category,
            category=category, commit_sha=self.admitted_merge, ref='refs/pull/3691/merge')
            for category in ('semgrep-custom', 'semgrep-community', 'eslint', 'govulncheck')]
        valid = self.normalized(uploads)
        self.assertEqual([], self.verdict(valid))
        for index in range(4):
            wrong = copy.deepcopy(valid)
            wrong['analyses'][index]['commit_sha'] = self.event_merge
            wrong['latest_analyses'][index]['commit_sha'] = self.event_merge
            with self.subTest(category=uploads[index]['category']):
                self.assertTrue(any('wrong revision' in reason for reason in self.verdict(wrong)))

    def test_current_head_base_merge_and_provenance_drift_are_still_refused(self):
        uploads = [dict(scanner='semgrep' if category.startswith('semgrep') else category,
            category=category, commit_sha=self.admitted_merge, ref='refs/pull/3691/merge')
            for category in ('semgrep-custom', 'semgrep-community', 'eslint', 'govulncheck')]
        evidence = self.normalized(uploads)
        self.assertEqual([], self.verdict(evidence))
        for field in ('head', 'base', 'merge'):
            changed = copy.deepcopy(self.pr)
            if field == 'merge': changed['merge_commit_sha'] = self.event_merge
            else: changed[field]['sha'] = self.event_merge
            with self.subTest(field=field):
                self.assertIn('unknown: PR ' + field + ' revision moved', self.verdict(evidence, pr=changed))
        for field in ('provenance_verified', 'artifact_verified'):
            changed = copy.deepcopy(evidence)
            changed[field] = False
            with self.subTest(field=field): self.assertTrue(self.verdict(changed))
        for key, value in (('ref', 'refs/heads/main'), ('sarif_id', 'old-upload')):
            changed = copy.deepcopy(evidence)
            changed['analyses'][0][key] = value
            with self.subTest(key=key): self.assertTrue(self.verdict(changed))

    def test_checkout_and_upload_adapter_controls_have_independent_identity_boundaries(self):
        def bound_actions(callee):
            for job in callee['jobs'].values():
                for step in job.get('steps', []):
                    uses = step.get('uses', '')
                    if uses.startswith('actions/checkout@'):
                        step.setdefault('with', {})['ref'] = self.admitted_merge
                    elif uses.startswith('github/codeql-action/upload-sarif@'):
                        step['with'].update(sha=self.admitted_merge, ref='refs/pull/3691/merge')
        control = self.observed(override=bound_actions)
        self.assertTrue(all(actual == self.admitted_merge for scanner, actual in control.checkouts))
        self.assertEqual([], self.verdict(self.normalized(control.uploads)))
        def event_upload(callee):
            bound_actions(callee)
            for job in callee['jobs'].values():
                for step in job.get('steps', []):
                    if step.get('uses', '').startswith('github/codeql-action/upload-sarif@'):
                        step['with'].pop('sha')
                        step['with'].pop('ref')
        wrong_upload = self.observed(override=event_upload)
        self.assertTrue(all(actual == self.admitted_merge for scanner, actual in wrong_upload.checkouts))
        self.assertEqual(4, sum('wrong revision' in reason for reason in self.verdict(self.normalized(wrong_upload.uploads))))
        def only_label_upload(callee):
            bound_actions(callee)
            for job in callee['jobs'].values():
                for step in job.get('steps', []):
                    if step.get('uses', '').startswith('actions/checkout@'):
                        step['with'].pop('ref')
        wrong_checkout = self.observed(override=only_label_upload)
        self.assertTrue(all(upload['commit_sha'] == self.admitted_merge for upload in wrong_checkout.uploads))
        self.assertTrue(all(upload['checked_out'] == self.event_merge for upload in wrong_checkout.uploads),
                        'explicit upload label alone cannot establish the scanned revision')

    def test_ordinary_nonexternal_main_callees_keep_event_checkout_and_upload_defaults(self):
        consumer = self.observed(ordinary_main=True)
        self.assertEqual([('eslint', self.event_merge)] * 2 + [('govulncheck', self.event_merge)], consumer.checkouts)
        self.assertEqual({'eslint', 'govulncheck'}, {upload['category'] for upload in consumer.uploads})
        for upload in consumer.uploads:
            self.assertEqual(self.event_merge, upload['commit_sha'])
            self.assertEqual(self.event_merge, upload['checked_out'])
            self.assertEqual('refs/heads/main', upload['ref'])


class EslintJobSplitTests(unittest.TestCase):
    def setUp(self):
        self.jobs = workflow('eslint-sarif.yml')['jobs']

    def test_only_the_job_that_runs_no_scanned_code_can_write(self):
        self.assertEqual({'contents': 'read'}, self.jobs['scan']['permissions'])
        self.assertEqual('write', self.jobs['eslint']['permissions']['security-events'])
        for step in self.jobs['eslint']['steps']:
            self.assertNotRegex(step.get('run', ''), r'\b(?:npm|npx|node|yarn|pnpm)\b')
            self.assertNotIn('setup-node', step.get('uses', ''))

    def test_upload_job_uses_the_scan_artifact_and_reports_a_failed_scan(self):
        def named(job, name):
            return next(step for step in self.jobs[job]['steps'] if step.get('name') == name)
        # A re-run of the upload job alone must still find the first attempt's artifact.
        self.assertEqual(self.jobs['scan']['outputs']['sarif-artifact'],
                         named('scan', 'Hand the SARIF to the upload job')['with']['name'])
        self.assertEqual('${{ needs.scan.outputs.sarif-artifact }}', named('eslint', 'Download the SARIF')['with']['name'])
        self.assertEqual('${{ runner.temp }}/eslint-upload.sarif',
                         named('eslint', 'Upload SARIF to Code Scanning')['with']['sarif_file'])
        failed = named('eslint', 'Report a failed scan')
        self.assertEqual(("needs.scan.result != 'success'", 'exit 1'), (failed['if'], failed['run'].strip()))

    def test_upload_accepts_one_eslint_run_and_drops_its_category(self):
        script = next(step['run'] for step in self.jobs['eslint']['steps']
                      if step.get('name') == 'Accept only ESLint results')
        run = {'tool': {'driver': {'name': 'ESLint'}}, 'automationDetails': {'id': '/language:go/'}, 'results': []}
        other = {'tool': {'driver': {'name': 'CodeQL'}}, 'results': []}
        for runs, accepted in (([run], True), ([other], False), ([run, other], False), ([], False), (None, False)):
            with self.subTest(runs=runs), tempfile.TemporaryDirectory() as directory:
                source = Path(directory, 'eslint-sarif')
                source.mkdir()
                (source / 'eslint-results.sarif').write_text(json.dumps({'version': '2.1.0', 'runs': runs}))
                done = subprocess.run(['bash', '-c', script], env=dict(os.environ, RUNNER_TEMP=directory),
                                      capture_output=True, text=True)
                self.assertEqual(accepted, done.returncode == 0, done.stdout + done.stderr)
                if accepted:
                    result = json.loads(Path(directory, 'eslint-upload.sarif').read_text())
                    self.assertEqual({'version': '2.1.0', 'runs': [
                        {'tool': {'driver': {'name': 'ESLint'}}, 'results': []}]}, result)

    def test_upload_refuses_a_second_json_document_and_drops_unknown_keys(self):
        script = next(step['run'] for step in self.jobs['eslint']['steps']
                      if step.get('name') == 'Accept only ESLint results')
        good = json.dumps({'version': '2.1.0', 'runs': [{'tool': {'driver': {'name': 'ESLint'}}, 'results': []}]})
        other = json.dumps({'runs': [{'tool': {'driver': {'name': 'CodeQL'}}}]})
        for text, accepted in ((other + good, False), (good + other, False),
                               (good[:-1] + ', "Runs": ' + json.dumps(json.loads(other)['runs']) + '}', True)):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as directory:
                source = Path(directory, 'eslint-sarif')
                source.mkdir()
                (source / 'eslint-results.sarif').write_text(text)
                done = subprocess.run(['bash', '-c', script], env=dict(os.environ, RUNNER_TEMP=directory),
                                      capture_output=True, text=True)
                self.assertEqual(accepted, done.returncode == 0, done.stdout + done.stderr)
                if accepted:
                    self.assertEqual(json.loads(good), json.loads(Path(directory, 'eslint-upload.sarif').read_text()))


class GovulncheckSarifTests(unittest.TestCase):
    def test_scan_preserves_findings_and_first_distinct_stacks(self):
        steps = workflow('govulncheck.yml')['jobs']['govulncheck']['steps']
        scan = next(step['run'] for step in steps if step.get('name') == 'Scan (SARIF)')
        first = {'message': {'text': 'z'}, 'frames': []}
        same = dict(reversed(list(first.items())))
        second = {'message': {'text': 'a'}, 'frames': []}
        results = [
            {'ruleId': 'GO-1', 'level': 'error', 'stacks': [first, second, same, second]},
            {'ruleId': 'GO-2', 'level': 'note', 'stacks': [second, first]},
            {'ruleId': 'GO-3', 'level': 'warning'}, {'ruleId': 'GO-4', 'stacks': []},
        ]
        raw = {'version': '2.1.0', 'runs': [{'results': results}, {'results': results[:1]}, {}]}
        expected = copy.deepcopy(raw)
        for run in expected['runs'][:2]:
            run['results'][0]['stacks'] = [first, second]
        with tempfile.TemporaryDirectory() as tmp:
            # Feed the real workflow step scanner output on stdin, including a failing scan.
            command = 'govulncheck() { cat; return "$scanner_rc"; }\n' + scan
            for scanner_rc in (0, 42):
                with self.subTest(scanner_rc=scanner_rc):
                    outcome = subprocess.run(['bash', '-ec', f'scanner_rc={scanner_rc}\n' + command],
                                             cwd=tmp, input=json.dumps(raw), text=True, capture_output=True)
                    self.assertEqual(scanner_rc, outcome.returncode, outcome.stderr)
                    if scanner_rc == 0:
                        self.assertEqual(expected, json.loads((Path(tmp) / 'govulncheck.sarif').read_text()))


if __name__ == '__main__':
    unittest.main()
