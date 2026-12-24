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

    def test_upload_refuses_a_run_without_version_or_results(self):
        script = next(step['run'] for step in self.jobs['eslint']['steps']
                      if step.get('name') == 'Accept only ESLint results')
        driver = {'tool': {'driver': {'name': 'ESLint'}}}
        for document in ({'runs': [{**driver, 'results': []}]}, {'version': '2.1.0', 'runs': [driver]},
                         {'version': '2.1.0', 'runs': [{**driver, 'results': {}}]}):
            with self.subTest(document=document), tempfile.TemporaryDirectory() as directory:
                source = Path(directory, 'eslint-sarif')
                source.mkdir()
                (source / 'eslint-results.sarif').write_text(json.dumps(document))
                done = subprocess.run(['bash', '-c', script], env=dict(os.environ, RUNNER_TEMP=directory),
                                      capture_output=True, text=True)
                self.assertNotEqual(0, done.returncode)
                self.assertFalse(Path(directory, 'eslint-upload.sarif').exists())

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
                                             cwd=tmp, input=json.dumps(raw), text=True, capture_output=True,
                                             env=dict(os.environ, RUNNER_TEMP=tmp))
                    self.assertEqual(scanner_rc, outcome.returncode, outcome.stderr)
                    if scanner_rc == 0:
                        self.assertEqual(expected, json.loads((Path(tmp) / 'govulncheck.sarif').read_text()))

    def test_a_committed_link_cannot_redirect_the_uploaded_report(self):
        steps = workflow('govulncheck.yml')['jobs']['govulncheck']['steps']
        scan = next(step['run'] for step in steps if step.get('name') == 'Scan (SARIF)')
        upload = next(step['with']['sarif_file'] for step in steps if step.get('id') == 'upload-sarif')
        raw = {'version': '2.1.0', 'runs': [{'results': [{'ruleId': 'GO-1', 'level': 'error'}]}]}
        with tempfile.TemporaryDirectory() as root, tempfile.TemporaryDirectory() as temp:
            module = Path(root, 'services/control-plane')
            module.mkdir(parents=True)
            (module / 'govulncheck.sarif').symlink_to('/proc/self/cwd/clean.sarif')
            Path(root, 'clean.sarif').write_text('{"runs":[{"results":[]}]}')
            subprocess.run(['bash', '-ec', 'govulncheck() { cat; }\n' + scan], cwd=module, check=True, text=True,
                           input=json.dumps(raw), env=dict(os.environ, RUNNER_TEMP=temp))
            # The upload action resolves its input from the workspace root.
            read = subprocess.run(['cat', upload.replace('${{ runner.temp }}', temp)], cwd=root, check=True,
                                  capture_output=True, text=True)
        self.assertEqual(raw, json.loads(read.stdout))


class UploadIdOutputTests(unittest.TestCase):
    """Each scanner's upload ID reaches the caller as a job output, not only as an artifact."""

    def test_scanner_jobs_return_their_own_upload_ids(self):
        for name, job, output, category in (
                ('semgrep.yml', 'semgrep', 'custom-sarif-id', 'semgrep-custom'),
                ('semgrep.yml', 'semgrep', 'community-sarif-id', 'semgrep-community'),
                ('eslint-sarif.yml', 'eslint', 'sarif-id', 'eslint'),
                ('govulncheck.yml', 'govulncheck', 'sarif-id', 'govulncheck'),
                ('osv-scanner.yml', 'protected-pr-publish', 'sarif-id', '.github/workflows/osv-scanner.yml:osv-scan')):
            with self.subTest(workflow=name, output=output):
                document = workflow(name)
                trigger = document.get('on', document.get(True))
                self.assertEqual(f'${{{{ jobs.{job}.outputs.{output} }}}}',
                                 trigger['workflow_call']['outputs'][output]['value'])
                step = next(step for step in document['jobs'][job]['steps']
                            if 'codeql-action/upload-sarif@' in step.get('uses', '')
                            and step['with']['category'] == category)
                self.assertEqual(f"${{{{ steps.{step['id']}.outputs.sarif-id }}}}",
                                 document['jobs'][job]['outputs'][output])

    def test_report_maps_each_category_to_its_own_scanner_job(self):
        document = workflow('pr-ci.yml')
        report = document['jobs']['report']
        trigger = document.get('on', document.get(True))
        self.assertEqual('${{ jobs.report.outputs.sarif-ids }}', trigger['workflow_call']['outputs']['sarif-ids']['value'])
        self.assertEqual('${{ steps.report.outputs.sarif-ids }}', report['outputs']['sarif-ids'])
        step = next(step for step in report['steps'] if step.get('id') == 'report')
        needs = {'needs.semgrep.outputs.custom-sarif-id': 'id-custom',
                 'needs.semgrep.outputs.community-sarif-id': 'id-community',
                 'needs.eslint.outputs.sarif-id': 'id-eslint',
                 'needs.govulncheck.outputs.sarif-id': 'id-govulncheck'}
        env = {key: needs.get(value.removeprefix('${{ ').removesuffix(' }}'), '')
               for key, value in step['env'].items()}
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory, 'output')
            subprocess.run(['bash', '-c', step['run']], check=True,
                           env={**os.environ, **env, 'SELECTION': '{}', 'GITHUB_OUTPUT': str(output)})
            values = dict(line.split('=', 1) for line in output.read_text().splitlines())
        self.assertEqual({'semgrep-custom': 'id-custom', 'semgrep-community': 'id-community',
                          'eslint': 'id-eslint', 'govulncheck': 'id-govulncheck'}, json.loads(values['sarif-ids']))
        # The Sonar caller accepts exactly these five keys.
        self.assertEqual({'ioc', 'build', 'semgrep', 'eslint', 'govulncheck'}, set(json.loads(values['jobs'])))

    def test_protected_osv_publishes_the_artifact_its_scan_job_uploaded(self):
        jobs = workflow('osv-scanner.yml')['jobs']
        upload = next(step for step in jobs['protected-pr-scan']['steps'] if step.get('id') == 'sarif-artifact')
        self.assertIn('actions/upload-artifact@', upload['uses'])
        self.assertEqual('${{ steps.sarif-artifact.outputs.artifact-id }}',
                         jobs['protected-pr-scan']['outputs']['sarif-artifact-id'])
        download = next(step for step in jobs['protected-pr-publish']['steps']
                        if 'actions/download-artifact@' in step.get('uses', ''))
        self.assertEqual('${{ needs.protected-pr-scan.outputs.sarif-artifact-id }}', download['with']['artifact-ids'])
        self.assertNotIn('name', download['with'])
        guard = next(step for step in jobs['protected-pr-publish']['steps'] if 'ARTIFACT_ID' in step.get('env', {}))
        self.assertEqual(download['with']['artifact-ids'], guard['env']['ARTIFACT_ID'])
        for value, accepted in (('123', True), ('', False), ('0', False), ('1,2', False), ('1\n2', False)):
            with self.subTest(value=value):
                outcome = subprocess.run(['bash', '-ec', guard['run']], env={**os.environ, 'ARTIFACT_ID': value})
                self.assertEqual(accepted, outcome.returncode == 0)

    def test_ioc_scan_returns_its_warning_artifact_id(self):
        document = workflow('ioc-scanning.yml')
        job = document['jobs']['supply-chain-scan']
        upload = next(step for step in job['steps'] if step.get('id') == 'install-script-warnings')
        self.assertEqual('ioc-install-script-warnings', upload['with']['name'])
        name = 'install-script-warnings-id'
        self.assertEqual('${{ steps.install-script-warnings.outputs.artifact-id }}', job['outputs'][name])
        for document, job in ((document, 'supply-chain-scan'), (workflow('pr-ci.yml'), 'ioc')):
            trigger = document.get('on', document.get(True))
            self.assertEqual(f'${{{{ jobs.{job}.outputs.{name} }}}}', trigger['workflow_call']['outputs'][name]['value'])

    def test_wrapper_hands_the_verifier_every_upload_id_by_category(self):
        steps = workflow('required-pr-build.yml')['jobs']['result']['steps']
        step = next(step for step in steps if step.get('id') == 'verify')
        self.assertEqual("${{ needs.pr-ci.outputs.sarif-ids || '{}' }}", step['env']['SARIF_IDS_JSON'])
        self.assertEqual('${{ needs.osv.outputs.sarif-id }}', step['env']['OSV_SARIF_ID'])
        with tempfile.TemporaryDirectory() as directory:
            values = {**dict.fromkeys(step['env'], ''), 'RUNNER_TEMP': directory, 'SCAN_EVIDENCE_DIR': directory,
                      'SELECTION_JSON': '{}', 'JOBS_JSON': '{"build":"success"}', 'COVERAGE_JSON': '{}',
                      # The OSV job's own output wins over any entry of that name in the map.
                      'SARIF_IDS_JSON': json.dumps({'eslint': 'id-eslint',
                                                    '.github/workflows/osv-scanner.yml:osv-scan': 'other'}),
                      'OSV_SARIF_ID': 'id-osv'}
            subprocess.run(['bash', '-c', 'python3() { :; }\n' + step['run']], check=True, env={**os.environ, **values})
            jobs = json.loads(Path(directory, 'scan-jobs.json').read_text())
        self.assertEqual('success', jobs['build'])
        self.assertEqual({'eslint': 'id-eslint', '.github/workflows/osv-scanner.yml:osv-scan': 'id-osv'},
                         jobs['sarif_ids'])

    def test_wrapper_publishes_only_the_warning_artifact_the_ioc_scan_returned(self):
        download, publish = workflow('required-pr-build.yml')['jobs']['publish-install-script-warnings']['steps']
        self.assertEqual("${{ needs.pr-ci.outputs.install-script-warnings-id || '0' }}",
                         download['with']['artifact-ids'])
        self.assertNotIn('name', download['with'])
        # An accepted payload goes on to the GitHub client, which this harness leaves undefined.
        harness = ("new (async () => {}).constructor('require', 'process', process.env.SCRIPT)(require, process)"
                   ".catch(error => console.log(error.message))")
        warning = '[WARN] New install script: example@1.0.0'
        for text, accepted in ((warning, True), (warning + '\n# heading', False), (warning + '\r# heading', False)):
            with self.subTest(text=text), tempfile.TemporaryDirectory() as directory:
                payload = Path(directory, 'warnings.json')
                payload.write_text(json.dumps({'count': 1, 'warnings': [text]}))
                outcome = subprocess.run(['node', '-e', harness], check=True, capture_output=True, text=True, env={
                    **os.environ, 'SCRIPT': publish['with']['script'], 'WARNINGS_PATH': str(payload)})
                self.assertEqual('github is not defined' if accepted else 'Invalid IOC warning artifact',
                                 outcome.stdout.strip())

    def test_protected_govulncheck_restores_no_go_cache(self):
        steps = workflow('govulncheck.yml')['jobs']['govulncheck']['steps']
        setup = next(step for step in steps if 'actions/setup-go@' in step.get('uses', ''))
        self.assertEqual('${{ !inputs.external-verdict }}', setup['with']['cache'])
        self.assertFalse([step for step in steps if 'actions/cache' in step.get('uses', '')])


if __name__ == '__main__':
    unittest.main()
