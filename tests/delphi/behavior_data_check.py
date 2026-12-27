from copy import deepcopy
from pathlib import Path
import hashlib
import json
import ntpath
import re
import sys
import unittest

try:
    from jsonschema import Draft202012Validator, ValidationError
except ImportError:
    raise SystemExit('Install test dependencies: python -m pip install -r tests/delphi/behavior-data/requirements.txt')


ROOT = Path(__file__).resolve().parents[2]
DATA = ROOT / 'data' / 'behavior'
FIXTURES = Path(__file__).with_name('behavior-data') / 'fixtures.json'
MISSING = object()


def load_json(path):
    return json.loads(path.read_text(encoding='utf-8-sig'))


def field_value(event, name):
    value = event
    for part in name.split('.'):
        if not isinstance(value, dict) or part not in value:
            return MISSING
        value = value[part]
    return value


def same_value(left, right):
    if left is MISSING or right is MISSING:
        return False
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    return left == right


def module_name(value):
    value = ntpath.basename(value).casefold()
    return value if value.endswith('.dll') else value + '.dll'


def registry_key(value):
    if not isinstance(value, str) or '\x00' in value:
        return None
    value = value.casefold().rstrip('\\')
    hive, separator, tail = value.partition('\\')
    hive = {'hkey_current_user': 'hkcu', 'hkey_local_machine': 'hklm', 'hkey_users': 'hku', 'hkey_classes_root': 'hkcr'}.get(hive, hive)
    return hive + separator + tail


def resolved_path(value):
    if not isinstance(value, str) or not value or '\x00' in value or '%' in value:
        return None
    if any(ord(char) < 32 or char in '<>"|?*' for char in value):
        return None
    value = value.replace('/', '\\')
    if value.startswith(('\\\\?\\', '\\\\.\\')):
        return None
    drive, tail = ntpath.splitdrive(value)
    if not drive or not tail.startswith('\\') or ':' in tail:
        return None
    for part in tail.split('\\'):
        if part not in ('', '.', '..') and part.endswith((' ', '.')):
            return None
        name = part.split('.')[0].rstrip(' ').casefold()
        if name in ('con', 'prn', 'aux', 'nul', 'conin$', 'conout$') or re.fullmatch(r'(?:com|lpt)[1-9\u00b9\u00b2\u00b3]', name):
            return None
    return ntpath.normpath(value).casefold().rstrip('\\')


def path_under(value, root):
    path, base = resolved_path(value), resolved_path(root)
    return path is not None and base is not None and path.startswith(base + '\\')


def condition_matches(condition, event, trace):
    value = field_value(event, condition['field'])
    op = condition['op']
    expected = condition.get('value')
    if op == 'exists':
        return (value is not MISSING) == (expected is not False)
    if value is MISSING or value is None:
        return False
    if op == 'eq':
        return same_value(value, expected)
    if op == 'in':
        return any(same_value(value, item) for item in expected)
    if op == 'nonempty':
        return isinstance(value, (str, list, dict)) and len(value) > 0
    if op == 'gt':
        return type(value) in (int, float) and value > expected
    if op == 'has_bits':
        return type(value) is int and value & expected == expected
    if op == 'neq_field':
        other = field_value(event, expected)
        return other is not MISSING and other is not None and not same_value(value, other)
    if op == 'registry_key':
        choices = expected if isinstance(expected, list) else [expected]
        return registry_key(value) is not None and any(registry_key(value) == registry_key(item) for item in choices)
    if op == 'path_under':
        roots = trace.get('environment', {}).get('roots', {})
        choices = expected if isinstance(expected, list) else [expected]
        return any(name in roots and path_under(value, roots[name]) for name in choices)
    if op == 'regex':
        return isinstance(value, str) and re.search(expected, value, re.IGNORECASE) is not None
    raise ValueError('Unsupported rule operator: ' + op)


def step_matches(step, event, trace):
    return event['api'] in step['apis'] and module_name(event['module']) in {module_name(item) for item in step['modules']} and event['outcome'] in step['outcomes'] and all(condition_matches(item, event, trace) for item in step.get('conditions', []))


def rule_matches(rule, trace, known):
    events = trace['events']
    correlation = rule.get('correlation', {})
    matches = []
    metadata = trace.get('source_metadata', {})
    gaps = metadata.get('gaps', [])
    if rule['kind'] == 'sequence' and (trace['events_dropped'] or gaps):
        if not metadata.get('gap_locations_known') or not gaps or any('after_sequence' not in gap or 'before_sequence' not in gap for gap in gaps):
            return []

    def visit(step_index, start, chosen):
        if step_index == len(rule['steps']):
            if len(chosen) > 1 and any(chosen[0]['sequence'] <= gap['after_sequence'] and chosen[-1]['sequence'] >= gap['before_sequence'] for gap in gaps):
                return
            for link in correlation.get('evidence_links', []):
                origin = chosen[link['step']].get('fact_sources', {}).get(link['fact'], {})
                if chosen[link['source_step']]['id'] not in origin.get('event_ids', []):
                    return
            matches.append(chosen)
            return
        for index in range(start, len(events)):
            event = events[index]
            if (module_name(event['module']), event['api']) not in known:
                continue
            if chosen:
                if event['sequence'] - chosen[0]['sequence'] > correlation.get('max_sequence_gap', 0):
                    break
                if not all(same_value(field_value(chosen[0], name), field_value(event, name)) for name in correlation.get('same_fields', [])):
                    continue
            if step_matches(rule['steps'][step_index], event, trace):
                visit(step_index + 1, index + 1, chosen + [event])

    visit(0, 0, [])
    return matches


def validate_trace(trace, validator):
    validator.validate(trace)
    ids = {}
    prior = -1
    for event in trace['events']:
        if event['id'] in ids or event['sequence'] <= prior:
            raise ValueError('Duplicate event identity or unordered sequence')
        ids[event['id']] = event
        prior = event['sequence']
    for event in trace['events']:
        for fact, source in event.get('fact_sources', {}).items():
            if fact not in event['facts'] or not set(source['event_ids']).issubset(ids):
                raise ValueError('Fact provenance does not belong to this trace')
            if any(ids[name]['sequence'] > event['sequence'] for name in source['event_ids']):
                raise ValueError('Fact provenance refers to a future event')
            if 'argument_indices' in source:
                origin = ids[source['event_ids'][0]]
                indices = {argument['index'] for argument in origin.get('arguments', [])}
                if not set(source['argument_indices']).issubset(indices):
                    raise ValueError('Fact provenance refers to an uncaptured argument')
        arguments = event.get('arguments', [])
        if len({argument['index'] for argument in arguments}) != len(arguments):
            raise ValueError('Duplicate argument index')
    for gap in trace.get('source_metadata', {}).get('gaps', []):
        if 'after_sequence' in gap and 'before_sequence' in gap and gap['after_sequence'] >= gap['before_sequence']:
            raise ValueError('Invalid audit gap boundaries')


def normalize_legacy(records, architecture):
    if architecture not in ('x86', 'x64'):
        raise ValueError('Unknown guest architecture')
    events = []
    current = None
    bool_apis = {'ReadFile', 'WriteFile', 'SetFilePointerEx', 'SetEndOfFile', 'CloseHandle', 'FlushFileBuffers', 'GetFileSizeEx', 'CopyFileA', 'CopyFileW', 'MoveFileA', 'MoveFileW', 'DeleteFileA', 'DeleteFileW'}
    invalid_handles = {'CreateFileA', 'CreateFileW', 'FindFirstFileA', 'FindFirstFileW'}
    file_attributes = {'GetFileAttributesA', 'GetFileAttributesW'}
    kinds = ('api_dispatch', 'api_arguments', 'syscall', 'guest_diagnostic', 'setup', 'capture', 'watch', 'terminal')
    native_kinds = ('eakApiDispatch', 'eakApiArguments', 'eakSyscall', 'eakGuestDiagnostic', 'eakSetup', 'eakCapture', 'eakWatch', 'eakTerminal')
    prior = -1
    for record in records:
        if type(record['sequence']) is not int or record['sequence'] <= prior:
            raise ValueError('Unordered raw audit sequence')
        if prior >= 0 and record['sequence'] != prior + 1:
            if current is not None:
                current.setdefault('limitations', []).append('Audit gap after sequence ' + str(prior) + '; later records cannot complete this call. Original audit records remain the source.')
            current = None
        prior = record['sequence']
        kind = record['kind']
        if type(kind) is int:
            if not 0 <= kind < len(kinds):
                raise ValueError('Unknown audit kind ordinal')
            kind = kinds[kind]
        elif kind in native_kinds:
            kind = kinds[native_kinds.index(kind)]
        if kind not in kinds:
            raise ValueError('Unknown audit kind')
        text = record.get('message_text', record.get('text'))
        if not isinstance(text, str):
            raise ValueError('Missing raw audit text')
        if kind == 'api_dispatch':
            match = re.fullmatch(r'api ([^! ]+)!([^ ]+) at 0x[0-9A-Fa-f]+', text)
            if not match:
                raise ValueError('Unrecognized API dispatch text; original audit must be retained')
            current = {'id': 'audit-' + str(record['sequence']), 'sequence': record['sequence'], 'module': match[1], 'api': match[2], 'outcome': 'unknown', 'facts': {}, 'raw': text, 'source_event_sequences': [record['sequence']]}
            events.append(current)
            continue
        if current is None:
            continue
        current['raw'] += '\n' + text
        current['source_event_sequences'].append(record['sequence'])
        if kind == 'api_arguments':
            values = re.findall(r'0x[0-9A-Fa-f]+', text)
            current['arguments'] = [{'index': index, 'raw_value': value} for index, value in enumerate(values[1:])]
            current['arguments_layout'] = 'abi_slots'
            current['arguments_complete'] = False
        elif kind == 'guest_diagnostic':
            match = re.fullmatch(r'virtual ([A-Za-z0-9_]+)(?: (.*))? => (0x[0-9A-Fa-f]+)', text)
            if not match or match[1] != current['api']:
                continue
            api, details, raw = match[1], match[2] or '', match[3]
            value = int(raw, 16)
            current['result'] = {'value': raw, 'origin': 'modeled'}
            if api.startswith('Reg'):
                current['outcome'] = 'success' if value & 0xFFFFFFFF == 0 else 'failure'
                current['result']['return_family'] = 'LSTATUS'
            elif api in bool_apis:
                current['outcome'] = 'success' if value & 0xFFFFFFFF != 0 else 'failure'
                current['result']['return_family'] = 'BOOL'
            elif api in invalid_handles:
                mask = (1 << (64 if architecture == 'x64' else 32)) - 1
                current['outcome'] = 'failure' if value & mask == mask else 'success'
                current['result']['return_family'] = 'HANDLE_INVALID'
            elif api in file_attributes:
                current['outcome'] = 'failure' if value & 0xFFFFFFFF == 0xFFFFFFFF else 'success'
                current['result']['return_family'] = 'FILE_ATTRIBUTES'
            elif api in ('SetFilePointer', 'GetFileSize') and value & 0xFFFFFFFF != 0xFFFFFFFF:
                current['outcome'] = 'success'
            facts = current['facts']
            if api.startswith(('RegOpenKey', 'RegCreateKey')) and details:
                facts['registry_path'] = details
            elif api.startswith(('RegSetValue', 'RegQueryValue', 'RegDeleteValue')):
                parts = re.fullmatch(r'(.+) \[([^\]]*)\]', details)
                if parts:
                    facts['registry_path'], facts['value_name'] = parts[1], parts[2]
                args = current.get('arguments', [])
                if api in ('RegSetValueExA', 'RegSetValueExW') and len(args) >= 4:
                    facts['value_type'] = int(args[3]['raw_value'], 16) & 0xFFFFFFFF
            elif api in bool_apis or api in invalid_handles or api in file_attributes or api in ('SetFilePointer', 'GetFileSize'):
                transfer = re.fullmatch(r'(.+) bytes=(\d+) offset=(\d+)', details) if api in ('ReadFile', 'WriteFile') else None
                if transfer:
                    facts['file_path'] = transfer[1]
                    facts['requested_bytes'], facts['file_offset'] = int(transfer[2]), int(transfer[3])
                elif details:
                    facts['file_path'] = details
            if facts:
                current['fact_sources'] = {name: {'event_ids': [current['id']], 'source_kind': 'resolved_state'} for name in facts}
                if 'value_type' in facts:
                    current['fact_sources']['value_type'] = {'event_ids': [current['id']], 'source_kind': 'decoded_argument', 'argument_indices': [3]}
        elif kind == 'terminal':
            current = None
    return events


def make_report(trace, rules, catalog):
    known = {(module_name(module), name) for api in catalog['apis'] for module in api['modules'] for name in api['exports']}
    findings = []
    matched = set()
    for rule in rules['rules']:
        matches = rule_matches(rule, trace, known)
        if not matches:
            continue
        evidence = {event['id'] for match in matches for event in match}
        event_ids = [event['id'] for event in trace['events'] if event['id'] in evidence]
        matched.update(evidence)
        findings.append({'rule_id': rule['id'], 'behavior': rule['behavior'], 'category': rule['category'], 'techniques': deepcopy(rule['techniques']), 'event_ids': event_ids, 'outcome': 'observed_in_emulation' if trace['source_kind'] == 'emulator_audit' else 'fixture_match', 'limitations': list(rule.get('limitations', []))})
    unresolved = [event['id'] for event in trace['events'] if event['outcome'] == 'unknown' or (module_name(event['module']), event['api']) not in known]
    return {'schema_version': 1, 'kind': 'report', 'run_id': trace['run_id'], 'scenario_id': trace['scenario_id'], 'source_kind': trace['source_kind'], 'host_effects_performed': False, 'coverage': {'total_events': len(trace['events']), 'events_dropped': trace['events_dropped'], 'unresolved_events': len(unresolved), 'matched_events': len(matched)}, 'findings': findings, 'unmapped_event_ids': [event['id'] for event in trace['events'] if event['id'] not in matched], 'unresolved_event_ids': unresolved}


class BehaviorDataTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.catalog = load_json(DATA / 'windows-api-catalog.json')
        cls.rules = load_json(DATA / 'attack-rules.json')
        cls.schema = load_json(DATA / 'trace-report.schema.json')
        cls.profiles = load_json(DATA / 'environment-profiles.json')
        cls.fixtures = load_json(FIXTURES)
        Draft202012Validator.check_schema(cls.schema)
        cls.validator = Draft202012Validator(cls.schema)

    def test_api_contracts(self):
        names, ids = set(), set()
        for api in self.catalog['apis']:
            with self.subTest(api=api['id']):
                self.assertNotIn(api['id'], ids)
                ids.add(api['id'])
                self.assertTrue(api['exports'] and api['modules'] and api['documentation'])
                x86 = api['abi']['x86']
                if api['signature_status'] == 'unknown':
                    self.assertIsNone(api['parameters'])
                    self.assertIsNone(api['abi']['x64']['argument_count'])
                    self.assertEqual(x86, {'convention': 'unknown', 'stack_slots': None, 'callee_cleanup_bytes': None})
                    self.assertEqual(api['result_contract'], 'unknown')
                else:
                    self.assertEqual(api['signature_status'], 'documented')
                    self.assertEqual(len(api['parameters']), api['abi']['x64']['argument_count'])
                    self.assertGreaterEqual(x86['stack_slots'], len(api['parameters']))
                    self.assertEqual(x86['callee_cleanup_bytes'], x86['stack_slots'] * 4 if x86['convention'] == 'stdcall' else 0)
                    self.assertEqual(len({p['name'] for p in api['parameters']}), len(api['parameters']))
                self.assertIn(api['result_contract'], self.catalog['result_contracts'])
                for module in api['modules']:
                    for export in api['exports']:
                        key = (module_name(module), export)
                        self.assertNotIn(key, names)
                        names.add(key)
        by_export = {export: api for api in self.catalog['apis'] for export in api['exports']}
        for export, count, slots in [('CreateServiceW', 13, 13), ('SetFilePointerEx', 4, 5), ('CreateProcessW', 10, 10), ('WinHttpSendRequest', 7, 7), ('BitBlt', 9, 9), ('RegSetValueExW', 6, 6)]:
            with self.subTest(export=export):
                self.assertEqual(len(by_export[export]['parameters']), count)
                self.assertEqual(by_export[export]['abi']['x86']['stack_slots'], slots)
        self.assertEqual(self.catalog['safety'], {'host_network': False, 'host_processes': False, 'crypto_mode': 'observe_only'})

    def test_requested_coverage(self):
        exports = {export for api in self.catalog['apis'] for export in api['exports']}
        required = 'RegCreateKeyExW RegSetValueExW RegOpenKeyExW CreateServiceW OpenSCManagerW StartServiceW SHGetFolderPathW CopyFileW MoveFileExW CreateFileW WSAStartup socket connect send recv gethostbyname getaddrinfo InternetOpenW InternetConnectW HttpOpenRequestW HttpSendRequestW InternetReadFile URLDownloadToFileW WinHttpOpen WinHttpConnect WinHttpOpenRequest WinHttpSendRequest WinHttpReceiveResponse WinHttpReadData CreateProcessW OpenProcess VirtualAllocEx WriteProcessMemory CreateRemoteThread NtUnmapViewOfSection SetThreadContext ResumeThread QueueUserAPC IsDebuggerPresent CheckRemoteDebuggerPresent NtQueryInformationProcess GetTickCount QueryPerformanceCounter OutputDebugStringW GetSystemInfo GlobalMemoryStatus GetUserNameW GetComputerNameW FindFirstFileW FindNextFileW ReadFile WriteFile DeleteFileW CryptAcquireContextW CryptEncrypt CryptGenKey BCryptOpenAlgorithmProvider BCryptEncrypt GetAsyncKeyState SetWindowsHookExW GetClipboardData BitBlt GetDC CryptUnprotectData GetForegroundWindow AdjustTokenPrivileges OpenProcessToken LookupPrivilegeValueW ShellExecuteW WinExec SetFileAttributesW LoadLibraryW GetProcAddress GetModuleHandleW CreateMutexW OpenMutexW CreateEventW Sleep'.split()
        self.assertFalse(set(required) - exports, sorted(set(required) - exports))

    def test_source_snapshot(self):
        for item in self.catalog['source_snapshot']:
            with self.subTest(path=item['path']):
                self.assertEqual(hashlib.sha256((ROOT / item['path']).read_bytes()).hexdigest(), item['sha256'])

    def test_environment_profiles(self):
        profiles = {profile['profile_id']: profile for profile in self.profiles['profiles']}
        self.assertEqual(set(profiles), {'workstation', 'analysis_visible'})
        self.assertEqual(self.profiles['integration_status'], 'configuration_contract_not_engine_wiring')
        self.assertFalse(self.profiles['state_isolation']['cross_run_sharing'])
        self.assertFalse(self.profiles['state_isolation']['cross_scenario_sharing'])
        for profile in profiles.values():
            with self.subTest(profile=profile['profile_id']):
                self.assertEqual(profile['execution'], self.profiles['immutable_execution_policy'])
                self.assertTrue(all(value is False for key, value in profile['execution'].items() if key.startswith('host_')))
                self.assertFalse(profile['network']['host_connections'])
                self.assertFalse(profile['network']['host_name_resolution'])
                self.assertEqual(profile['crypto']['mode'], 'observe_only')
                self.assertTrue(all(resolved_path(path) for path in profile['roots'].values()))
                pids = {process['pid'] for process in profile['processes']}
                self.assertEqual(len(pids), len(profile['processes']))
                self.assertTrue(all(process['parent_pid'] == 0 or process['parent_pid'] in pids for process in profile['processes']))
                identity = profile['identity']
                process = next(item for item in profile['processes'] if item['pid'] == identity['current_pid'])
                self.assertEqual(process['instance_id'], identity['current_process_instance'])
                debugged = profile['api_responses']['IsDebuggerPresent']['facts']['debugger_present']
                self.assertEqual(process['debugged'], debugged)
                self.assertEqual(profile['api_responses']['CheckRemoteDebuggerPresent']['current_process_output'], debugged)
                self.assertEqual(int(profile['api_responses']['IsDebuggerPresent']['value'], 16), int(debugged))
                for response in profile['api_responses'].values():
                    if 'return_family' in response:
                        self.assertIn(response['return_family'], self.catalog['result_contracts'])
                for bits in (32, 64):
                    self.assertEqual(profile['guest_architecture']['x86' if bits == 32 else 'x64']['pointer_bits'], bits)
                clock = profile['clock']
                self.assertGreater(clock['qpc_frequency_hz'], 0)
                self.assertGreaterEqual(clock['tick_quantum_ns'], 1000000)
                self.assertEqual(clock['tick_quantum_ns'] % 1000000, 0)
                self.assertGreaterEqual(clock['initial_uptime_ms'], 0)
                resources = profile['resources']
                self.assertLessEqual(resources['available_physical_memory_bytes'], resources['physical_memory_bytes'])
                self.assertLessEqual(resources['available_volume_bytes'], resources['volume_bytes'])
        self.assertFalse(profiles['workstation']['api_responses']['IsDebuggerPresent']['facts']['debugger_present'])
        self.assertTrue(profiles['analysis_visible']['api_responses']['IsDebuggerPresent']['facts']['debugger_present'])

    def test_rule_contract(self):
        ids = set()
        techniques = {item['id'] for item in self.rules['techniques']}
        exports = {(module_name(module), export) for api in self.catalog['apis'] for module in api['modules'] for export in api['exports']}
        operators = {'eq', 'in', 'nonempty', 'exists', 'gt', 'has_bits', 'registry_key', 'path_under', 'neq_field', 'regex'}
        for rule in self.rules['rules']:
            with self.subTest(rule=rule['id']):
                self.assertNotIn(rule['id'], ids)
                ids.add(rule['id'])
                self.assertTrue(rule['documentation'] and rule['behavior'])
                self.assertIn(rule['kind'], ('event', 'sequence'))
                self.assertEqual(rule['kind'] == 'event', len(rule['steps']) == 1)
                for technique in rule['techniques']:
                    self.assertIn(technique['id'], techniques)
                    self.assertIn(technique['confidence'], ('supported', 'possible'))
                for step in rule['steps']:
                    if rule['techniques']:
                        self.assertEqual(step['outcomes'], ['success'])
                    for api in step['apis']:
                        self.assertTrue(any((module_name(module), api) in exports for module in step['modules']), api)
                    for condition in step.get('conditions', []):
                        self.assertIn(condition['op'], operators)
                        if condition['op'] == 'regex':
                            re.compile(condition['value'])
                if rule['kind'] == 'sequence':
                    self.assertIn('pid', rule['correlation']['same_fields'])
                    self.assertGreater(rule['correlation']['max_sequence_gap'], 0)
                    for link in rule['correlation'].get('evidence_links', []):
                        self.assertLess(link['source_step'], link['step'])
                        self.assertLess(link['step'], len(rule['steps']))

    def test_fixture_reports(self):
        covered = set()
        for case in self.fixtures['cases']:
            with self.subTest(case=case['name']):
                trace = deepcopy(self.fixtures['defaults'])
                trace.update(deepcopy(case['trace']))
                if 'audit_records' in case:
                    trace['events'] = normalize_legacy(case['audit_records'], trace['architecture'])
                validate_trace(trace, self.validator)
                report = make_report(trace, self.rules, self.catalog)
                self.validator.validate(report)
                actual = {finding['rule_id'] for finding in report['findings']}
                self.assertEqual(actual, set(case['expected_rules']))
                covered.update(actual)
                observed_techniques = {technique['id'] for finding in report['findings'] for technique in finding['techniques']}
                self.assertFalse(observed_techniques.intersection(case.get('absent_techniques', [])))
                for key, value in case.get('expected_coverage', {}).items():
                    self.assertEqual(report['coverage'][key], value)
                for rule_id, event_ids in case.get('expected_evidence', {}).items():
                    finding = next(item for item in report['findings'] if item['rule_id'] == rule_id)
                    self.assertEqual(finding['event_ids'], event_ids)
                for event_id, facts in case.get('expected_facts', {}).items():
                    event = next(item for item in trace['events'] if item['id'] == event_id)
                    for name, value in facts.items():
                        self.assertEqual(event['facts'].get(name, MISSING), value)
                for name in case.get('absent_facts', []):
                    self.assertTrue(all(name not in event['facts'] for event in trace['events']))
        self.assertEqual(covered, {rule['id'] for rule in self.rules['rules']}, 'Every delivered rule needs a positive fixture')

    def test_rejected_traces(self):
        for case in self.fixtures['rejected_traces']:
            with self.subTest(case=case['name']):
                trace = deepcopy(self.fixtures['defaults'])
                trace.update(deepcopy(case['trace']))
                with self.assertRaises((ValueError, ValidationError)):
                    validate_trace(trace, self.validator)

    def test_captured_audit_integrity(self):
        captures = [case for case in self.fixtures['cases'] if 'audit_records' in case]
        self.assertEqual(len(captures), 4)
        for case in captures:
            with self.subTest(case=case['name']):
                provenance = case['capture_provenance']
                self.assertEqual(provenance['kind'], 'self_generated_benign_fixture_emulation')
                self.assertFalse(provenance['host_pe_execution'])
                self.assertFalse(provenance['external_sample_used'])
                self.assertFalse(provenance['normalization_performed'])
                self.assertTrue(provenance['fixture_and_source_hashes_verified_before_and_after'])
                self.assertEqual(case['capture_completion']['stop'], 'esExit')
                self.assertEqual(int(case['capture_completion']['return_value'], 16), 0xCAFE)
                records = case['audit_records']
                self.assertEqual([record['message_text'] for record in records], case['original_api_log'])
                self.assertEqual(len(records), case['trace']['source_metadata']['audit_events_retained'])
                events = normalize_legacy(records, case['trace']['architecture'])
                self.assertEqual([sequence for event in events for sequence in event['source_event_sequences']], [record['sequence'] for record in records])
                self.assertTrue(all('pid' not in event and 'tid' not in event for event in events))
                self.assertTrue(all(event.get('arguments_complete') is False for event in events))
                self.assertTrue(all(len(event['arguments']) == 4 for event in events))
                for path, digest in provenance['source_hashes'].items():
                    if path.startswith('NativeLens/'):
                        self.assertEqual(hashlib.sha256((ROOT / path[len('NativeLens/'):]).read_bytes().replace(b'\r\n', b'\n')).hexdigest(), digest)

    def test_legacy_rejects_ambiguous_dispatch(self):
        for records in [
            [{'sequence': 1, 'kind': 'api_dispatch', 'text': 'api incomplete'}],
            [{'sequence': 1, 'kind': -1, 'text': 'invalid kind'}],
            [{'sequence': 1, 'kind': 'api_dispatch', 'text': 'api kernel32.dll!WriteFile at 0x10'}, {'sequence': 1, 'kind': 'api_arguments', 'text': 'call from 0x20 args 0x1'}]
        ]:
            with self.subTest(records=records):
                with self.assertRaises(ValueError):
                    normalize_legacy(records, 'x64')

    def test_legacy_conservative_decoding(self):
        records = [{'sequence': 1, 'kind': 'api_dispatch', 'text': 'api advapi32.dll!RegSetValueExW at 0x10'}, {'sequence': 2, 'kind': 'api_arguments', 'text': 'call from 0x20 (rcx 0x1, rdx 0x2, r8 0x0, r9 0x100000001)'}, {'sequence': 3, 'kind': 'guest_diagnostic', 'text': r'virtual RegSetValueExW HKCU\Software\Owned [Fixture] => 0x0'}]
        event = normalize_legacy(records, 'x64')[0]
        self.assertEqual(event['facts']['value_type'], 1)
        self.assertEqual(event['fact_sources']['value_type'], {'event_ids': ['audit-1'], 'source_kind': 'decoded_argument', 'argument_indices': [3]})
        records = [{'sequence': 1, 'kind': 'api_dispatch', 'text': 'api kernel32.dll!CreateFileW at 0x10'}, {'sequence': 2, 'kind': 'guest_diagnostic', 'text': r'virtual CreateFileW C:\probe bytes=5 offset=0 => 0x31000000'}]
        event = normalize_legacy(records, 'x64')[0]
        self.assertEqual(event['facts'], {'file_path': r'C:\probe bytes=5 offset=0'})
        records[1]['sequence'] = 4
        original = deepcopy(records)
        event = normalize_legacy(records, 'x64')[0]
        self.assertEqual(event['outcome'], 'unknown')
        self.assertNotIn('result', event)
        self.assertEqual(event['facts'], {})
        self.assertTrue(event['limitations'])
        self.assertEqual(records, original)

    def test_path_boundaries(self):
        root = r'C:\Users\Analyst\AppData\Roaming\Microsoft\Windows\Start Menu\Programs\Startup'
        self.assertTrue(path_under(root.swapcase() + r'\agent.lnk', root))
        for path in [root, root + r'Tools\agent.exe', root + r'\..\agent.exe', root + r'\agent.exe:hidden', r'%APPDATA%\Startup\agent.exe', '\\\\?\\' + root + r'\agent.exe', root + r'\*.exe', root + r'\payload?.exe', root + '\\payload\x01.exe', root + r'\NUL', root + r'\CON.txt', root + r'\COM1.log', root + r'\LPT¹.log']:
            with self.subTest(path=path):
                self.assertFalse(path_under(path, root))
        key = r'HKCU\Software\Microsoft\Windows\CurrentVersion\Run'
        self.assertEqual(registry_key(key), registry_key(key.replace('HKCU', 'HKEY_CURRENT_USER').swapcase()))
        for other in [key + 'Backup', key + r'\Child', key.replace('\\', '/'), key + ' ']:
            self.assertNotEqual(registry_key(key), registry_key(other))


if __name__ == '__main__':
    suite = unittest.defaultTestLoader.loadTestsFromTestCase(BehaviorDataTests)
    result = unittest.TextTestRunner(verbosity=2).run(suite)
    if result.wasSuccessful():
        data = BehaviorDataTests
        print(f"{len(data.catalog['apis'])} API families, {len(data.rules['rules'])} rules, {len(data.fixtures['cases'])} trace cases, {len(data.fixtures['rejected_traces'])} rejected traces; no host API invocation")
    sys.exit(0 if result.wasSuccessful() else 1)
