"""Structured logging contract tests; all sensitive-looking data is synthetic."""
from concurrent.futures import ThreadPoolExecutor
import hashlib
import json
import secrets
import time
import unittest
import uuid

from test_security import Server
from test_oauth import OAuthFixture, PUBLIC_HOST, SUBJECTS


class LoggingAssertions:
    def records(self, server):
        logs = server.read_logs()
        records = []
        # A background writer may be partway through a later record.
        # A completed process must not leave a partial record.
        if server.process.poll() is None and logs and not logs.endswith("\n"):
            logs = logs.rsplit("\n", 1)[0] if "\n" in logs else ""
        for line in logs.splitlines():
            if not line.strip():
                continue
            try:
                record = json.loads(line)
            except json.JSONDecodeError:
                self.fail(f"Non-JSON log entry: {line!r}")
            self.assertIsInstance(record, dict)
            records.append(record)
        self.assertTrue(records)
        return records

    def request_records(self, server, response):
        server.wait_for_request_log(response)
        request_id = response.headers['X-Request-ID']
        # Broker-generated identifiers are opaque UUIDs, not caller-provided IDs.
        self.assertEqual(str(uuid.UUID(request_id)), request_id)
        self.assertEqual(uuid.UUID(request_id).version, 4)
        logs = [log for log in self.records(server)
                if log.get('request_id') == request_id]
        self.assertTrue(logs, 'Missing correlated records for HTTP response')
        return request_id, logs


class LoggingIntegration(LoggingAssertions, unittest.TestCase):
    def setUp(self):
        self.server = Server()
        self.addCleanup(self.server.stop)
        self.server.wait_ready()

    def test_structured_records_are_correlated_and_redacted(self):
        server = self.server
        marker = 'LOG_REDACTION_' + secrets.token_hex(10)
        secret_request = marker + '_CLIENT_REQUEST_ID'
        secret_rpc = marker + '_JSON_RPC_ID'
        secret_title = marker + '_TITLE'
        secret_body = marker + '_BODY'
        secret_note = marker + '_NOTE'
        secret_tool = marker + '_UNKNOWN_TOOL'
        secret_route = marker + '_UNKNOWN_ROUTE'
        secret_method = marker + '_UNKNOWN_RPC'
        secret_mcp_method = marker + '_UNKNOWN_MCP_METHOD'
        secret_header = marker + '_RAW_HOST'
        secret_query = marker + '_QUERY'
        secret_task = marker + '_TASK_ID'
        secret_token = marker + '_INVALID_AUTH_HEADER'
        secret_origin = 'https://' + marker.lower() + '.invalid'
        seen = set()
        calls = []

        def remember(response, expected_status, actor=None, **kwargs):
            self.assertEqual(response.status_code, expected_status, response.text[:300])
            rid, records = self.request_records(server, response)
            self.assertNotEqual(rid, secret_request)
            self.assertNotIn(rid, seen)
            seen.add(rid)
            calls.append((response, records, actor, kwargs))
            return response

        # x-request-id must never be trusted; the query and body are not logged.
        create = server.client.post(server.base + '/api/v1/create_task',
            params={'secret': secret_query},
            headers=server.headers('requester', **{'X-Request-ID': secret_request}),
            json={'recipient': 'assignee', 'title': secret_title, 'details': secret_body,
                  'request_id': secret_request})
        remember(create, 200, 'requester', transport='rest', action='create_task')
        task_id = create.json()['task_id']
        retry = server.rest('requester', 'create_task', {
            'recipient': 'assignee', 'title': secret_title, 'details': secret_body,
            'request_id': secret_request})
        remember(retry, 200, 'requester', transport='rest', action='create_task')
        self.assertEqual(retry.json()['task_id'], task_id)
        update_args = {'task_id': task_id, 'status':'accepted', 'note':secret_note,
                       'request_id': secret_request + '_UPDATE'}
        update = server.mcp('assignee', 'tools/call', {'name':'update_task', 'arguments':update_args})
        remember(update, 200, 'assignee', transport='mcp', action='update_task')
        self.assertFalse(update.json()['result'].get('isError', False), update.text)
        cancel = server.rpc('requester', 'assignee', 'CancelTask', {'id':task_id})
        remember(cancel, 200, 'requester', transport='a2a', action='CancelTask')
        self.assertIn('result', cancel.json())

        err = server.rpc('bystander', 'assignee', 'GetTask', {'id':task_id})
        remember(err, 200, 'bystander', transport='a2a', action='GetTask', app_error=True)
        self.assertIn('error', err.json())
        err = server.mcp('bystander', 'tools/call', {'name':'get_task', 'arguments':{'task_id':secret_task}})
        remember(err, 200, 'bystander', transport='mcp', action='get_task', app_error=True)
        self.assertTrue(err.json()['result']['isError'])

        resp = server.client.post(server.base + '/agents/assignee/a2a',
            headers=server.headers('requester', **{'A2A-Version':'1.0'}),
            json={'jsonrpc':'2.0','id':secret_rpc,'method':secret_method,'params':{'text':secret_body}})
        self.assertIn('error', resp.json())
        remember(resp, 200, 'requester', transport='a2a', action='unknown', app_error=True)
        bad_version = server.rpc('requester', 'assignee', 'GetTask', {'id':task_id},
                                 **{'A2A-Version':marker+'_VERSION'})
        self.assertIn('error', bad_version.json())
        remember(bad_version, 200, 'requester', transport='a2a', action='GetTask', app_error=True)
        unknown_mcp = server.mcp('requester', secret_mcp_method, {'payload':secret_body})
        self.assertIn('error', unknown_mcp.json())
        remember(unknown_mcp, 200, 'requester', transport='mcp', action='rpc', app_error=True)
        remember(server.rest('requester', secret_tool, {'payload':secret_body}), 400,
                 'requester', transport='rest', action='unknown', app_error=True)
        remember(server.client.get(server.base + '/' + secret_route,
                 headers=server.headers('requester')), 404, 'requester', transport='unknown')
        remember(server.rest(None, 'whoami', Authorization='Bearer '+secret_token), 401,
                 None, transport='rest')
        remember(server.rest('requester', 'whoami', Origin=secret_origin), 403,
                 None, transport='rest')
        remember(server.rest('requester', 'whoami', Host=secret_header+'.invalid'), 403,
                 None, transport='rest')
        malformed = server.client.post(server.base + '/api/v1/whoami',
            headers=server.headers('requester', **{'Content-Type':'application/json'}),
            content=b'{"' + marker.encode())
        remember(malformed, 400, 'requester', transport='rest', action='whoami', app_error=True)
        remember(server.client.get(server.base + '/healthz'), 200, None, transport='health')

        self.verify_calls(calls, task_id)
        logs = server.read_logs()
        for private in [marker, marker.lower(), task_id, str(uuid.UUID(task_id)),
                        server.database.url, *server.tokens.values()]:
            self.assertNotIn(private, logs)
        server.stop_process()
        self.verify_lifecycle(self.records(server))
        self.assertEqual(server.process.returncode, 0)

    def verify_calls(self, calls, task_id):
        digest = hashlib.sha256(uuid.UUID(task_id).bytes).hexdigest()
        expected_states = {'create_task':'pending', 'update_task':'accepted', 'CancelTask':'canceled'}
        allowed_categories = {
            None, 'invalid_token', 'insufficient_scope', 'concurrency_limit',
            'invalid_session', 'host', 'origin', 'discovery', 'method_not_allowed',
            'invalid_input', 'not_found', 'conflict', 'unknown_action', 'database',
            'worker', 'invalid_request', 'unsupported_version', 'rpc_error',
            'response_error', 'http_error', 'server_error',
        }
        for response, records, actor, kwargs in calls:
            with self.subTest(transport=kwargs['transport'], action=kwargs.get('action')):
                completions = [r for r in records if r.get('event') == 'request']
                self.assertEqual(len(completions), 1, records)
                completion = completions[0]
                self.assertEqual(completion['action'], 'http')
                self.assertEqual(completion['status'], response.status_code)
                self.assertIsInstance(completion['latency_ms'], int)
                self.assertGreaterEqual(completion['latency_ms'], 0)
                for entry in records:
                    self.assertEqual(entry['transport'], kwargs['transport'])
                    self.assertIsInstance(entry['timestamp'], int)
                    self.assertGreater(entry['timestamp'], 0)
                    self.assertIn(entry['event'], ('request', 'operation', 'security'))
                    self.assertIn(entry.get('outcome'), ('ok', 'error', 'rejected'))
                    self.assertIn(entry.get('error_category'), allowed_categories)
                    self.assertEqual(entry['status'], response.status_code)
                    self.assertEqual(entry['latency_ms'], completion['latency_ms'])
                    # Successful auth is the only possible source of agent identity.
                    self.assertEqual(entry.get('agent'), actor)
                if response.status_code >= 400:
                    self.assertNotEqual(completion['outcome'], 'ok')
                action = kwargs.get('action')
                if action is not None:
                    ops = [r for r in records if r.get('event') == 'operation' and r.get('action') == action]
                    self.assertEqual(len(ops), 1, records)
                    op = ops[0]
                    if kwargs.get('app_error'):
                        self.assertEqual(op['outcome'], 'error')
                        self.assertEqual(completion['outcome'], 'error')
                        self.assertEqual(completion['error_category'], op['error_category'])
                        self.assertIsInstance(op['error_category'], str)
                        self.assertRegex(op['error_category'], r'^[a-z_]+$')
                        self.assertNotIn('task_observation', op)
                    else:
                        self.assertEqual(op['outcome'], 'ok')
                        self.assertIsNone(op.get('error_category'))
                    if action in expected_states:
                        observation = op['task_observation']
                        self.assertEqual(observation['task_hash'], digest)
                        self.assertEqual(observation['status'], expected_states[action])
                elif response.status_code in (401,403):
                    rejected = [r for r in records if r.get('event') == 'security']
                    self.assertTrue(rejected, records)
                    self.assertTrue(any(r['outcome'] == 'rejected' for r in rejected), records)
                    self.assertTrue(any(isinstance(r.get('error_category'), str) for r in rejected), records)

    def verify_lifecycle(self, records):
        lifecycle = [r for r in records if r.get('event') == 'lifecycle']
        self.assertEqual([r['action'] for r in lifecycle], ['startup','ready','shutdown','stopped'])
        for entry in lifecycle:
            self.assertEqual(entry['outcome'], 'ok')
            self.assertIsNone(entry.get('request_id'))
            self.assertIsNone(entry.get('agent'))
            self.assertIsNone(entry.get('error_category'))

    def test_a2a_new_task_and_retry_report_only_observed_state(self):
        server = self.server
        marker = 'LOG_REDACTION_A2A_' + secrets.token_hex(10)
        args = {'message':{'messageId':marker+'_ID', 'role':'ROLE_USER',
                            'parts':[{'text':marker+'_TEXT'}]},
                'configuration':{'returnImmediately':True}}
        observed = []
        for _ in range(2):
            response = server.rpc('requester', 'assignee', 'SendMessage', args)
            self.assertEqual(response.status_code, 200)
            task = response.json()['result']['task']
            _, records = self.request_records(server, response)
            operation = next(r for r in records if r['event'] == 'operation')
            self.assertEqual(operation['action'], 'SendMessage')
            self.assertEqual(operation['agent'], 'requester')
            digest = hashlib.sha256(uuid.UUID(task['id']).bytes).hexdigest()
            self.assertEqual(operation['task_observation'], {
                'task_hash':digest, 'status':'pending'})
            observed.append((task['id'], task['contextId'], digest))
        self.assertEqual(observed[0], observed[1])
        logs = server.read_logs()
        for private in (marker, observed[0][0], observed[0][1]):
            self.assertNotIn(private, logs)

    def test_concurrent_requests_never_share_correlation_or_identity(self):
        server = self.server
        outbound = 'LOG_SPOOFED_CORRELATION_' + secrets.token_hex(10)
        def call(i):
            actor = ('requester', 'assignee', 'bystander')[i % 3]
            response = server.rest(actor, 'whoami', **{'X-Request-ID':outbound})
            return actor, response
        with ThreadPoolExecutor(max_workers=8) as executor:
            responses = list(executor.map(call, range(12)))
        ids = set()
        for actor, response in responses:
            self.assertEqual(response.status_code, 200)
            self.assertEqual(response.json()['agent'], actor)
            request_id, records = self.request_records(server, response)
            self.assertNotIn(request_id, ids)
            ids.add(request_id)
            self.assertEqual(len([r for r in records if r['event'] == 'request']), 1)
            self.assertTrue(all(r['agent'] == actor for r in records))
        self.assertNotIn(outbound, server.read_logs())

    def test_saturated_stderr_does_not_block_requests_and_reports_loss(self):
        stalled = Server(stderr_pipe=True)
        self.addCleanup(stalled.stop)
        stalled.wait_ready()
        try:
            import fcntl
            fcntl.fcntl(stalled.process.stderr.fileno(), fcntl.F_SETPIPE_SZ, 4096)
        except (ImportError, AttributeError, OSError):
            self.skipTest('Pipe-capacity control unavailable for deterministic saturation')
        # One unauthorized call writes a security and a completion record.
        # More than 2,048 records while a 4 KiB pipe is stalled must overflow
        # the bounded log queue, not block the bridge's request path.
        started = time.monotonic()
        for _ in range(1200):
            response = stalled.rest(None, 'whoami')
            self.assertEqual(response.status_code, 401)
            self.assertIn('X-Request-ID', response.headers)
        self.assertLess(time.monotonic() - started, 30)
        with ThreadPoolExecutor(max_workers=1) as executor:
            reader = executor.submit(stalled.process.stderr.read)
            # Drain while the process exits. Successful drain also verifies
            # the queue's explicit loss signal was emitted before shutdown.
            stalled.stop_process()
            output = reader.result(timeout=5).decode()
        self.assertEqual(stalled.process.returncode, 0)
        records = [json.loads(line) for line in output.splitlines()]
        drops = [r for r in records if r.get('action') == 'log_dropped']
        self.assertTrue(drops)
        self.assertGreater(sum(r['dropped_records'] for r in drops), 0)
        self.assertTrue(all(r['error_category'] == 'log_backpressure' for r in drops))

    def test_stalled_log_writer_does_not_delay_shutdown_forever(self):
        stalled = Server(stderr_pipe=True)
        self.addCleanup(stalled.stop)
        stalled.wait_ready()
        try:
            import fcntl
            fcntl.fcntl(stalled.process.stderr.fileno(), fcntl.F_SETPIPE_SZ, 4096)
        except (ImportError, AttributeError, OSError):
            self.skipTest('Pipe-capacity control unavailable for deterministic saturation')
        for _ in range(24):
            self.assertEqual(stalled.rest(None, 'whoami').status_code, 401)
        started = time.monotonic()
        stalled.stop_process()  # deliberately never drain the stderr pipe
        self.assertEqual(stalled.process.returncode, 0)
        self.assertLess(time.monotonic() - started, 7)

    def test_failed_startup_never_logs_invalid_config_values(self):
        marker = 'LOG_REDACTION_UNSUPPORTED_ADAPTER_' + secrets.token_hex(12)
        bad = Server({'BRIDGE_STORAGE_ADAPTER': marker})
        self.addCleanup(bad.stop)
        self.assertNotEqual(bad.process.wait(timeout=10), 0)
        records = self.records(bad)
        self.assertNotIn(marker, bad.read_logs())
        self.assertNotIn(bad.database.url, bad.read_logs())
        lifecycle = [r for r in records if r.get('event') == 'lifecycle']
        self.assertEqual([r['action'] for r in lifecycle], ['startup','failure'])
        self.assertEqual(lifecycle[-1]['outcome'], 'error')
        self.assertIsInstance(lifecycle[-1]['error_category'], str)


class OAuthLogging(LoggingAssertions, OAuthFixture):
    def test_oauth_identity_is_enrolled_name_never_subject_or_credential(self):
        server = self.make_server()
        server.wait_ready(host=PUBLIC_HOST)
        valid_token = self.token()
        valid = self.rest(server, valid_token)
        self.assertEqual(valid.status_code, 200)
        _, valid_logs = self.request_records(server, valid)
        self.assertTrue(any(entry.get('agent') == 'requester' for entry in valid_logs))
        raw_subject = 'LOG_UNKNOWN_SUBJECT_' + secrets.token_hex(10)
        unauthorized_token = self.token(claims={'sub':raw_subject})
        rejected = self.rest(server, unauthorized_token)
        self.assertEqual(rejected.status_code, 401)
        _, rejected_logs = self.request_records(server, rejected)
        self.assertTrue(all(entry.get('agent') is None for entry in rejected_logs))
        underscoped_token = self.token(claims={'scope':'other:scope'})
        forbidden = self.rest(server, underscoped_token)
        self.assertEqual(forbidden.status_code, 403)
        _, denied_logs = self.request_records(server, forbidden)
        self.assertTrue(all(entry.get('agent') == 'requester' for entry in denied_logs))
        self.assertTrue(any(entry.get('error_category') == 'insufficient_scope' for entry in denied_logs))
        logs = server.read_logs()
        for private in [*SUBJECTS, valid_token, unauthorized_token, underscoped_token, raw_subject]:
            self.assertNotIn(private, logs)


if __name__ == '__main__':
    unittest.main(verbosity=2)
