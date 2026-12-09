import unittest
from unittest.mock import patch
from fastapi import FastAPI
from fastapi.testclient import TestClient
from backend.app.api_auth import ApiTokenMiddleware


class ApiAuthTests(unittest.TestCase):
    def setUp(self):
        app = FastAPI()
        app.add_middleware(ApiTokenMiddleware)
        self.calls = 0

        @app.api_route('/api/logs', methods=['GET', 'POST', 'DELETE'])
        @app.post('/api/realtime/ingest')
        async def route():
            self.calls += 1
            return {'ok': True}

        self.client = TestClient(app)
        self.addCleanup(self.client.close)
        env = patch.dict('os.environ', {'LOG_ANALYZER_API_TOKEN': 'a' * 64})
        env.start()
        self.addCleanup(env.stop)

    def test_missing_token_blocks_read_write_and_delete(self):
        for method in ('GET', 'POST', 'DELETE'):
            self.assertEqual(self.client.request(method, '/api/logs').status_code, 401)
        self.assertEqual(self.calls, 0)

    def test_wrong_token_blocks_collector_even_with_session(self):
        response = self.client.post('/api/realtime/ingest', headers={
            'X-API-Token': 'b' * 64, 'X-Local-Collector': '1', 'X-Realtime-Session': 'example'})
        self.assertEqual(response.status_code, 401)
        self.assertEqual(self.calls, 0)

    def test_valid_token_reaches_endpoint(self):
        for method in ('GET', 'POST', 'DELETE'):
            self.assertEqual(self.client.request(method, '/api/logs', headers={'X-API-Token': 'a' * 64}).status_code, 200)
        self.assertEqual(self.calls, 3)

    def test_unconfigured_fails_closed(self):
        with patch.dict('os.environ', {'LOG_ANALYZER_API_TOKEN': ''}):
            self.assertEqual(self.client.get('/api/logs').status_code, 503)
        self.assertEqual(self.calls, 0)
