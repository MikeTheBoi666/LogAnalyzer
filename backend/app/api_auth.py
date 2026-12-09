"""Private single-administrator token for the loopback API."""
import hmac
import os
import re

from starlette.responses import JSONResponse


class ApiTokenMiddleware:
    def __init__(self, app):
        self.app = app

    async def __call__(self, scope, receive, send):
        path = scope.get('path', '')
        if scope['type'] == 'http' and (path == '/api' or path.startswith('/api/')):
            token = os.environ.get('LOG_ANALYZER_API_TOKEN', '')
            if not re.fullmatch(r'[0-9a-f]{64}', token):
                response = JSONResponse({'detail': 'Token API non configurato correttamente.'}, status_code=503)
                await response(scope, receive, send)
                return
            supplied = [value for name, value in scope['headers'] if name == b'x-api-token']
            if len(supplied) != 1 or not hmac.compare_digest(supplied[0], token.encode('ascii')):
                response = JSONResponse({'detail': 'Token API mancante o non valido.'}, status_code=401)
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)
