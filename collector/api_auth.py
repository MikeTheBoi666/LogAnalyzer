"""Load the local API token without putting it into command-line arguments."""
import os
import re
from pathlib import Path


def api_token():
    value = os.environ.get('LOG_ANALYZER_API_TOKEN')
    if value is None:
        path = Path(__file__).resolve().parents[1] / '.env'
        if path.is_file():
            for line in path.read_text(encoding='utf-8-sig').splitlines():
                key, sep, candidate = line.partition('=')
                if sep and key.strip() == 'LOG_ANALYZER_API_TOKEN':
                    value = candidate.strip()
    if not value or not re.fullmatch(r'[0-9a-f]{64}', value):
        raise RuntimeError('Configura LOG_ANALYZER_API_TOKEN in .env (64 caratteri esadecimali).')
    return value


def authenticated_headers(headers=None):
    return {**(headers or {}), 'X-API-Token': api_token()}
