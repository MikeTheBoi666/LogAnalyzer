"""Private, temporary connection log. The manager serializes access with its lock."""
import json
import sqlite3

PAGE_SIZE = 50


class SessionEvents:
    def __init__(self):
        # A blank filename creates a private database backed by temporary storage.
        # SQLite removes it on close. No PostgreSQL write occurs during capture.
        self.db = sqlite3.connect('', check_same_thread=False, isolation_level=None)
        self.db.execute('CREATE TABLE events (seq INTEGER PRIMARY KEY, payload TEXT NOT NULL)')
        self.count = 0

    def close(self):
        self.db.close()

    def append(self, session_id, event):
        seq = self.count + 1
        row = dict(event, id=f'rt-{session_id}-{seq}', sequence=seq)
        row['connection_state'] = row.get('connection_state') or row.get('conn_state')
        self.db.execute('INSERT INTO events VALUES (?, ?)', (seq, json.dumps(row, separators=(',', ':'))))
        self.count = seq
        return row

    def read(self, first, last):
        # Primary-key range, even when requesting the oldest page of a long session.
        cursor = self.db.execute(
            'SELECT payload FROM events WHERE seq BETWEEN ? AND ? ORDER BY seq DESC',
            (first, last))
        return [json.loads(payload) for payload, in cursor]

    def page(self, number, until):
        # Freeze the upper bound when moving back through history.
        until = min(until or self.count, self.count)
        number = max(1, min(number, (until + PAGE_SIZE - 1) // PAGE_SIZE))
        last = until - (number - 1) * PAGE_SIZE
        rows = self.read(max(1, last - PAGE_SIZE + 1), last)
        return dict(number=number, size=PAGE_SIZE, until=until, total=self.count, rows=rows)
