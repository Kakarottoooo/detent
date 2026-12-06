"""SQLite acceptance log. Sequence order is parent-first and preserves fork arrival order."""

from hashlib import sha256
import logging
from pathlib import Path
import sqlite3

from ..chain import Block
from . import wire


LOG = logging.getLogger(__name__)


class BlockStore:
    def __init__(self, directory, genesis_id):
        self.db = sqlite3.connect(Path(directory) / "blocks.sqlite3", check_same_thread=False)
        try:
            self.db.execute("PRAGMA journal_mode = WAL")
            self.db.execute("PRAGMA synchronous = FULL")
            with self.db:
                self.db.execute("CREATE TABLE IF NOT EXISTS genesis (slot INTEGER PRIMARY KEY, id BLOB NOT NULL)")
                self.db.execute("""
                    CREATE TABLE IF NOT EXISTS blocks (
                        seq INTEGER PRIMARY KEY AUTOINCREMENT,
                        id BLOB NOT NULL UNIQUE, height INTEGER NOT NULL, parent BLOB NOT NULL,
                        payload BLOB NOT NULL, checksum BLOB NOT NULL
                    )
                """)
                self.db.execute("""
                    CREATE TABLE IF NOT EXISTS exits (slot INTEGER PRIMARY KEY, payload BLOB NOT NULL)
                """)
                self.db.execute("INSERT OR IGNORE INTO genesis VALUES (1, ?)", (genesis_id,))
                if self.db.execute("SELECT id FROM genesis WHERE slot = 1").fetchone() != (genesis_id,):
                    raise ValueError("block store belongs to a different genesis")
        except BaseException:
            self.db.close()
            raise

    def __enter__(self):
        return self

    def __exit__(self, *_):
        self.db.close()

    def flush(self):
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")

    def append(self, identifier, block, payload, *, exits=None):
        with self.db:
            # A validated re-download can replace a damaged row skipped during replay.
            self.db.execute(
                "INSERT OR REPLACE INTO blocks (id, height, parent, payload, checksum) VALUES (?, ?, ?, ?, ?)",
                (identifier, block.header.height, block.header.prev_id, payload, sha256(payload).digest()),
            )
            if exits is not None:
                self._write_exits(exits)

    def _write_exits(self, exits):
        self.db.execute("INSERT OR REPLACE INTO exits VALUES (1, ?)", (wire.dumps(exits),))

    def save_exits(self, exits):
        with self.db:
            self._write_exits(exits)

    def load_exits(self):
        row = self.db.execute("SELECT payload FROM exits WHERE slot = 1").fetchone()
        return wire.loads(row[0]) if row is not None else None

    def replay(self, node):
        cursor = self.db.execute("SELECT seq, id, height, parent, payload, checksum FROM blocks ORDER BY seq")
        for seq, identifier, height, parent, payload, checksum in cursor:
            try:
                if type(payload) is not bytes or sha256(payload).digest() != checksum:
                    raise ValueError("block record checksum mismatch")
                block = wire.loads(payload)
                if (type(block) is not Block or block.identifier != identifier
                        or block.header.height != height or block.header.prev_id != parent):
                    raise ValueError("block record metadata mismatch")
                node.add_block(block)
            except (ValueError, KeyError, TypeError, OverflowError) as exc:
                LOG.warning("Skipping block record %s at height %s: %s", seq, height, exc)
        return node
