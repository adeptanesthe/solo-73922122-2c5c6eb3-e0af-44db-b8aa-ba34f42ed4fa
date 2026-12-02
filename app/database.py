"""SQLite persistence layer.

The database is the single source of truth for balances, the signer roster,
the current nonce, proposals and signatures.  All schema setup lives here.
"""

from __future__ import annotations

import os
import sqlite3
from contextlib import contextmanager

SCHEMA = """
CREATE TABLE IF NOT EXISTS state (
    id          INTEGER PRIMARY KEY CHECK (id = 1),
    balance     INTEGER NOT NULL,
    nonce       INTEGER NOT NULL,
    threshold   INTEGER NOT NULL,
    updated_at  TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS signers (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    pubkey       TEXT NOT NULL UNIQUE,
    label        TEXT NOT NULL,
    installed_at TEXT NOT NULL DEFAULT (datetime('now')),
    removed_at   TEXT
);

CREATE TABLE IF NOT EXISTS proposals (
    id               INTEGER PRIMARY KEY AUTOINCREMENT,
    nonce            INTEGER NOT NULL,
    kind             TEXT NOT NULL CHECK (kind IN ('payment', 'rotation')),
    -- payment fields (NULL for rotations)
    payee            TEXT,
    amount           INTEGER,
    -- rotation fields (NULL for payments)
    old_pubkey       TEXT,
    new_pubkey       TEXT,
    status           TEXT NOT NULL DEFAULT 'open'
                     CHECK (status IN ('open', 'executed', 'invalidated',
                                       'rejected')),
    created_at       TEXT NOT NULL DEFAULT (datetime('now')),
    executed_at      TEXT,
    reject_reason    TEXT
);

CREATE INDEX IF NOT EXISTS idx_proposals_nonce_status
    ON proposals(nonce, status);

CREATE TABLE IF NOT EXISTS signatures (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    proposal_id  INTEGER NOT NULL REFERENCES proposals(id),
    pubkey       TEXT NOT NULL,
    signature    TEXT NOT NULL,
    signed_at    TEXT NOT NULL DEFAULT (datetime('now')),
    UNIQUE (proposal_id, pubkey)
);

CREATE TABLE IF NOT EXISTS ledger (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    nonce        INTEGER NOT NULL,
    proposal_id  INTEGER NOT NULL REFERENCES proposals(id),
    kind         TEXT NOT NULL,
    payee        TEXT,
    amount       INTEGER,
    balance_after INTEGER NOT NULL,
    note         TEXT,
    created_at   TEXT NOT NULL DEFAULT (datetime('now'))
);

CREATE TABLE IF NOT EXISTS roster_events (
    id           INTEGER PRIMARY KEY AUTOINCREMENT,
    nonce        INTEGER NOT NULL,
    proposal_id  INTEGER NOT NULL REFERENCES proposals(id),
    old_pubkey   TEXT NOT NULL,
    new_pubkey   TEXT NOT NULL,
    created_at   TEXT NOT NULL DEFAULT (datetime('now'))
);
"""


def db_path() -> str:
    return os.environ.get("MULTISIG_DB", "/workspace/data/multisig.db")


def connect(path: str | None = None) -> sqlite3.Connection:
    conn = sqlite3.connect(path or db_path())
    conn.row_factory = sqlite3.Row
    # WAL keeps readers and writers from blocking each other; foreign keys
    # are enforced on every connection.
    conn.execute("PRAGMA foreign_keys = ON")
    conn.execute("PRAGMA journal_mode = WAL")
    return conn


@contextmanager
def transaction(conn: sqlite3.Connection):
    try:
        yield conn
        conn.commit()
    except Exception:
        conn.rollback()
        raise


def init_db(conn: sqlite3.Connection) -> None:
    conn.executescript(SCHEMA)
    conn.commit()
