from __future__ import annotations

import hashlib
import json
import sqlite3
from pathlib import Path

POSTGRES_DDL = """
CREATE TABLE IF NOT EXISTS graph_nodes (
    node_id TEXT PRIMARY KEY,
    kind TEXT NOT NULL,
    key TEXT NOT NULL UNIQUE,
    attrs_json TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS graph_edges (
    edge_id TEXT PRIMARY KEY,
    src_id TEXT NOT NULL,
    dst_id TEXT NOT NULL,
    relation TEXT NOT NULL,
    UNIQUE(src_id, dst_id, relation)
);
"""


class SovereignGraphStore:
    """SQLite-backed dual-graph store (asset surface + verification hypotheses) with Postgres-compatible DDL."""

    def __init__(self, db_path: str | Path = ":memory:"):
        self.db_path = str(db_path)
        self.conn = sqlite3.connect(self.db_path)
        self.conn.executescript(POSTGRES_DDL)
        self.conn.commit()

    def upsert_node(self, kind: str, key: str, attrs: dict | None = None) -> str:
        node_id = hashlib.sha256(f"{kind}:{key}".encode("utf-8")).hexdigest()[:16]
        payload = json.dumps(attrs or {}, sort_keys=True)
        self.conn.execute(
            """
            INSERT INTO graph_nodes (node_id, kind, key, attrs_json)
            VALUES (?, ?, ?, ?)
            ON CONFLICT(node_id) DO UPDATE SET attrs_json = excluded.attrs_json
            """,
            (node_id, kind, key, payload),
        )
        self.conn.commit()
        return node_id

    def link(self, src_id: str, relation: str, dst_id: str) -> str:
        edge_id = hashlib.sha256(f"{src_id}:{relation}:{dst_id}".encode("utf-8")).hexdigest()[:16]
        self.conn.execute(
            """
            INSERT OR IGNORE INTO graph_edges (edge_id, src_id, dst_id, relation)
            VALUES (?, ?, ?, ?)
            """,
            (edge_id, src_id, dst_id, relation),
        )
        self.conn.commit()
        return edge_id

    def count_nodes(self, kind: str | None = None) -> int:
        if kind:
            cur = self.conn.execute("SELECT COUNT(*) FROM graph_nodes WHERE kind = ?", (kind,))
        else:
            cur = self.conn.execute("SELECT COUNT(*) FROM graph_nodes")
        return int(cur.fetchone()[0])

    def close(self) -> None:
        self.conn.close()
