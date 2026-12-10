"""SQLite persistence. Atomic, single-use review decisions; metadata-only audit."""
import sqlite3
import json
import time
import secrets
import hashlib
from pathlib import Path

def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()

class Store:
    def __init__(self, path: str):
        self.path = path
        with self.connect() as db:
            db.executescript("""
            CREATE TABLE IF NOT EXISTS audit (id INTEGER PRIMARY KEY, run TEXT NOT NULL, stage TEXT NOT NULL, decision TEXT NOT NULL, reason TEXT NOT NULL, at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS approvals (id TEXT PRIMARY KEY, run TEXT NOT NULL, token_hash TEXT NOT NULL, request TEXT NOT NULL, proposal TEXT NOT NULL, expires REAL NOT NULL, state TEXT NOT NULL);
            """)
    def connect(self):
        db = sqlite3.connect(self.path, timeout=10)
        db.row_factory = sqlite3.Row
        return db
    def log(self, run, stage, decision, reason):
        with self.connect() as db:
            db.execute("INSERT INTO audit(run,stage,decision,reason,at) VALUES(?,?,?,?,?)", (run,stage,decision,reason,time.time()))
    def trace(self, run):
        with self.connect() as db:
            return [dict(row) for row in db.execute("SELECT stage,decision,reason,at FROM audit WHERE run=? ORDER BY id",(run,))]
    def issue(self, run, request, proposal):
        id, token = secrets.token_urlsafe(24), secrets.token_urlsafe(32)
        # Only task scope is persisted; never store raw prompts or documents.
        with self.connect() as db:
            db.execute("INSERT INTO approvals VALUES(?,?,?,?,?,?,?)", (id,run,digest(token),json.dumps(request),json.dumps(proposal),time.time()+300,"pending"))
        return {"id":id,"token":token,"expires_in":300}
    def consume(self, id, token, approve):
        with self.connect() as db:
            db.execute("BEGIN IMMEDIATE")
            row = db.execute("SELECT * FROM approvals WHERE id=? AND token_hash=? AND state='pending' AND expires>?",(id,digest(token),time.time())).fetchone()
            if row is None:
                return None
            db.execute("UPDATE approvals SET state=? WHERE id=?",("approved" if approve else "denied",id))
            return dict(row)
