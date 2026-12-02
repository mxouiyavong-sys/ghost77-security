"""Agent Flight Recorder — SHA-256 hash-chained, Ed25519-signed tamper-evident action log. © 2026 M.X.

Each entry commits to the previous entry's hash; the exported receipt is signed over the head hash, so any
change to any byte of any entry (or reordering / deletion / insertion) breaks verification."""
from __future__ import annotations

import json
import threading
from datetime import datetime, timezone

from .common import Signer, canonical_json, sha256_hex, utc_now_iso, verify_sig, is_strict_hex

FORMAT = "ghost77.flight-recorder.receipt"
VERSION = 1
GENESIS = "0" * 64
FREE_TIER_RECEIPTS = 100
ENTRY_FIELDS = {"seq", "ts", "agent_id", "event", "tool", "input", "output", "input_sha256", "output_sha256",
                "meta", "prev_hash", "entry_hash", "sig"}


def _entry_digest(e: dict) -> str:
    body = {k: v for k, v in e.items() if k not in ("entry_hash", "sig")}
    return sha256_hex(canonical_json(body))


class FlightRecorder:
    def __init__(self, agent_id: str, signer: Signer | None = None, store_payloads: bool = True):
        self.agent_id = agent_id
        self.signer = signer or Signer()
        self.store_payloads = store_payloads
        self.entries: list[dict] = []
        self._lock = threading.Lock()

    @property
    def head(self) -> str:
        return self.entries[-1]["entry_hash"] if self.entries else GENESIS

    def record(self, event: str, tool: str | None = None, input=None, output=None, meta: dict | None = None,
               ts: str | None = None) -> dict:
        with self._lock:
            e = {
                "seq": len(self.entries),
                "ts": ts or utc_now_iso(),
                "agent_id": self.agent_id,
                "event": str(event),
                "tool": tool,
                "input_sha256": sha256_hex(canonical_json(input)),
                "output_sha256": sha256_hex(canonical_json(output)),
                "meta": meta or {},
                "prev_hash": self.head,
            }
            if self.store_payloads:
                e["input"], e["output"] = input, output
            e["entry_hash"] = _entry_digest(e)
            e["sig"] = self.signer.sign(bytes.fromhex(e["entry_hash"]))
            self.entries.append(e)
            return e

    def export_receipt(self) -> dict:
        r = {"format": FORMAT, "version": VERSION, "agent_id": self.agent_id,
             "public_key": self.signer.public_key_hex, "key_type": "ephemeral" if self.signer.ephemeral else "persistent",
             "count": len(self.entries), "head_hash": self.head,
             "exported_at": utc_now_iso(), "entries": list(self.entries)}
        r["receipt_sig"] = self.signer.sign(canonical_json({k: v for k, v in r.items() if k != "receipt_sig"}))
        return r

    def export_json(self) -> bytes:
        return canonical_json(self.export_receipt())


def verify_receipt(r: dict, expected_public_key: str | None = None) -> dict:
    errors: list[str] = []

    def fail(msg):
        errors.append(msg)
        return {"valid": False, "errors": errors, "checked_entries": len(r.get("entries", []) or [])}

    if not isinstance(r, dict) or r.get("format") != FORMAT or r.get("version") != VERSION:
        return fail("unknown receipt format")
    pk = r.get("public_key", "")
    if not is_strict_hex(pk, 64):
        return fail("bad public key encoding")
    if expected_public_key and pk != expected_public_key:
        return fail("public key does not match expected signer")
    body = {k: v for k, v in r.items() if k != "receipt_sig"}
    if not verify_sig(pk, canonical_json(body), r.get("receipt_sig", "")):
        return fail("receipt signature invalid")
    entries = r.get("entries")
    if not isinstance(entries, list) or r.get("count") != len(entries):
        return fail("entry count mismatch")
    prev = GENESIS
    for i, e in enumerate(entries):
        if not isinstance(e, dict) or set(e) - ENTRY_FIELDS:
            return fail(f"entry {i}: unexpected fields")
        if e.get("seq") != i:
            return fail(f"entry {i}: sequence gap or reorder")
        if e.get("agent_id") != r.get("agent_id"):
            return fail(f"entry {i}: agent id mismatch")
        if e.get("prev_hash") != prev:
            return fail(f"entry {i}: broken chain link")
        if "input" in e and sha256_hex(canonical_json(e["input"])) != e.get("input_sha256"):
            return fail(f"entry {i}: input payload altered")
        if "output" in e and sha256_hex(canonical_json(e["output"])) != e.get("output_sha256"):
            return fail(f"entry {i}: output payload altered")
        if _entry_digest(e) != e.get("entry_hash"):
            return fail(f"entry {i}: entry hash mismatch")
        if not verify_sig(pk, bytes.fromhex(e["entry_hash"]), e.get("sig", "")):
            return fail(f"entry {i}: signature invalid")
        try:
            datetime.strptime(e["ts"], "%Y-%m-%dT%H:%M:%S.%fZ").replace(tzinfo=timezone.utc)
        except Exception:
            return fail(f"entry {i}: bad timestamp")
        prev = e["entry_hash"]
    if prev != r.get("head_hash"):
        return fail("head hash mismatch (truncated log?)")
    return {"valid": True, "errors": [], "checked_entries": len(entries), "head_hash": prev, "public_key": pk}


def verify_receipt_bytes(raw: bytes, expected_public_key: str | None = None) -> dict:
    """Strict: the bytes must parse AND be the canonical encoding, so every single-byte change is rejected."""
    try:
        r = json.loads(raw.decode("utf-8"))
    except Exception:
        return {"valid": False, "errors": ["not valid UTF-8 JSON"], "checked_entries": 0}
    if canonical_json(r) != raw:
        return {"valid": False, "errors": ["non-canonical encoding (bytes altered)"], "checked_entries": 0}
    return verify_receipt(r, expected_public_key)


class QuotaStore:
    """Tiny monthly counter for the free tier (100 receipts/month per key)."""

    def __init__(self, limit: int = FREE_TIER_RECEIPTS):
        self.limit, self._c, self._lock = limit, {}, threading.Lock()

    def consume(self, key: str, n: int = 1) -> tuple[bool, int]:
        month = datetime.now(timezone.utc).strftime("%Y-%m")
        with self._lock:
            used = self._c.get((key, month), 0)
            if used + n > self.limit:
                return False, self.limit - used
            self._c[(key, month)] = used + n
            return True, self.limit - used - n
