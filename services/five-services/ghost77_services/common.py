"""Shared primitives: canonical JSON, SHA-256, Keccak-256, Ed25519, minimal ABI codec, JSON-RPC.
© 2026 M.X."""
from __future__ import annotations

import hashlib
import json
import os
import re
import time
import urllib.request
from datetime import datetime, timezone

from Crypto.Hash import keccak as _keccak
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey
from cryptography.exceptions import InvalidSignature

HEX_RE = re.compile(r"^[0-9a-f]*$")
ADDR_RE = re.compile(r"^0x[0-9a-fA-F]{40}$")
UINT256_MAX = 2**256 - 1


# ---------------------------------------------------------------- encoding / hashing
def canonical_json(obj) -> bytes:
    """Deterministic JSON: sorted keys, no whitespace, UTF-8."""
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def sha256_hex(data: bytes | str) -> str:
    if isinstance(data, str):
        data = data.encode("utf-8")
    return hashlib.sha256(data).hexdigest()


def keccak256(data: bytes) -> bytes:
    h = _keccak.new(digest_bits=256)
    h.update(data)
    return h.digest()


def selector(signature: str) -> str:
    return "0x" + keccak256(signature.encode()).hex()[:8]


def utc_now_iso() -> str:
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%fZ")


def is_strict_hex(s, length=None) -> bool:
    return isinstance(s, str) and bool(HEX_RE.match(s)) and (length is None or len(s) == length)


# ---------------------------------------------------------------- Ed25519
class Signer:
    """Ed25519 signer. Key comes from a 32-byte hex seed (env GHOST77_SIGNING_KEY_HEX) or is ephemeral.
    The private key is never serialised by this class except via `seed_hex()` for local key files."""

    def __init__(self, seed_hex: str | None = None):
        if seed_hex:
            self._sk = Ed25519PrivateKey.from_private_bytes(bytes.fromhex(seed_hex))
            self.ephemeral = False
        else:
            self._sk = Ed25519PrivateKey.generate()
            self.ephemeral = True

    @classmethod
    def from_env(cls, var="GHOST77_SIGNING_KEY_HEX") -> "Signer":
        return cls(os.environ.get(var) or None)

    @classmethod
    def from_file(cls, path: str) -> "Signer":
        if os.path.exists(path):
            with open(path) as f:
                return cls(f.read().strip())
        s = cls()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write(s.seed_hex())
        s.ephemeral = False
        return s

    def seed_hex(self) -> str:
        return self._sk.private_bytes(serialization.Encoding.Raw, serialization.PrivateFormat.Raw,
                                      serialization.NoEncryption()).hex()

    @property
    def public_key_hex(self) -> str:
        return self._sk.public_key().public_bytes(serialization.Encoding.Raw, serialization.PublicFormat.Raw).hex()

    def sign(self, msg: bytes) -> str:
        return self._sk.sign(msg).hex()

    def sign_document(self, doc: dict) -> dict:
        """Return doc + `signature` block over canonical JSON of doc (without signature)."""
        body = {k: v for k, v in doc.items() if k != "signature"}
        digest = sha256_hex(canonical_json(body))
        return {**body, "signature": {"alg": "Ed25519", "public_key": self.public_key_hex,
                                      "sha256": digest, "sig": self.sign(bytes.fromhex(digest)),
                                      "key_type": "ephemeral" if self.ephemeral else "persistent"}}


def verify_sig(public_key_hex: str, msg: bytes, sig_hex: str) -> bool:
    if not (is_strict_hex(public_key_hex, 64) and is_strict_hex(sig_hex, 128)):
        return False
    try:
        Ed25519PublicKey.from_public_bytes(bytes.fromhex(public_key_hex)).verify(bytes.fromhex(sig_hex), msg)
        return True
    except (InvalidSignature, ValueError):
        return False


def verify_document(doc: dict, expected_public_key: str | None = None) -> bool:
    s = doc.get("signature") or {}
    body = {k: v for k, v in doc.items() if k != "signature"}
    digest = sha256_hex(canonical_json(body))
    if s.get("sha256") != digest:
        return False
    if expected_public_key and s.get("public_key") != expected_public_key:
        return False
    return verify_sig(s.get("public_key", ""), bytes.fromhex(digest), s.get("sig", ""))


# ---------------------------------------------------------------- minimal ABI codec
def _addr_word(a: str) -> bytes:
    if not ADDR_RE.match(a or ""):
        raise ValueError(f"bad address: {a!r}")
    return bytes(12) + bytes.fromhex(a[2:])


def _uint_word(v: int, bits=256) -> bytes:
    v = int(v)
    if v < 0 or v >= 2**bits:
        raise ValueError(f"uint{bits} out of range: {v}")
    return v.to_bytes(32, "big")


def _b32_word(v: str) -> bytes:
    h = v[2:] if v.startswith("0x") else v
    if len(h) != 64:
        raise ValueError(f"bad bytes32: {v!r}")
    return bytes.fromhex(h)


def encode_static(t: str, v) -> bytes:
    if t == "address":
        return _addr_word(v)
    if t == "bool":
        return _uint_word(1 if v else 0)
    if t == "bytes32":
        return _b32_word(v)
    if t.startswith("uint"):
        return _uint_word(v, int(t[4:] or 256))
    raise ValueError(f"unsupported type {t}")


def abi_encode(types: list[str], values: list) -> bytes:
    """Supports static types above plus dynamic `address[]` / `bytes32[]` / `uint256[]`."""
    heads, tails = [], b""
    head_len = 32 * len(types)
    for t, v in zip(types, values):
        if t.endswith("[]"):
            inner = t[:-2]
            heads.append(None)
            tails_off = head_len + len(tails)
            heads[-1] = _uint_word(tails_off)
            tails += _uint_word(len(v)) + b"".join(encode_static(inner, x) for x in v)
        else:
            heads.append(encode_static(t, v))
    return b"".join(heads) + tails


def encode_call(signature: str, types: list[str], values: list) -> str:
    return selector(signature) + abi_encode(types, values).hex()


def decode_word(t: str, w: bytes):
    if t == "address":
        return to_checksum("0x" + w[12:].hex())
    if t == "bool":
        return int.from_bytes(w, "big") != 0
    if t == "bytes32":
        return "0x" + w.hex()
    if t.startswith("uint"):
        return int.from_bytes(w, "big")
    raise ValueError(t)


def abi_decode(types: list[str], data: bytes) -> list:
    out = []
    for i, t in enumerate(types):
        w = data[32 * i: 32 * i + 32]
        if t.endswith("[]"):
            off = int.from_bytes(w, "big")
            n = int.from_bytes(data[off: off + 32], "big")
            out.append([decode_word(t[:-2], data[off + 32 + 32 * k: off + 64 + 32 * k]) for k in range(n)])
        else:
            out.append(decode_word(t, w))
    return out


def to_checksum(addr: str) -> str:
    a = addr.lower().replace("0x", "")
    h = keccak256(a.encode()).hex()
    return "0x" + "".join(c.upper() if c.isalpha() and int(h[i], 16) >= 8 else c for i, c in enumerate(a))


# ---------------------------------------------------------------- JSON-RPC (read-only, fixed public endpoints)
RPC_URLS = {
    "base-sepolia": "https://sepolia.base.org",
    "base": "https://mainnet.base.org",
    "ethereum": "https://ethereum-rpc.publicnode.com",
}
CHAIN_IDS = {"base-sepolia": 84532, "base": 8453, "ethereum": 1}
READ_METHODS = {"eth_call", "eth_getCode", "eth_getStorageAt", "eth_chainId", "eth_blockNumber"}


class RPCError(Exception):
    pass


def rpc(network: str, method: str, params: list, timeout=12, retries=2):
    if method not in READ_METHODS:
        raise RPCError(f"method {method} not allowed (read-only client)")
    url = RPC_URLS[network]
    payload = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params}).encode()
    last = None
    for attempt in range(retries + 1):
        try:
            req = urllib.request.Request(url, data=payload, headers={"Content-Type": "application/json",
                                                                     "User-Agent": "ghost77-services/0.1"})
            with urllib.request.urlopen(req, timeout=timeout) as r:
                resp = json.loads(r.read())
            if "error" in resp:
                raise RPCError(str(resp["error"]))
            return resp["result"]
        except RPCError:
            raise
        except Exception as e:  # network / 429
            last = e
            time.sleep(0.6 * (attempt + 1))
    raise RPCError(f"rpc unavailable: {last}")


def eth_call(network: str, to: str, data: str):
    return rpc(network, "eth_call", [{"to": to, "data": data}, "latest"])
