"""Agent-to-Agent Escrow API — SDK over the Shadow Verification v2 contracts on BASE SEPOLIA TESTNET.
Not live on mainnet. Builds UNSIGNED calldata only; this module never holds keys or sends transactions.
© 2026 M.X."""
from __future__ import annotations

import os
from decimal import Decimal, ROUND_HALF_UP

from .common import (ADDR_RE, CHAIN_IDS, abi_decode, canonical_json, encode_call, eth_call, keccak256, rpc,
                     selector, to_checksum)

NETWORK = "base-sepolia"
NETWORK_LABEL = "Base Sepolia Testnet (chain 84532) — pre-mainnet, not live on Base mainnet"
CHAIN_ID = CHAIN_IDS[NETWORK]
JOB_ESCROW = "0x4dbaAEF24E015ec06a437912d1d90145837E9fFC"
VERIFIER_BOND = "0xDB7f0A02F3EC8C1E8dc5f0701c0808996BFa0F06"
EXPLORER = "https://sepolia.basescan.org/address/"
STATUS = {0: "None", 1: "Open", 2: "Finalized"}
USDC_DECIMALS = 6

SIG = {
    "createJob": "createJob(bytes32,address[],uint256,uint64,uint64,bytes32)",
    "commitResult": "commitResult(uint256,bytes32)",
    "revealResult": "revealResult(uint256,bytes32,bytes32)",
    "finalizeJob": "finalizeJob(uint256)",
    "getJob": "getJob(uint256)",
    "commitHashFor": "commitHashFor(uint256,address,bytes32,bytes32)",
    "canaryCommitmentFor": "canaryCommitmentFor(bytes32,bytes32)",
}
MIN_COMMITTEE, MAX_COMMITTEE = 3, 9
MIN_WINDOW, MAX_WINDOW = 5 * 60, 12 * 3600

# ---------------------------------------------------------------- fees (off-chain GhOsT77 settlement fee)
FEE_TIERS = [  # (job value lower bound USD, fee %)
    (Decimal("10000"), Decimal("1.0")),
    (Decimal("1000"), Decimal("1.5")),
    (Decimal("0"), Decimal("2.0")),
]


def fee_quote(job_value_usdc, network: str = NETWORK) -> dict:
    v = Decimal(str(job_value_usdc))
    if v <= 0:
        raise ValueError("job value must be positive")
    pct = next(p for lb, p in FEE_TIERS if v >= lb)
    fee = (v * pct / 100).quantize(Decimal("0.000001"), rounding=ROUND_HALF_UP)
    testnet = network != "base"
    return {"job_value_usdc": str(v), "fee_pct": str(pct), "settlement_fee_usdc": "0" if testnet else str(fee),
            "list_fee_usdc": str(fee), "seller_receives_usdc": str(v - (0 if testnet else fee)),
            "charged": not testnet, "network": NETWORK_LABEL if testnet else "base",
            "note": "Testnet is free during pre-mainnet; mainnet quotes are indicative only until launch."
            if testnet else "Indicative quote."}


# ---------------------------------------------------------------- hashing helpers (match the contracts)
def spec_hash(spec: dict) -> str:
    """Canonical job-spec hash: keccak256 of canonical JSON (sorted keys, compact, UTF-8)."""
    return "0x" + keccak256(canonical_json(spec)).hex()


def _b32(h: str) -> bytes:
    h = h[2:] if h.startswith("0x") else h
    if len(h) != 64:
        raise ValueError("bytes32 expected")
    return bytes.fromhex(h)


def commit_hash(job_id: int, node: str, result_hash: str, salt: str, chain_id: int = CHAIN_ID,
                escrow: str = JOB_ESCROW) -> str:
    """keccak256(abi.encodePacked(chainid, escrow, jobId, node, resultHash, salt)) — same as JobEscrow._commitHash."""
    if not ADDR_RE.match(node):
        raise ValueError("bad node address")
    packed = (chain_id.to_bytes(32, "big") + bytes.fromhex(escrow[2:]) + int(job_id).to_bytes(32, "big")
              + bytes.fromhex(node[2:]) + _b32(result_hash) + _b32(salt))
    return "0x" + keccak256(packed).hex()


def canary_commitment(expected_hash: str, canary_salt: str, chain_id: int = CHAIN_ID, escrow: str = JOB_ESCROW) -> str:
    packed = chain_id.to_bytes(32, "big") + bytes.fromhex(escrow[2:]) + _b32(expected_hash) + _b32(canary_salt)
    return "0x" + keccak256(packed).hex()


def random_b32() -> str:
    return "0x" + os.urandom(32).hex()


# ---------------------------------------------------------------- unsigned calldata
def _tx(to, data, note):
    return {"network": NETWORK_LABEL, "chainId": CHAIN_ID, "to": to, "value": "0x0", "data": data,
            "unsigned": True, "note": note}


def build_create_job(spec: dict | None, committee: list[str], fee_amount: int, commit_deadline: int,
                     reveal_deadline: int, canary_commitment_hex: str | None = None, now: int | None = None,
                     spec_hash_hex: str | None = None) -> dict:
    sh = spec_hash_hex or spec_hash(spec or {})
    if not (MIN_COMMITTEE <= len(committee) <= MAX_COMMITTEE):
        raise ValueError(f"committee must be {MIN_COMMITTEE}-{MAX_COMMITTEE} nodes")
    if len({c.lower() for c in committee}) != len(committee):
        raise ValueError("duplicate committee member")
    if now is not None:
        if not (now + MIN_WINDOW <= commit_deadline <= now + MAX_WINDOW):
            raise ValueError("commit window must be 5 min - 12 h from now")
        if not (commit_deadline + MIN_WINDOW <= reveal_deadline <= commit_deadline + MAX_WINDOW):
            raise ValueError("reveal window must be 5 min - 12 h after commit deadline")
    cc = canary_commitment_hex or random_b32()  # random blinding hash for normal jobs
    data = encode_call(SIG["createJob"], ["bytes32", "address[]", "uint256", "uint64", "uint64", "bytes32"],
                       [sh, committee, int(fee_amount), int(commit_deadline), int(reveal_deadline), cc])
    t = _tx(JOB_ESCROW, data, "Only the escrow's jobCoordinator may send createJob; it must first approve the "
                              "payment token for feeAmount. Sign with your own wallet.")
    t.update({"specHash": sh, "canaryCommitment": cc})
    return t


def build_commit(job_id: int, node: str, result_hash: str, salt: str | None = None) -> dict:
    salt = salt or random_b32()
    ch = commit_hash(job_id, node, result_hash, salt)
    t = _tx(JOB_ESCROW, encode_call(SIG["commitResult"], ["uint256", "bytes32"], [job_id, ch]),
            "Send from the committee node address. KEEP THE SALT PRIVATE until reveal.")
    t.update({"commitHash": ch, "salt": salt, "resultHash": result_hash})
    return t


def build_reveal(job_id: int, result_hash: str, salt: str) -> dict:
    return _tx(JOB_ESCROW, encode_call(SIG["revealResult"], ["uint256", "bytes32", "bytes32"], [job_id, result_hash, salt]),
               "Send from the same node after the commit deadline and before the reveal deadline.")


# ---------------------------------------------------------------- live reads (Base Sepolia RPC)
def _call(to, sig, types=(), values=(), out=("uint256",)):
    data = encode_call(sig, list(types), list(values)) if types else selector(sig)
    res = eth_call(NETWORK, to, data)
    return abi_decode(list(out), bytes.fromhex(res[2:]))


def contract_info() -> dict:
    chain = int(rpc(NETWORK, "eth_chainId", []), 16)
    next_id = _call(JOB_ESCROW, "nextJobId()")[0]
    return {
        "network": NETWORK_LABEL, "chainId": chain,
        "JobEscrow": {"address": JOB_ESCROW, "explorer": EXPLORER + JOB_ESCROW,
                      "nextJobId": next_id, "jobsCreated": next_id - 1,
                      "PAYMENT_TOKEN": _call(JOB_ESCROW, "PAYMENT_TOKEN()", out=("address",))[0],
                      "BOND": _call(JOB_ESCROW, "BOND()", out=("address",))[0],
                      "MIN_FEE": _call(JOB_ESCROW, "MIN_FEE()")[0],
                      "FINALIZE_DELAY": _call(JOB_ESCROW, "FINALIZE_DELAY()")[0],
                      "owner": _call(JOB_ESCROW, "owner()", out=("address",))[0],
                      "jobCoordinator": _call(JOB_ESCROW, "jobCoordinator()", out=("address",))[0]},
        "VerifierBond": {"address": VERIFIER_BOND, "explorer": EXPLORER + VERIFIER_BOND,
                         "MIN_BOND": _call(VERIFIER_BOND, "MIN_BOND()")[0],
                         "UNBOND_COOLDOWN": _call(VERIFIER_BOND, "UNBOND_COOLDOWN()")[0],
                         "TOKEN": _call(VERIFIER_BOND, "TOKEN()", out=("address",))[0]},
    }


def get_job(job_id: int) -> dict:
    data = encode_call(SIG["getJob"], ["uint256"], [job_id])
    res = eth_call(NETWORK, JOB_ESCROW, data)
    client, status, fee, sh, cd, rd, committee = abi_decode(
        ["address", "uint256", "uint256", "bytes32", "uint64", "uint64", "address[]"], bytes.fromhex(res[2:]))
    return {"network": NETWORK_LABEL, "jobId": job_id, "client": client, "status": STATUS.get(status, status),
            "fee": fee, "specHash": sh, "commitDeadline": cd, "revealDeadline": rd, "committee": committee}


def verifier_status(node: str) -> dict:
    if not ADDR_RE.match(node):
        raise ValueError("bad address")
    node = to_checksum(node)
    amt, avail = _call(VERIFIER_BOND, "unbonding(address)", ["address"], [node], ("uint256", "uint64"))
    return {"network": NETWORK_LABEL, "node": node,
            "bonded": _call(VERIFIER_BOND, "bonded(address)", ["address"], [node])[0],
            "openJobs": _call(VERIFIER_BOND, "openJobs(address)", ["address"], [node])[0],
            "isEligible": _call(VERIFIER_BOND, "isEligible(address)", ["address"], [node], ("bool",))[0],
            "unbonding": {"amount": amt, "availableAt": avail}}


def onchain_commit_hash(job_id, node, result_hash, salt) -> str:
    return _call(JOB_ESCROW, SIG["commitHashFor"], ["uint256", "address", "bytes32", "bytes32"],
                 [job_id, node, result_hash, salt], ("bytes32",))[0]


def onchain_canary_commitment(expected_hash, salt) -> str:
    return _call(JOB_ESCROW, SIG["canaryCommitmentFor"], ["bytes32", "bytes32"], [expected_hash, salt], ("bytes32",))[0]
