"""Pre-Sign Wallet & Contract Guard — decode an EVM transaction or EIP-712 signature request BEFORE signing and
return an APPROVE / CAUTION / DANGER report (Base + Ethereum). Read-only; never signs or sends. © 2026 M.X."""
from __future__ import annotations

import json
import time
import urllib.request

from .common import ADDR_RE, UINT256_MAX, RPCError, Signer, abi_decode, rpc, selector, to_checksum, utc_now_iso

EIP1967_IMPL = "0x360894a13ba1a3210667c828492db98dca3e2076cc3735a920a3ca505d382bbc"
EIP1967_ADMIN = "0xb53127684a568b3173ae13b9f8a6016e243e63b6e8ee1178d6a717850b5d6103"
EIP1967_BEACON = "0xa3f0ad74e5423aebfd80d3ef4346578335a9a72aeaee59ff6cb3582b35133d50"
ZOS_IMPL = "0x7050c9e0f4ca769c69bd3a8ef740bc37934f8e2c036e5a723fd8ee048ed3f8c3"  # legacy ZeppelinOS (e.g. USDC FiatTokenProxy)
UINT160_MAX, UINT48_MAX = 2**160 - 1, 2**48 - 1
PERMIT2 = "0x000000000022D473030F116dDEE9F6B43aC78BA3"
BLOCKSCOUT = {"base": "https://base.blockscout.com", "ethereum": "https://eth.blockscout.com"}

# Well-known spenders/routers (lower-case). Recognised != endorsed; they still get CAUTION on unlimited approvals.
KNOWN_SPENDERS = {
    PERMIT2.lower(): "Uniswap Permit2",
    "0x6ff5693b99212da76ad316178a184ab56d299b43": "Uniswap Universal Router (Base)",
    "0x66a9893cc07d91d95644aedd05d03f95e1dba8af": "Uniswap Universal Router (Ethereum)",
    "0x111111125421ca6dc452d289314280a0f8842a65": "1inch Aggregation Router v6",
    "0xdef1c0ded9bec7f1a1670819833240f027b25eff": "0x Exchange Proxy",
    "0xcf77a3ba9a5ca399b7c97c74d54e5b1beb874e43": "Aerodrome Router (Base)",
    "0x1e0049783f008a0085193e00003d00cd54003c71": "OpenSea Conduit",
}
KNOWN_TOKENS = {
    "0x833589fcd6edb6e08f4c7c32d4f71b54bda02913": "USDC (Base)",
    "0xa0b86991c6218b36c1d19d4a2e9eb0ce3606eb48": "USDC (Ethereum)",
    "0xdac17f958d2ee523a2206206994597c13d831ec7": "USDT (Ethereum)",
    "0x4200000000000000000000000000000000000006": "WETH (Base)",
    "0xc02aaa39b223fe8d0a0e5c4f27ead9083c756cc2": "WETH (Ethereum)",
}

FN = {  # name -> (signature, arg types)
    "approve": ("approve(address,uint256)", ["address", "uint256"]),
    "increaseAllowance": ("increaseAllowance(address,uint256)", ["address", "uint256"]),
    "setApprovalForAll": ("setApprovalForAll(address,bool)", ["address", "bool"]),
    "transfer": ("transfer(address,uint256)", ["address", "uint256"]),
    "transferFrom": ("transferFrom(address,address,uint256)", ["address", "address", "uint256"]),
    "permit2_approve": ("approve(address,address,uint160,uint48)", ["address", "address", "uint160", "uint48"]),
    "permit2_permit": ("permit(address,((address,uint160,uint48,uint48),address,uint256),bytes)",
                       ["address", "address", "uint160", "uint48", "uint48", "address", "uint256"]),
    "permit2_permit_batch": ("permit(address,((address,uint160,uint48,uint48)[],address,uint256),bytes)", ["address"]),
    "erc2612_permit": ("permit(address,address,uint256,uint256,uint8,bytes32,bytes32)",
                       ["address", "address", "uint256", "uint256", "uint8", "bytes32", "bytes32"]),
    "transferOwnership": ("transferOwnership(address)", ["address"]),
    "upgradeTo": ("upgradeTo(address)", ["address"]),
    "upgradeToAndCall": ("upgradeToAndCall(address,bytes)", ["address"]),
    "multicall": ("multicall(bytes[])", []),
    "multicall_deadline": ("multicall(uint256,bytes[])", ["uint256"]),
    "safeTransferFrom": ("safeTransferFrom(address,address,uint256)", ["address", "address", "uint256"]),
    "safeTransferFrom_data": ("safeTransferFrom(address,address,uint256,bytes)", ["address", "address", "uint256"]),
    "decreaseAllowance": ("decreaseAllowance(address,uint256)", ["address", "uint256"]),
    "safe_execTransaction": ("execTransaction(address,uint256,bytes,uint8,uint256,uint256,uint256,address,address,bytes)",
                             ["address", "uint256"]),
}
BY_SELECTOR = {selector(sig): (name, types) for name, (sig, types) in FN.items()}
RANK = {"APPROVE": 0, "CAUTION": 1, "DANGER": 2}


def decode_calldata(data: str) -> dict:
    data = (data or "0x").lower()
    if data in ("0x", ""):
        return {"function": None, "selector": None, "args": []}
    sel, body = data[:10], bytes.fromhex(data[10:])
    if sel not in BY_SELECTOR:
        return {"function": "unknown", "selector": sel, "args": []}
    name, types = BY_SELECTOR[sel]
    if len(body) < 32 * len(types):
        return {"function": name, "selector": sel, "args": [], "malformed": True}
    return {"function": name, "selector": sel, "args": abi_decode(types, body)}


# ---------------------------------------------------------------- on-chain lookups (optional, read-only)
def _code(network, addr):
    return rpc(network, "eth_getCode", [addr, "latest"])


def _slot_addr(network, addr, slot):
    v = rpc(network, "eth_getStorageAt", [addr, slot, "latest"])
    a = "0x" + v[-40:]
    return None if int(a, 16) == 0 else to_checksum(a)


def _verified(network, addr):
    try:
        req = urllib.request.Request(f"{BLOCKSCOUT[network]}/api/v2/addresses/{addr}",
                                     headers={"User-Agent": "ghost77-wallet-guard/0.1", "Accept": "application/json"})
        with urllib.request.urlopen(req, timeout=8) as r:
            d = json.loads(r.read())
        return d.get("is_verified"), d.get("name")
    except Exception:
        return None, None


def inspect_address(network: str, addr: str) -> dict:
    out = {"address": to_checksum(addr)}
    try:
        code = _code(network, addr)
        out["is_contract"] = code not in ("0x", "0x0", None)
        if out["is_contract"]:
            impl = _slot_addr(network, addr, EIP1967_IMPL)
            beacon = _slot_addr(network, addr, EIP1967_BEACON)
            admin = _slot_addr(network, addr, EIP1967_ADMIN)
            legacy = None if (impl or beacon) else _slot_addr(network, addr, ZOS_IMPL)
            # EIP-7702 delegated EOA: code = 0xef0100 || address
            out["eip7702_delegation"] = code.lower().startswith("0xef0100")
            out["proxy"] = {"eip1967_implementation": impl, "eip1967_beacon": beacon, "eip1967_admin": admin,
                            "legacy_zos_implementation": legacy, "is_upgradeable": bool(impl or beacon or legacy)}
            out["verified"], out["name"] = _verified(network, addr)
    except RPCError as e:
        out["lookup_error"] = str(e)[:120]
    return out


# ---------------------------------------------------------------- analysis
class _Report:
    def __init__(self):
        self.findings, self.level = [], "APPROVE"

    def add(self, level, code, msg):
        self.findings.append({"level": level, "code": code, "message": msg})
        if RANK[level] > RANK[self.level]:
            self.level = level


def _label(a):
    return KNOWN_SPENDERS.get(a.lower()) or KNOWN_TOKENS.get(a.lower())


def _spender_checks(rep, network, spender, online, unlimited, what, trusted):
    known = _label(spender) or (trusted and spender.lower() in trusted)
    info = inspect_address(network, spender) if online else None
    if info and info.get("is_contract") is False:
        rep.add("DANGER", "SPENDER_IS_EOA", f"{what} goes to a plain wallet (EOA) {spender}, not a contract — classic drainer pattern.")
    if unlimited:
        rep.add("CAUTION" if known else "DANGER", "UNLIMITED_APPROVAL",
                f"Unlimited {what} to {'known ' + str(_label(spender) or 'trusted address') if known else 'UNKNOWN spender ' + spender}.")
    elif not known:
        rep.add("CAUTION", "UNKNOWN_SPENDER", f"{what} to unrecognised address {spender}.")
    if info and info.get("is_contract"):
        if info.get("proxy", {}).get("is_upgradeable"):
            rep.add("CAUTION", "UPGRADEABLE_SPENDER", "Spender is an upgradeable proxy (EIP-1967/legacy slot): its code can change after you approve.")
        if info.get("verified") is False:
            rep.add("DANGER" if not known else "CAUTION", "UNVERIFIED_SPENDER", "Spender contract source is NOT verified.")
    return info


def analyze_tx(tx: dict, network: str = "base", online: bool = True, trusted: list[str] | None = None,
               signer: Signer | None = None) -> dict:
    if network not in ("base", "ethereum"):
        raise ValueError("network must be base or ethereum")
    to = tx.get("to")
    if not to or not ADDR_RE.match(to):
        raise ValueError("tx.to must be a 0x address (contract creation not analysed)")
    trusted = {t.lower() for t in (trusted or [])}
    dec = decode_calldata(tx.get("data", "0x"))
    value = int(tx.get("value", "0x0"), 16) if isinstance(tx.get("value"), str) else int(tx.get("value") or 0)
    rep, lookups = _Report(), {}
    fn, a = dec["function"], dec["args"]

    if fn is None:
        rep.add("APPROVE" if value else "CAUTION", "PLAIN_TRANSFER" if value else "EMPTY_CALL",
                f"Plain native transfer of {value / 1e18:.6f} ETH to {to}." if value else "Empty call with no value.")
    elif fn in ("approve", "increaseAllowance"):
        spender, amt = a
        if fn == "approve" and amt == 0:
            rep.add("APPROVE", "REVOKE", f"Revokes allowance for {spender}. Safe.")
        else:
            lookups["spender"] = _spender_checks(rep, network, spender, online, amt >= UINT256_MAX // 2,
                                                 "token approval", trusted)
        lookups["token"] = {"address": to, "label": KNOWN_TOKENS.get(to.lower())}
    elif fn == "setApprovalForAll":
        op, approved = a
        if not approved:
            rep.add("APPROVE", "REVOKE_ALL", f"Revokes operator {op}. Safe.")
        else:
            rep.add("CAUTION", "APPROVAL_FOR_ALL", "Grants control of EVERY NFT in this collection.")
            lookups["operator"] = _spender_checks(rep, network, op, online, True, "approval-for-all", trusted)
    elif fn == "permit2_approve":
        token, spender, amt, exp = a
        lookups["spender"] = _spender_checks(rep, network, spender, online, amt >= UINT160_MAX // 2, "Permit2 allowance", trusted)
        if exp >= time.time() + 365 * 86400:
            rep.add("CAUTION", "LONG_EXPIRY", "Permit2 allowance lasts more than a year.")
    elif fn == "permit2_permit":
        owner, token, amt, exp, nonce, spender, deadline = a
        lookups["spender"] = _spender_checks(rep, network, spender, online, amt >= UINT160_MAX // 2, "Permit2 permit", trusted)
    elif fn == "permit2_permit_batch":
        rep.add("CAUTION", "PERMIT2_BATCH", "Batch Permit2 approval for multiple tokens — review every token and the spender.")
    elif fn == "erc2612_permit":
        owner, spender, amt, deadline = a[:4]
        lookups["spender"] = _spender_checks(rep, network, spender, online, amt >= UINT256_MAX // 2, "ERC-2612 permit", trusted)
    elif fn in ("transferOwnership", "upgradeTo", "upgradeToAndCall"):
        rep.add("DANGER", "ADMIN_ACTION", f"{fn} hands over control / replaces code of {to}. Only sign if you are the admin and intend this.")
    elif fn == "safe_execTransaction":
        rep.add("CAUTION", "SAFE_EXEC", f"Safe multisig execution to {a[0]} — decode the inner transaction before confirming.")
    elif fn in ("transfer", "transferFrom", "safeTransferFrom", "safeTransferFrom_data"):
        rep.add("CAUTION", "ASSET_TRANSFER", f"Moves assets ({fn}). Double-check the recipient address.")
    elif fn in ("multicall", "multicall_deadline"):
        rep.add("CAUTION", "MULTICALL", "Bundled multicall — inner calls are not individually shown by most wallets.")
    elif fn == "decreaseAllowance":
        rep.add("APPROVE", "REDUCE_ALLOWANCE", "Reduces an allowance. Safe.")
    else:
        rep.add("CAUTION", "UNKNOWN_FUNCTION", f"Unrecognised function selector {dec['selector']}.")

    if fn is not None and online and "target" not in lookups:
        t = inspect_address(network, to)
        lookups["target"] = t
        if t.get("is_contract") is False and fn != "unknown":
            rep.add("DANGER", "TARGET_NOT_CONTRACT", f"Calldata for {fn} sent to an address with no code — mismatch.")
        if t.get("is_contract") and t.get("verified") is False and not _label(to):
            rep.add("CAUTION", "UNVERIFIED_TARGET", "Target contract source is not verified.")
        if t.get("proxy", {}).get("is_upgradeable") and not _label(to):
            rep.add("CAUTION", "UPGRADEABLE_TARGET", "Target is an upgradeable proxy (EIP-1967/legacy slot).")
    if value and fn not in (None,) and value > 0:
        rep.add("CAUTION", "VALUE_WITH_CALL", f"Sends {value / 1e18:.6f} ETH along with a contract call.")

    doc = {"format": "ghost77.wallet-guard.report", "version": 1, "analyzed_at": utc_now_iso(), "network": network,
           "kind": "transaction", "verdict": rep.level, "decoded": dec, "findings": rep.findings,
           "lookups": lookups if online else "offline (no RPC lookups)",
           "scope_note": "Pre-sign heuristic analysis; not financial advice and not a guarantee."}
    return (signer or Signer()).sign_document(doc)


def analyze_typed_data(typed: dict, network: str = "base", online: bool = True, trusted: list[str] | None = None,
                       signer: Signer | None = None) -> dict:
    """EIP-712 signature requests (eth_signTypedData_v4): ERC-2612 Permit, Permit2 single/batch/transfer, Seaport."""
    trusted = {t.lower() for t in (trusted or [])}
    rep, lookups = _Report(), {}
    pt, msg = typed.get("primaryType"), typed.get("message", {}) or {}
    if pt == "Permit":
        amt = int(msg.get("value", 0))
        lookups["spender"] = _spender_checks(rep, network, msg["spender"], online, amt >= UINT256_MAX // 2, "off-chain permit", trusted)
        rep.add("CAUTION", "OFFCHAIN_PERMIT", "Gasless permit signature: whoever holds it can submit the approval later.")
    elif pt in ("PermitSingle", "PermitBatch"):
        details = msg.get("details")
        details = details if isinstance(details, list) else [details or {}]
        unlimited = any(int(d.get("amount", 0)) >= UINT160_MAX // 2 for d in details)
        lookups["spender"] = _spender_checks(rep, network, msg["spender"], online, unlimited, "Permit2 signature", trusted)
        if len(details) > 1:
            rep.add("CAUTION", "PERMIT2_BATCH", f"Signature approves {len(details)} tokens at once.")
    elif pt in ("PermitTransferFrom", "PermitBatchTransferFrom", "PermitWitnessTransferFrom"):
        sp = msg.get("spender", "")
        lookups["spender"] = _spender_checks(rep, network, sp, online, False, "Permit2 signature-transfer", trusted) if ADDR_RE.match(sp) else None
        rep.add("CAUTION", "SIGNATURE_TRANSFER", "Signature lets the spender pull tokens directly — check amounts.")
    elif pt == "OrderComponents":
        consider = msg.get("consideration", [])
        offerer = (msg.get("offerer") or "").lower()
        to_me = sum(int(c.get("startAmount", 0)) for c in consider if (c.get("recipient") or "").lower() == offerer)
        if msg.get("offer") and to_me == 0:
            rep.add("DANGER", "ZERO_PRICE_LISTING", "Seaport listing pays YOU nothing for the offered items — common NFT phishing.")
        else:
            rep.add("CAUTION", "MARKET_LISTING", "Marketplace listing signature — verify the price.")
    else:
        rep.add("CAUTION", "UNKNOWN_TYPED_DATA", f"Unrecognised typed-data primaryType {pt!r}.")
    doc = {"format": "ghost77.wallet-guard.report", "version": 1, "analyzed_at": utc_now_iso(), "network": network,
           "kind": "typed_data", "primaryType": pt, "domain": typed.get("domain"), "verdict": rep.level,
           "findings": rep.findings, "lookups": lookups if online else "offline (no RPC lookups)",
           "scope_note": "Pre-sign heuristic analysis; not financial advice and not a guarantee."}
    return (signer or Signer()).sign_document(doc)
