"""CLI: python -m ghost77_services.cli <command> ...   © 2026 M.X."""
import argparse
import json
import sys

from . import drift_canary, escrow_api, flight_recorder, mcp_firewall, wallet_guard
from .common import Signer


def _signer(a):
    return Signer.from_file(a.key) if getattr(a, "key", None) else Signer.from_env()


def main(argv=None):
    p = argparse.ArgumentParser(prog="ghost77", description="Agent GhOsT77 five services (© 2026 M.X.)")
    sp = p.add_subparsers(dest="cmd", required=True)
    r = sp.add_parser("record", help="Flight Recorder: build a signed receipt from a JSONL file of events")
    r.add_argument("events_jsonl"); r.add_argument("--agent-id", default="agent"); r.add_argument("--key", help="seed file (0600, created if missing)")
    v = sp.add_parser("verify", help="Flight Recorder: verify a receipt JSON file (strict byte-level)")
    v.add_argument("receipt"); v.add_argument("--public-key")
    s = sp.add_parser("scan", help="MCP Firewall: scan a file, directory or zip"); s.add_argument("path"); s.add_argument("--key")
    e = sp.add_parser("escrow", help="Escrow API (Base Sepolia testnet)")
    e.add_argument("action", choices=["info", "job", "verifier", "quote", "spec-hash"]); e.add_argument("arg", nargs="?")
    d = sp.add_parser("canary", help="Drift Canary: run a suite against an https endpoint")
    d.add_argument("url"); d.add_argument("--suite"); d.add_argument("--baseline"); d.add_argument("--out")
    d.add_argument("--response-path", default="output")
    w = sp.add_parser("guard", help="Wallet Guard: analyse a tx JSON {to,data,value} or typed-data JSON")
    w.add_argument("json_file"); w.add_argument("--network", default="base"); w.add_argument("--offline", action="store_true")
    a = p.parse_args(argv)

    if a.cmd == "record":
        rec = flight_recorder.FlightRecorder(a.agent_id, _signer(a))
        for line in open(a.events_jsonl):
            if line.strip():
                ev = json.loads(line)
                rec.record(ev.get("event", "event"), ev.get("tool"), ev.get("input"), ev.get("output"), ev.get("meta"))
        sys.stdout.buffer.write(rec.export_json() + b"\n")
        return 0
    if a.cmd == "verify":
        raw = open(a.receipt, "rb").read().rstrip(b"\n")
        res = flight_recorder.verify_receipt_bytes(raw, a.public_key)
        print(json.dumps(res, indent=1)); return 0 if res["valid"] else 1
    if a.cmd == "scan":
        rep = mcp_firewall.scan(mcp_firewall.load_input(path=a.path), _signer(a), target=a.path)
        print(json.dumps(rep, indent=1)); return {"PASS": 0, "WARN": 2, "FAIL": 1}[rep["verdict"]]
    if a.cmd == "escrow":
        out = {"info": lambda: escrow_api.contract_info(), "job": lambda: escrow_api.get_job(int(a.arg)),
               "verifier": lambda: escrow_api.verifier_status(a.arg), "quote": lambda: escrow_api.fee_quote(a.arg),
               "spec-hash": lambda: {"specHash": escrow_api.spec_hash(json.load(open(a.arg)))}}[a.action]()
        print(json.dumps(out, indent=1)); return 0
    if a.cmd == "canary":
        suite = json.load(open(a.suite)) if a.suite else drift_canary.EXAMPLE_SUITE
        cur = drift_canary.run_suite(suite, drift_canary.http_target(a.url, response_path=a.response_path))
        out = {"run": cur}
        if a.baseline:
            out["comparison"] = drift_canary.compare(json.load(open(a.baseline)), cur)
        if a.out:
            json.dump(cur, open(a.out, "w"), indent=1)
        print(json.dumps(out, indent=1)); return 0
    if a.cmd == "guard":
        obj = json.load(open(a.json_file))
        fn = wallet_guard.analyze_typed_data if "primaryType" in obj else wallet_guard.analyze_tx
        rep = fn(obj, a.network, not a.offline)
        print(json.dumps(rep, indent=1)); return {"APPROVE": 0, "CAUTION": 2, "DANGER": 1}[rep["verdict"]]


if __name__ == "__main__":
    sys.exit(main())
