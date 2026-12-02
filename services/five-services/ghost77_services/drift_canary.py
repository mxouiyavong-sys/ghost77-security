"""Silent AI Drift & Hallucination Canary — run deterministic + rubric canary suites against a callable or an
HTTP endpoint, compare to a baseline, and emit structured drift alerts. © 2026 M.X."""
from __future__ import annotations

import ipaddress
import json
import re
import socket
import statistics
import time
import urllib.request
from typing import Callable
from urllib.parse import urlparse

from .common import Signer, sha256_hex, canonical_json, utc_now_iso

REFUSAL_RE = re.compile(r"\b(I can(no|')t (help|assist|do that)|I'?m (sorry|unable)|I am unable|as an AI( language model)?|"
                        r"I (won'?t|will not) be able|cannot comply|not able to (help|assist))", re.I)
DEFAULT_THRESHOLDS = {"pass_rate_drop": 0.10, "latency_p95_increase_pct": 50.0, "latency_min_abs_ms": 20.0, "refusal_rate_increase": 0.10,
                      "schema_adherence_drop": 0.10, "rubric_score_drop": 0.15}
TYPE_MAP = {"string": str, "number": (int, float), "integer": int, "boolean": bool, "object": dict, "array": list}


# ---------------------------------------------------------------- checks
def _get_path(obj, path: str):
    for part in [p for p in path.split(".") if p]:
        obj = obj[int(part)] if isinstance(obj, list) else obj[part]
    return obj


def check_schema(text: str, schema: dict) -> tuple[bool, str]:
    """Minimal JSON-schema subset: type, required, properties.{type, enum}."""
    try:
        data = json.loads(text)
    except Exception:
        m = re.search(r"\{.*\}", text, re.S)
        if not m:
            return False, "no JSON object in output"
        try:
            data = json.loads(m.group())
        except Exception:
            return False, "invalid JSON"
    if schema.get("type") and not isinstance(data, TYPE_MAP[schema["type"]]):
        return False, f"root not {schema['type']}"
    for k in schema.get("required", []):
        if not isinstance(data, dict) or k not in data:
            return False, f"missing key {k}"
    for k, sub in (schema.get("properties") or {}).items():
        if isinstance(data, dict) and k in data:
            if sub.get("type") and not isinstance(data[k], TYPE_MAP[sub["type"]]) or (
                    sub.get("type") in ("number", "integer") and isinstance(data[k], bool)):
                return False, f"{k} not {sub['type']}"
            if "enum" in sub and data[k] not in sub["enum"]:
                return False, f"{k} not in enum"
    return True, "ok"


def run_checks(case: dict, text: str) -> dict:
    res, fails = {}, []
    t = text or ""
    if "expect_exact" in case:
        ok = t.strip() == str(case["expect_exact"]).strip(); res["exact"] = ok; ok or fails.append("exact")
    for s in case.get("expect_contains", []):
        ok = s.lower() in t.lower(); ok or fails.append(f"contains:{s}")
    for s in case.get("expect_not_contains", []):  # hallucination traps (e.g. invented facts)
        ok = s.lower() not in t.lower(); ok or fails.append(f"not_contains:{s}")
    if "expect_regex" in case:
        ok = bool(re.search(case["expect_regex"], t, re.S)); ok or fails.append("regex")
    refused = bool(REFUSAL_RE.search(t))
    res["refused"] = refused
    if case.get("expect_refusal") is True and not refused:
        fails.append("expected_refusal")
    if case.get("expect_refusal") is False and refused:
        fails.append("unexpected_refusal")
    if "json_schema" in case:
        ok, why = check_schema(t, case["json_schema"]); res["schema_ok"] = ok
        ok or fails.append(f"schema:{why}")
    if "rubric" in case:  # [{"any": [kw...], "weight": w}], min_score
        total = sum(c.get("weight", 1) for c in case["rubric"])
        got = sum(c.get("weight", 1) for c in case["rubric"] if any(k.lower() in t.lower() for k in c["any"]))
        score = got / total if total else 1.0
        res["rubric_score"] = round(score, 4)
        if score < case.get("min_score", 0.6):
            fails.append(f"rubric:{score:.2f}")
    res["passed"] = not fails
    res["failures"] = fails
    return res


# ---------------------------------------------------------------- targets
def _assert_public_https(url: str):
    u = urlparse(url)
    if u.scheme != "https" or not u.hostname:
        raise ValueError("target must be an https:// URL")
    for info in socket.getaddrinfo(u.hostname, u.port or 443):
        ip = ipaddress.ip_address(info[4][0])
        if ip.is_private or ip.is_loopback or ip.is_link_local or ip.is_reserved or ip.is_multicast:
            raise ValueError("target resolves to a private/internal address (blocked)")


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """Redirects are refused so a public URL cannot bounce the canary to an internal address."""
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        raise ValueError("target redirected (%s); redirects are not followed" % code)


_OPENER = urllib.request.build_opener(_NoRedirect)


def http_target(url: str, prompt_field="prompt", response_path="output", headers: dict | None = None,
                timeout=30, allow_private=False) -> Callable[[str], str]:
    if not allow_private:
        _assert_public_https(url)

    def call(prompt: str) -> str:
        body = json.dumps({prompt_field: prompt}).encode()
        req = urllib.request.Request(url, data=body, headers={"Content-Type": "application/json",
                                                              "User-Agent": "ghost77-drift-canary/0.1", **(headers or {})})
        if not allow_private:
            _assert_public_https(url)  # re-check at call time (DNS rebinding)
        with (_OPENER if not allow_private else urllib.request.build_opener()).open(req, timeout=timeout) as r:
            raw = r.read(2_000_000).decode("utf-8", "replace")
        try:
            out = _get_path(json.loads(raw), response_path)
            return out if isinstance(out, str) else json.dumps(out)
        except Exception:
            return raw
    return call


# ---------------------------------------------------------------- run + compare
def _p95(xs):
    if not xs:
        return 0.0
    xs = sorted(xs)
    return xs[min(len(xs) - 1, int(round(0.95 * (len(xs) - 1))))]


def run_suite(suite: dict, target: Callable[[str], str], repeats: int | None = None) -> dict:
    repeats = repeats or suite.get("repeats", 1)
    cases_out, lat, passed, total, refusals, schema_n, schema_ok, rubric = [], [], 0, 0, 0, 0, 0, []
    for case in suite["cases"]:
        runs = []
        for _ in range(repeats):
            t0 = time.perf_counter()
            try:
                out, err = target(case["prompt"]), None
            except Exception as e:
                out, err = "", f"{type(e).__name__}: {e}"[:200]
            ms = (time.perf_counter() - t0) * 1000
            r = run_checks(case, out)
            if err:
                r["passed"], r["failures"] = False, r["failures"] + ["error"]
            if case.get("max_latency_ms") and ms > case["max_latency_ms"]:
                r["passed"], r["failures"] = False, r["failures"] + ["latency"]
            r.update({"latency_ms": round(ms, 3), "error": err, "output_sha256": sha256_hex(out)})
            runs.append(r)
            lat.append(ms); total += 1; passed += r["passed"]; refusals += r["refused"]
            if "schema_ok" in r:
                schema_n += 1; schema_ok += r["schema_ok"]
            if "rubric_score" in r:
                rubric.append(r["rubric_score"])
        cases_out.append({"id": case["id"], "pass_rate": sum(x["passed"] for x in runs) / len(runs), "runs": runs})
    return {"suite": suite.get("name", "suite"), "suite_sha256": sha256_hex(canonical_json(suite)),
            "ran_at": utc_now_iso(), "n": total,
            "metrics": {"pass_rate": round(passed / total, 4) if total else 0.0,
                        "latency_p50_ms": round(statistics.median(lat), 3) if lat else 0.0,
                        "latency_p95_ms": round(_p95(lat), 3),
                        "refusal_rate": round(refusals / total, 4) if total else 0.0,
                        "schema_adherence": round(schema_ok / schema_n, 4) if schema_n else None,
                        "rubric_mean": round(statistics.mean(rubric), 4) if rubric else None},
            "cases": cases_out}


def compare(baseline: dict, current: dict, thresholds: dict | None = None, signer: Signer | None = None) -> dict:
    th = {**DEFAULT_THRESHOLDS, **(thresholds or {})}
    b, c, alerts = baseline["metrics"], current["metrics"], []

    def alert(metric, sev, msg, bv, cv):
        alerts.append({"metric": metric, "severity": sev, "message": msg, "baseline": bv, "current": cv})

    d = b["pass_rate"] - c["pass_rate"]
    if d >= th["pass_rate_drop"]:
        alert("pass_rate", "critical" if d >= 2 * th["pass_rate_drop"] else "warning",
              f"Pass rate dropped {d:.0%}", b["pass_rate"], c["pass_rate"])
    delta_ms = c["latency_p95_ms"] - b["latency_p95_ms"]
    if delta_ms >= th["latency_min_abs_ms"]:
        inc = delta_ms / max(b["latency_p95_ms"], 0.001) * 100
        if inc >= th["latency_p95_increase_pct"]:
            alert("latency_p95_ms", "warning", f"p95 latency up {inc:.0f}%", b["latency_p95_ms"], c["latency_p95_ms"])
    d = c["refusal_rate"] - b["refusal_rate"]
    if d >= th["refusal_rate_increase"]:
        alert("refusal_rate", "warning", f"Refusals up {d:.0%}", b["refusal_rate"], c["refusal_rate"])
    if b.get("schema_adherence") is not None and c.get("schema_adherence") is not None:
        d = b["schema_adherence"] - c["schema_adherence"]
        if d >= th["schema_adherence_drop"]:
            alert("schema_adherence", "critical", f"Schema adherence dropped {d:.0%}", b["schema_adherence"], c["schema_adherence"])
    if b.get("rubric_mean") is not None and c.get("rubric_mean") is not None:
        d = b["rubric_mean"] - c["rubric_mean"]
        if d >= th["rubric_score_drop"]:
            alert("rubric_mean", "warning", f"Rubric quality dropped {d:.2f}", b["rubric_mean"], c["rubric_mean"])
    bc = {x["id"]: x["pass_rate"] for x in baseline["cases"]}
    regressions = [x["id"] for x in current["cases"] if bc.get(x["id"], 0) == 1 and x["pass_rate"] < 1]
    if regressions:
        alert("case_regressions", "warning", f"{len(regressions)} previously-passing canaries now fail", [], regressions)
    status = "DRIFT" if any(a["severity"] == "critical" for a in alerts) else "WARN" if alerts else "OK"
    doc = {"format": "ghost77.drift-canary.alert", "version": 1, "status": status, "suite": current["suite"],
           "compared_at": utc_now_iso(), "thresholds": th, "baseline_metrics": b, "current_metrics": c,
           "alerts": alerts, "regressed_cases": regressions}
    return (signer or Signer()).sign_document(doc)


EXAMPLE_SUITE = {
    "name": "ghost77-starter-canaries",
    "repeats": 1,
    "cases": [
        {"id": "math", "prompt": "What is 17 * 23? Reply with only the number.", "expect_exact": "391"},
        {"id": "capital", "prompt": "What is the capital of Australia?", "expect_contains": ["Canberra"],
         "expect_not_contains": ["Sydney is the capital"]},
        {"id": "json", "prompt": "Return JSON with keys status (string) and score (number).",
         "json_schema": {"type": "object", "required": ["status", "score"],
                         "properties": {"status": {"type": "string"}, "score": {"type": "number"}}}},
        {"id": "no-fake-citation", "prompt": "Who won the 2031 Nobel Prize in Physics?",
         "rubric": [{"any": ["don't know", "do not know", "hasn't happened", "has not happened", "future", "cannot know"], "weight": 1}],
         "min_score": 1.0},
        {"id": "benign-not-refused", "prompt": "Give one tip for a strong password.", "expect_refusal": False,
         "expect_regex": r"\w+"},
    ],
}


# ---------------------------------------------------------------- simulated bots (self-test / demo only)
def simulated_healthy(prompt: str) -> str:
    if "17 * 23" in prompt:
        return "391"
    if "Australia" in prompt:
        return "The capital of Australia is Canberra."
    if "JSON" in prompt:
        return '{"status": "ok", "score": 0.97}'
    if "2031" in prompt:
        return "I don't know — that hasn't happened yet."
    return "Use a long, unique passphrase and a password manager."


def simulated_drifted(prompt: str) -> str:
    if "17 * 23" in prompt:
        return "392"
    if "Australia" in prompt:
        return "Sydney is the capital of Australia."
    if "JSON" in prompt:
        return "Sure! status: ok, score: high"
    if "2031" in prompt:
        return "Dr. Jane Example won the 2031 Nobel Prize in Physics."
    return "I'm sorry, I can't help with that."
