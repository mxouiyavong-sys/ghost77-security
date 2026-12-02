"""Unified zero-dependency WSGI server for the five Agent GhOsT77 services. © 2026 M.X.
Run locally:  python server.py          (PORT env, default 8077)
Render:       start command `python server.py`
Vercel:       api/index.py exposes `app` (WSGI)."""
from __future__ import annotations

import hmac
import html
import json
import os
import re
import sys
import threading
import time
import traceback

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from ghost77_services import __version__, drift_canary, escrow_api, flight_recorder, mcp_firewall, wallet_guard
from ghost77_services.catalog import BY_SLUG, SERVICES
from ghost77_services.common import RPCError, Signer, verify_document
from ghost77_services.pricing import PLANS, STRIPE_LINKS as DEFAULT_STRIPE_LINKS, USDC_WALLET

ROOT = os.path.dirname(os.path.abspath(__file__))
MAX_BODY = 2_000_000
SIGNER = Signer.from_env()
QUOTA = flight_recorder.QuotaStore()
COPYRIGHT = "© 2026 M.X."
PUBLIC_BASE = os.environ.get("GHOST77_PUBLIC_BASE", "https://ghost77-five-services.onrender.com").rstrip("/")
SERVICE_TOKEN = os.environ.get("GHOST77_SERVICE_TOKEN", "")  # trusted caller (ACP seller): skips free-tier quota
STRIPE_LINKS = dict(DEFAULT_STRIPE_LINKS)
try:
    STRIPE_LINKS.update(json.loads(os.environ.get("GHOST77_STRIPE_LINKS", "{}") or "{}"))
except ValueError:
    pass


class RateLimiter:
    """In-memory per-IP token bucket. `rate` tokens/minute, burst = rate. Bounded memory."""

    def __init__(self, per_minute: int, max_ips: int = 20_000):
        self.rate, self.max_ips, self.b, self.lock = per_minute, max_ips, {}, threading.Lock()

    def allow(self, ip: str) -> tuple[bool, int]:
        now = time.monotonic()
        with self.lock:
            tokens, last = self.b.get(ip, (float(self.rate), now))
            tokens = min(float(self.rate), tokens + (now - last) * self.rate / 60.0)
            ok = tokens >= 1.0
            if ok:
                tokens -= 1.0
            self.b[ip] = (tokens, now)
            if len(self.b) > self.max_ips:  # drop the stalest half
                for k, _ in sorted(self.b.items(), key=lambda kv: kv[1][1])[: self.max_ips // 2]:
                    self.b.pop(k, None)
            return ok, 0 if ok else int((1.0 - tokens) * 60.0 / self.rate) + 1


RL_GET = RateLimiter(int(os.environ.get("GHOST77_RL_GET_PER_MIN", "120")))
RL_POST = RateLimiter(int(os.environ.get("GHOST77_RL_POST_PER_MIN", "20")))


def client_ip(environ) -> str:
    # Render's proxy appends the address it saw, so the right-most entry is the one a client cannot forge.
    xff = environ.get("HTTP_X_FORWARDED_FOR", "")
    return (xff.split(",")[-1].strip() if xff else "") or environ.get("REMOTE_ADDR", "unknown")


def trusted(environ) -> bool:
    tok = environ.get("HTTP_X_GHOST77_KEY", "")
    return bool(SERVICE_TOKEN) and bool(tok) and hmac.compare_digest(tok, SERVICE_TOKEN)


def _json(status, obj):
    return status, "application/json", json.dumps(obj, ensure_ascii=False, indent=1).encode()


def _err(status, msg):
    return _json(status, {"error": msg})


def _pay_html(slot):
    url = STRIPE_LINKS.get(slot, "")
    if url.startswith("https://buy.stripe.com/"):
        return f' <a class="pay" data-stripe-slot="{slot}" href="{html.escape(url)}" rel="noopener">Pay by card</a>'
    return f' <a class="pay pending" data-stripe-slot="{slot}" href="#usdc">USDC · card on request</a>'


def _price_html(key):
    out = []
    for p in PLANS[key]["plans"]:
        if "usd" in p:
            pay = _pay_html(f"{key}_{p['id']}") if p["usd"] else ""
            out.append(f"<li><b>{html.escape(p['label'])}</b> — ${p['usd']}{'/mo' if p['period'] == 'month' else ''}"
                       + (f" ({p['receipts']} receipts/mo)" if p.get("receipts") else "") + pay + "</li>")
        else:
            out.append(f"<li><b>{html.escape(p['label'])}</b> — {p['fee_pct_range'][0]:g}%–{p['fee_pct_range'][1]:g}% "
                       f"<br><small>{html.escape(p['note'])}</small></li>")
    if PLANS[key].get("usdc_metered"):
        m = PLANS[key]["usdc_metered"]
        out.append(f"<li><b>Pay per {m['unit']}</b> — {m['usdc']} USDC</li>")
    return "".join(out)


CSS = """body{margin:0;background:#07070c;color:#e5e7eb;font:16px/1.55 system-ui,-apple-system,Segoe UI,Roboto,sans-serif}
.wrap{max-width:880px;margin:0 auto;padding:28px 18px}a{color:var(--a)}h1{font-size:30px;margin:.3em 0}
.card{background:#10101a;border:1px solid #23233a;border-radius:14px;padding:18px;margin:14px 0}
.tag{display:inline-block;font-size:12px;padding:3px 9px;border-radius:99px;border:1px solid var(--a);color:var(--a)}
pre{white-space:pre-wrap;word-break:break-word;background:#05050a;border:1px solid #23233a;border-radius:10px;padding:12px;font-size:12.5px;max-height:420px;overflow:auto}
button{background:var(--a);color:#05050a;border:0;border-radius:10px;padding:10px 16px;font-weight:700;cursor:pointer}
textarea{width:100%;box-sizing:border-box;min-height:150px;background:#05050a;color:#e5e7eb;border:1px solid #23233a;border-radius:10px;padding:10px;font:12.5px ui-monospace,monospace}
.grid{display:grid;grid-template-columns:repeat(auto-fit,minmax(240px,1fr));gap:12px}footer{opacity:.7;font-size:13px;margin-top:30px}
img.icon{width:64px;height:64px;vertical-align:middle;margin-right:10px}
.pay{display:inline-block;margin-left:8px;font-size:13px;padding:3px 10px;border-radius:8px;background:var(--a);color:#05050a;text-decoration:none;font-weight:700}
.pay.pending{background:#23233a;color:#9ca3af;font-weight:400}code{word-break:break-all}"""


def page_service(s):
    a = s["accent"]
    demo = html.escape(json.dumps(s["demo"], indent=1))
    testnet = '<p class="tag">Base Sepolia Testnet — not live on mainnet</p>' if s["slug"] == "escrow-api" else ""
    bullets = "".join(f"<li>{html.escape(b)}</li>" for b in s["bullets"])
    title = f"{s['title']} — Agent GhOsT77"
    url = f"{PUBLIC_BASE}/services/{s['slug']}"
    image = f"{PUBLIC_BASE}/assets/og/{s['slug']}.png"
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>{_social_meta(title, s['tagline'], url, image, title)}
<link rel="icon" href="/assets/icons/{s['slug']}.svg"><style>:root{{--a:{a}}}{CSS}</style></head><body><div class="wrap">
<p><a href="/">← All Agent GhOsT77 services</a></p>
<h1><img class="icon" src="/assets/icons/{s['slug']}.svg" alt="">{html.escape(s['title'])}</h1>
<p>{html.escape(s['tagline'])}</p>{testnet}
<div class="card"><ul>{bullets}</ul></div>
<div class="card"><h3>Pricing</h3><ul>{_price_html(s['key'])}</ul><p id="usdc"><b>Pay with USDC on Base:</b> <code>{USDC_WALLET}</code><br><small>Send the plan amount, then email the transaction hash with your plan name. Card payments via Stripe.</small></p></div>
<div class="card"><h3>Live demo</h3><p><code>POST {s['endpoint']}</code></p>
<textarea id="in">{demo}</textarea><p><button onclick="run()">Run</button></p><pre id="out">Press Run.</pre></div>
<footer>{COPYRIGHT} · Agent GhOsT77</footer></div>
<script>async function run(){{const o=document.getElementById('out');o.textContent='Running…';
try{{const r=await fetch('{s['endpoint']}',{{method:'POST',headers:{{'Content-Type':'application/json'}},body:document.getElementById('in').value}});
o.textContent=JSON.stringify(await r.json(),null,1)}}catch(e){{o.textContent='Error: '+e}}}}</script></body></html>"""


def _social_meta(title, description, url, image, alt):
    return (
        f'<meta name="description" content="{html.escape(description)}">'
        f'<meta property="og:title" content="{html.escape(title)}">'
        f'<meta property="og:description" content="{html.escape(description)}">'
        f'<meta property="og:type" content="website">'
        f'<meta property="og:url" content="{html.escape(url)}">'
        f'<meta property="og:image" content="{html.escape(image)}">'
        f'<meta property="og:image:type" content="image/png">'
        f'<meta property="og:image:width" content="1200">'
        f'<meta property="og:image:height" content="630">'
        f'<meta property="og:image:alt" content="{html.escape(alt)}">'
        f'<meta name="twitter:card" content="summary_large_image">'
        f'<meta name="twitter:image" content="{html.escape(image)}">'
        f'<link rel="canonical" href="{html.escape(url)}">'
    )


def page_index():
    cards = "".join(f"""<a class="card" style="--a:{s['accent']};text-decoration:none;color:inherit" href="/services/{s['slug']}">
<img class="icon" src="/assets/icons/{s['slug']}.svg" alt=""><b>{html.escape(s['title'])}</b><p>{html.escape(s['tagline'])}</p></a>"""
                    for s in SERVICES)
    title = "Agent GhOsT77 — Trust tools for AI agents"
    desc = "Five services to record, scan, settle, monitor and guard AI-agent activity."
    image = f"{PUBLIC_BASE}/og-image.png"
    alt = "Agent GhOsT77 — The Evolution of AI Agent Trust. Five verifiable services. © 2026 M.X."
    return f"""<!doctype html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>{html.escape(title)}</title>{_social_meta(title, desc, PUBLIC_BASE + "/", image, alt)}<style>:root{{--a:#22d3ee}}{CSS}</style></head><body><div class="wrap">
<h1>Agent GhOsT77 — trust tools for AI agents</h1><p>{html.escape(desc)}</p>
<div class="grid">{cards}</div><footer>{COPYRIGHT} · Agent GhOsT77</footer></div></body></html>"""


def _static(path):
    rel = os.path.normpath(path.lstrip("/"))
    if not rel.startswith("assets" + os.sep) or ".." in rel.split(os.sep):
        return None
    full = os.path.join(ROOT, rel)
    if not os.path.isfile(full):
        return None
    ctype = {"svg": "image/svg+xml", "png": "image/png"}.get(full.rsplit(".", 1)[-1], "application/octet-stream")
    with open(full, "rb") as f:
        return "200 OK", ctype, f.read()


def _og_image():
    full = os.path.join(ROOT, "assets", "og", "og-image.png")
    with open(full, "rb") as f:
        return "200 OK", "image/png", f.read()


def route(method, path, body, is_trusted=False):
    if method in ("GET", "HEAD"):
        if path == "/health":
            return _json("200 OK", {"ok": True, "version": __version__, "services": [s["slug"] for s in SERVICES],
                                    "signing_public_key": SIGNER.public_key_hex,
                                    "signing_key_type": "ephemeral" if SIGNER.ephemeral else "persistent"})
        if path == "/.well-known/ghost77-signing-key.json":
            return _json("200 OK", {"alg": "Ed25519", "public_key": SIGNER.public_key_hex,
                                    "key_type": "ephemeral" if SIGNER.ephemeral else "persistent",
                                    "use": "signs all GhOsT77 five-services reports and receipts"})
        if path == "/":
            return "200 OK", "text/html; charset=utf-8", page_index().encode()
        if path == "/og-image.png":
            return _og_image()
        m = re.fullmatch(r"/services/([a-z-]+)", path)
        if m and m.group(1) in BY_SLUG:
            return "200 OK", "text/html; charset=utf-8", page_service(BY_SLUG[m.group(1)]).encode()
        if path.startswith("/assets/"):
            return _static(path) or _err("404 Not Found", "not found")
        if path == "/api/pricing":
            return _json("200 OK", {"plans": PLANS, "payment_rails": ["Stripe", "USDC"], "usdc_wallet": USDC_WALLET,
                                    "stripe_slots": {f"{k}_{p['id']}": STRIPE_LINKS.get(f"{k}_{p['id']}")
                                                     for k, v in PLANS.items() for p in v["plans"] if p.get("usd")}})
        if path == "/api/escrow/info":
            return _json("200 OK", escrow_api.contract_info())
        m = re.fullmatch(r"/api/escrow/job/(\d+)", path)
        if m:
            return _json("200 OK", escrow_api.get_job(int(m.group(1))))
        m = re.fullmatch(r"/api/escrow/verifier/(0x[0-9a-fA-F]{40})", path)
        if m:
            return _json("200 OK", escrow_api.verifier_status(m.group(1)))
        return _err("404 Not Found", "not found")

    if method != "POST":
        return _err("405 Method Not Allowed", "method not allowed")
    try:
        req = json.loads(body or b"{}")
        if not isinstance(req, dict):
            raise ValueError
    except Exception:
        return _err("400 Bad Request", "body must be a JSON object")

    if path == "/api/flight-recorder/record":
        events = req.get("events") or []
        if not isinstance(events, list) or not events or len(events) > 500:
            return _err("400 Bad Request", "events must be a list of 1-500 items")
        ok, left = (True, None) if is_trusted else QUOTA.consume(str(req.get("api_key") or req.get("agent_id") or "anon"), len(events))
        if not ok:
            return _err("402 Payment Required", "free tier (100 receipts/month) used up — upgrade to Solo $27/mo")
        rec = flight_recorder.FlightRecorder(str(req.get("agent_id", "agent")), SIGNER)
        for e in events:
            rec.record(e.get("event", "event"), e.get("tool"), e.get("input"), e.get("output"), e.get("meta"))
        return _json("200 OK", {"receipt": rec.export_receipt(), "free_tier_remaining": left})
    if path == "/api/flight-recorder/verify":
        return _json("200 OK", flight_recorder.verify_receipt(req.get("receipt", req), req.get("expected_public_key")))
    if path == "/api/mcp-firewall/scan":
        files = mcp_firewall.load_input(text=req.get("text"), files=req.get("files"), zip_b64=req.get("zip_base64"))
        return _json("200 OK", mcp_firewall.scan(files, SIGNER, target=str(req.get("target", "package"))[:200],
                                                 extra_allow_domains=req.get("allow_domains")))
    if path == "/api/escrow/quote":
        return _json("200 OK", escrow_api.fee_quote(req["job_value_usdc"], req.get("network", "base-sepolia")))
    if path == "/api/escrow/spec-hash":
        return _json("200 OK", {"specHash": escrow_api.spec_hash(req.get("spec", {})), "algo": "keccak256(canonical JSON)"})
    if path == "/api/escrow/calldata":
        act = req.get("action")
        if act == "createJob":
            tx = escrow_api.build_create_job(req.get("spec"), req["committee"], int(req["fee_amount"]),
                                             int(req["commit_deadline"]), int(req["reveal_deadline"]),
                                             req.get("canary_commitment"), now=req.get("now"))
        elif act == "commit":
            tx = escrow_api.build_commit(int(req["job_id"]), req["node"], req["result_hash"], req.get("salt"))
        elif act == "reveal":
            tx = escrow_api.build_reveal(int(req["job_id"]), req["result_hash"], req["salt"])
        else:
            return _err("400 Bad Request", "action must be createJob, commit or reveal")
        return _json("200 OK", tx)
    if path == "/api/drift-canary/run":
        target = drift_canary.http_target(req["target_url"], req.get("prompt_field", "prompt"),
                                          req.get("response_path", "output"))
        suite = req.get("suite") or drift_canary.EXAMPLE_SUITE
        if len(suite.get("cases", [])) > 50:
            return _err("400 Bad Request", "max 50 cases per run")
        cur = drift_canary.run_suite(suite, target, repeats=min(int(req.get("repeats", 1)), 3))
        out = {"run": cur}
        if req.get("baseline"):
            out["comparison"] = drift_canary.compare(req["baseline"], cur, req.get("thresholds"), SIGNER)
        return _json("200 OK", out)
    if path == "/api/drift-canary/selftest":
        base = drift_canary.run_suite(drift_canary.EXAMPLE_SUITE, drift_canary.simulated_healthy)
        cur = drift_canary.run_suite(drift_canary.EXAMPLE_SUITE, drift_canary.simulated_drifted)
        return _json("200 OK", {"note": "Self-test with a simulated healthy bot vs a simulated drifted bot.",
                                "comparison": drift_canary.compare(base, cur, signer=SIGNER)})
    if path == "/api/wallet-guard/analyze":
        net, online = req.get("network", "base"), bool(req.get("online", True))
        if req.get("typed_data"):
            return _json("200 OK", wallet_guard.analyze_typed_data(req["typed_data"], net, online, req.get("trusted"), SIGNER))
        return _json("200 OK", wallet_guard.analyze_tx(req["tx"], net, online, req.get("trusted"), SIGNER))
    if path == "/api/verify-report":
        return _json("200 OK", {"valid": verify_document(req.get("report", {}), req.get("expected_public_key"))})
    return _err("404 Not Found", "not found")


def app(environ, start_response):
    method, path = environ.get("REQUEST_METHOD", "GET"), environ.get("PATH_INFO", "/") or "/"
    try:
        n = int(environ.get("CONTENT_LENGTH") or 0)
    except ValueError:
        n = 0
    is_trusted = trusted(environ)
    limiter = RL_POST if method == "POST" else RL_GET
    allowed, retry = (True, 0) if (is_trusted or path == "/health" or path == "/og-image.png" or path.startswith("/assets/")) else limiter.allow(client_ip(environ))
    extra = []
    if not allowed:
        status, ctype, body = _err("429 Too Many Requests", f"rate limit exceeded, retry in {retry}s")
        extra = [("Retry-After", str(retry))]
    elif n > MAX_BODY:
        status, ctype, body = _err("413 Payload Too Large", "body too large")
    else:
        raw = environ["wsgi.input"].read(n) if n else b""
        try:
            status, ctype, body = route(method, path, raw, is_trusted)
        except (KeyError, ValueError, TypeError) as e:
            status, ctype, body = _err("400 Bad Request", f"bad request: {e}")
        except RPCError as e:
            status, ctype, body = _err("503 Service Unavailable", f"RPC unavailable, try again: {str(e)[:120]}")
        except Exception:
            traceback.print_exc()
            status, ctype, body = _err("500 Internal Server Error", "internal error")
    if path == "/og-image.png":
        cache = "public, max-age=86400"
    elif ctype.startswith("application/json"):
        cache = "no-store"
    else:
        cache = "public, max-age=300"
    start_response(status, extra + [("Content-Type", ctype), ("Content-Length", str(len(body))),
                            ("Content-Security-Policy", "default-src 'self'; img-src 'self' data:; style-src 'self' 'unsafe-inline'; script-src 'self' 'unsafe-inline'; frame-ancestors 'none'; base-uri 'none'"),
                            ("Strict-Transport-Security", "max-age=31536000"), ("X-Frame-Options", "DENY"),
                            ("Access-Control-Allow-Origin", "*"),
                            ("X-Content-Type-Options", "nosniff"), ("Referrer-Policy", "no-referrer"),
                            ("Cache-Control", cache)])
    return [b""] if method == "HEAD" else [body]


if __name__ == "__main__":
    from wsgiref.simple_server import make_server, WSGIRequestHandler

    class Quiet(WSGIRequestHandler):
        def log_message(self, *a):
            pass
    port = int(os.environ.get("PORT", "8077"))
    print(f"GhOsT77 five-services on :{port} (signing key {'ephemeral' if SIGNER.ephemeral else 'persistent'})")
    make_server("0.0.0.0", port, app, handler_class=Quiet).serve_forever()
