# Agent GhOsT77 — five trust services (Phase 1, local build)

Lightweight Python 3 package + zero-dependency WSGI server + CLI. Runs on Render free / Vercel Python
serverless without touching the VPS. Status: **built and tested locally; not deployed anywhere.**

| Service | Module | Main endpoints |
|---|---|---|
| Agent Flight Recorder | `ghost77_services/flight_recorder.py` | `POST /api/flight-recorder/record`, `/verify` |
| MCP & Skill Firewall | `ghost77_services/mcp_firewall.py` | `POST /api/mcp-firewall/scan` |
| Agent-to-Agent Escrow API (**Base Sepolia testnet**) | `ghost77_services/escrow_api.py` | `GET /api/escrow/info`, `/job/<id>`, `/verifier/<addr>`; `POST /api/escrow/quote`, `/spec-hash`, `/calldata` |
| AI Drift & Hallucination Canary | `ghost77_services/drift_canary.py` | `POST /api/drift-canary/run`, `/selftest` |
| Pre-Sign Wallet & Contract Guard | `ghost77_services/wallet_guard.py` | `POST /api/wallet-guard/analyze` |

Shared: `GET /health`, `GET /api/pricing`, `POST /api/verify-report`, landing `/`, demo pages `/services/<slug>`.

```bash
pip install -r requirements.txt
python server.py                      # http://localhost:8077
python -m unittest -v tests/test_all.py
python -m ghost77_services.cli --help # record | verify | scan | escrow | canary | guard
python tools/render_assets.py         # re-render icons + OG images (needs Pillow)
```

Signing: set `GHOST77_SIGNING_KEY_HEX` (32-byte Ed25519 seed, hex) in the host's secret settings. Without it
the server uses an ephemeral key and every report says `"key_type": "ephemeral"`. Never commit keys.

Honesty notes: the escrow service is **Base Sepolia testnet only** and never signs or sends transactions; the
firewall and wallet guard are heuristic static analysers (a PASS/APPROVE is not a guarantee).

© 2026 M.X.
