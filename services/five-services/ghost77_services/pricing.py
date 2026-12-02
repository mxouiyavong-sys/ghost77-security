"""Plans for the five services. Stripe + USDC only. USD list prices end in 2, 4 or 7. © 2026 M.X."""
USDC_WALLET = "0xb4632E82c44d32Bf9a627A3C8F5c5Ef19549Bd74"
PAYMENT_RAILS = ["Stripe", "USDC"]
# Live Stripe Payment Links (slot = "<service>_<plan id>"). Plans without a link: USDC, or Stripe on request.
STRIPE_LINKS = {
    "mcp_firewall_scan": "https://buy.stripe.com/fZu5kF8fWaZ1boea6qgbm11",
    "mcp_firewall_badge": "https://buy.stripe.com/6oU4gB3ZGaZ1aka7Yigbm12",
    "flight_recorder_solo": "https://buy.stripe.com/5kQ8wRfIoebd9g67Yigbm13",
    "drift_canary_bot": "https://buy.stripe.com/9B68wR0Nu5EH3VMbaugbm14",
    "wallet_guard_personal": "https://buy.stripe.com/3cIaEZ7bSgjl77Y6Uegbm15",
    "flight_recorder_team": "https://buy.stripe.com/fZu28t3ZG9UX4ZQ2DYgbm16",
    "mcp_firewall_watch": "https://buy.stripe.com/aFa7sNdAg2svboeguOgbm17",
    "drift_canary_agency": "https://buy.stripe.com/7sY9AV53K8QTfEua6qgbm18",
    "wallet_guard_trader": "https://buy.stripe.com/6oU3cxdAg7MPcsibaugbm19"
}

PLANS = {
    "flight_recorder": {
        "name": "Agent Flight Recorder",
        "plans": [
            {"id": "free", "label": "Free", "usd": 0, "period": "month", "receipts": 100},
            {"id": "solo", "label": "Solo", "usd": 27, "period": "month"},
            {"id": "team", "label": "Team", "usd": 77, "period": "month"},
        ],
        "usdc_metered": {"unit": "receipt", "usdc": "0.002"},
    },
    "mcp_firewall": {
        "name": "MCP & Skill Firewall",
        "plans": [
            {"id": "scan", "label": "One-off scan", "usd": 17, "period": "one-time"},
            {"id": "watch", "label": "Continuous watch", "usd": 47, "period": "month"},
            {"id": "badge", "label": "Verified Safe badge", "usd": 144, "period": "one-time"},
        ],
    },
    "escrow_api": {
        "name": "Agent-to-Agent Escrow API",
        "plans": [{"id": "settlement", "label": "Settlement fee", "fee_pct_range": [1.0, 2.0],
                   "note": "Charged on completed USDC jobs. Free on Base Sepolia testnet during pre-mainnet."}],
        "network_status": "Base Sepolia testnet only (not live on mainnet)",
    },
    "drift_canary": {
        "name": "Silent AI Drift & Hallucination Canary",
        "plans": [
            {"id": "bot", "label": "Per monitored bot", "usd": 27, "period": "month"},
            {"id": "agency", "label": "Agency", "usd": 77, "period": "month"},
        ],
    },
    "wallet_guard": {
        "name": "Pre-Sign Wallet & Contract Guard",
        "plans": [
            {"id": "personal", "label": "Personal watchlist", "usd": 14, "period": "month"},
            {"id": "trader", "label": "Active traders & small treasuries", "usd": 37, "period": "month"},
        ],
    },
}


def all_usd_prices():
    return [p["usd"] for s in PLANS.values() for p in s["plans"] if p.get("usd")]
