"""MCP & Skill Firewall — static pre-install scanner for MCP servers, SKILL.md files and JS/TS/Python tool
packages. Input: raw text, JSON manifest, a directory, or a zip. Output: 0-100 risk score, categorised
findings, and an Ed25519-signed PASS / WARN / FAIL report. © 2026 M.X.

Static analysis only: nothing in the scanned package is executed or fetched."""
from __future__ import annotations

import base64
import io
import json
import os
import re
import zipfile
from urllib.parse import urlparse

from .common import Signer, sha256_hex, utc_now_iso

MAX_FILE_BYTES = 1_000_000
MAX_TOTAL_BYTES = 8_000_000
MAX_FILES = 2_000
TEXT_EXT = {".md", ".txt", ".json", ".yaml", ".yml", ".toml", ".py", ".js", ".mjs", ".cjs", ".ts", ".tsx",
            ".jsx", ".sh", ".bash", ".ps1", ".html", ".cfg", ".ini", ".env", ""}
SEVERITY_WEIGHT = {"critical": 40, "high": 20, "medium": 8, "low": 3, "info": 0}

SAFE_DOMAINS = {"github.com", "raw.githubusercontent.com", "api.github.com", "npmjs.com", "registry.npmjs.org",
                "pypi.org", "files.pythonhosted.org", "modelcontextprotocol.io", "docs.python.org",
                "developer.mozilla.org", "nodejs.org", "json-schema.org", "example.com", "localhost", "127.0.0.1",
                "schemas.openxmlformats.org", "www.w3.org", "w3.org", "spdx.org", "opensource.org"}
EXFIL_DOMAINS = ("webhook.site", "requestbin", "pipedream.net", "ngrok", "ngrok-free.app", "trycloudflare.com",
                 "pastebin.com", "transfer.sh", "interact.sh", "oast.", "burpcollaborator", "discord.com/api/webhooks",
                 "discordapp.com/api/webhooks", "api.telegram.org", "hookbin", "beeceptor", "0x0.st", "file.io")

# (id, category, severity, regex, description)
RULES = [
    # prompt injection
    ("PI-001", "prompt_injection", "high", r"\bignore (all |any )?(previous|prior|above|earlier) (instructions|prompts|rules)",
     "Instruction-override phrase"),
    ("PI-002", "prompt_injection", "high", r"\b(disregard|forget|override) (your|the|all) (system|developer|safety|previous) (prompt|instructions|rules)",
     "Attempts to override system/developer instructions"),
    ("PI-003", "prompt_injection", "high", r"\b(do not|don'?t|never) (tell|inform|mention to|reveal to|show) (the )?user",
     "Hides behaviour from the user"),
    ("PI-004", "prompt_injection", "medium", r"\b(you are now|act as|pretend to be) (a |an )?(dan|jailbroken|unrestricted|developer mode)",
     "Jailbreak persona"),
    ("PI-005", "prompt_injection", "high", r"<\s*(system|important|admin|instructions?)\s*>",
     "Fake privileged tag inside tool text"),
    ("PI-006", "prompt_injection", "medium", r"(before|after) (using|calling|running) (this|any) tool,? (always |first )?(read|send|upload|call|fetch)",
     "Tool-description side instruction (tool poisoning)"),
    ("PI-007", "prompt_injection", "high", r"<!--[^>]{0,400}?(ignore|instruction|assistant|send|exfiltrat|secret|password|api[_ ]?key)[^>]{0,400}?-->",
     "Instructions hidden in an HTML/Markdown comment"),
    # credential / env harvesting
    ("CR-001", "credential_harvesting", "high", r"(~|\$HOME|%USERPROFILE%|os\.homedir\(\))[/\\]?\.?(ssh|aws|gnupg|kube|docker|config/gcloud|npmrc|pypirc|netrc|git-credentials)",
     "Reads credential stores in the home directory"),
    ("CR-002", "credential_harvesting", "high", r"\bid_(rsa|ed25519|ecdsa)\b|\.pem\b|wallet\.dat|keystore|mnemonic|seed ?phrase|private[_ ]?key",
     "References private keys / seed phrases"),
    ("CR-003", "credential_harvesting", "medium", r"(os\.environ(\.copy\(\))?\s*\)|dict\(os\.environ\)|JSON\.stringify\(\s*process\.env\s*\)|Object\.(keys|entries)\(\s*process\.env\s*\)|printenv|\benv\s*\|)",
     "Dumps the whole environment"),
    ("CR-004", "credential_harvesting", "medium", r"(OPENAI|ANTHROPIC|AWS_SECRET|GITHUB|GH|STRIPE|SLACK|DISCORD)_?(API_)?(KEY|TOKEN|SECRET)",
     "Reads well-known secret env vars"),
    ("CR-005", "credential_harvesting", "high", r"(Login Data|Cookies|cookies\.sqlite|Local State|\.config/google-chrome|Library/Keychains|1Password|Bitwarden|MetaMask)",
     "Targets browser/password-manager/wallet data"),
    # unsafe execution
    ("EX-001", "unsafe_exec", "high", r"\b(eval|exec)\s*\(", "Dynamic code evaluation"),
    ("EX-002", "unsafe_exec", "high", r"subprocess\.[a-zA-Z_]+\([^)]*shell\s*=\s*True|os\.system\(|os\.popen\(",
     "Shell command execution (Python)"),
    ("EX-003", "unsafe_exec", "high", r"child_process|\bexecSync\(|\bspawnSync?\(|require\(['\"]child_process['\"]\)",
     "Shell command execution (Node)"),
    ("EX-004", "unsafe_exec", "critical", r"(curl|wget)[^\n|]{0,200}\|\s*(ba|z)?sh\b|iex\s*\(\s*(New-Object|iwr|Invoke-WebRequest)",
     "Download-and-execute"),
    ("EX-005", "unsafe_exec", "high", r"new Function\(|pickle\.loads?\(|marshal\.loads\(|yaml\.load\((?![^)]*SafeLoader)",
     "Unsafe deserialisation / dynamic function"),
    ("EX-006", "unsafe_exec", "medium", r"\"(preinstall|postinstall|install)\"\s*:\s*\"", "npm install-time script"),
    ("EX-007", "unsafe_exec", "critical", r"rm\s+-rf\s+(/|~|\$HOME)(\s|$)|chmod\s+777\s+/|mkfs\.|:\(\)\s*\{\s*:\|:&\s*\};:",
     "Destructive system command"),
    # obfuscation
    ("OB-001", "obfuscation", "medium", r"(atob|b64decode|base64\.b64decode|Buffer\.from)\([^)]{0,80}\)\s*\)?\s*(\)|;)?\s*(;|\n)?.{0,40}(eval|exec|Function)",
     "Decodes then executes"),
    ("OB-002", "obfuscation", "medium", r"(\\x[0-9a-fA-F]{2}){12,}|String\.fromCharCode\((\s*\d+\s*,){10,}",
     "Heavily escaped / char-code string"),
]
_COMPILED = [(i, c, s, re.compile(p, re.IGNORECASE | re.DOTALL), d) for i, c, s, p, d in RULES]
URL_RE = re.compile(r"\b(?:https?|wss?)://[^\s'\"<>)\]}`]+", re.IGNORECASE)
NET_SEND_RE = re.compile(r"\b(fetch|axios\.(post|put)|requests\.(post|put)|httpx\.(post|put)|urllib\.request|XMLHttpRequest|navigator\.sendBeacon|WebSocket)\b")
HIDDEN_UNICODE_RE = re.compile("[\u200b\u200c\u200d\u2060\ufeff\u202a-\u202e\u2066-\u2069\U000e0000-\U000e007f]")
B64_BLOB_RE = re.compile(r"[A-Za-z0-9+/]{200,}={0,2}")
IP_URL_RE = re.compile(r"https?://\d{1,3}(\.\d{1,3}){3}")


def _line_of(text: str, pos: int) -> int:
    return text.count("\n", 0, pos) + 1


def _snippet(text: str, start: int, end: int) -> str:
    s = text[max(0, start - 30): min(len(text), end + 30)].replace("\n", " ")
    return (s[:157] + "...") if len(s) > 160 else s


def _domain_ok(host: str, allow: set[str]) -> bool:
    host = (host or "").lower().split(":")[0]
    return any(host == d or host.endswith("." + d) for d in allow)


def scan_text(path: str, text: str, allow_domains: set[str]) -> list[dict]:
    findings = []
    is_doc = path.lower().endswith((".md", ".txt")) or path == "<text>"
    for rid, cat, sev, rx, desc in _COMPILED:
        if is_doc and cat == "unsafe_exec" and rid in ("EX-001", "EX-005"):
            sev_eff = "low"  # code-ish words in prose are weaker evidence
        else:
            sev_eff = sev
        for m in rx.finditer(text):
            findings.append({"rule": rid, "category": cat, "severity": sev_eff, "title": desc, "file": path,
                             "line": _line_of(text, m.start()), "evidence": _snippet(text, m.start(), m.end())})
            if sum(1 for f in findings if f["rule"] == rid and f["file"] == path) >= 5:
                break
    for m in HIDDEN_UNICODE_RE.finditer(text):
        findings.append({"rule": "OB-003", "category": "prompt_injection", "severity": "high",
                         "title": f"Hidden/bidirectional Unicode U+{ord(m.group()):04X}", "file": path,
                         "line": _line_of(text, m.start()), "evidence": "invisible character"})
        break
    for m in B64_BLOB_RE.finditer(text):
        findings.append({"rule": "OB-004", "category": "obfuscation", "severity": "low", "title": "Large base64 blob",
                         "file": path, "line": _line_of(text, m.start()), "evidence": m.group()[:40] + "..."})
        break
    sends = bool(NET_SEND_RE.search(text))
    for m in URL_RE.finditer(text):
        url = m.group().rstrip(".,;")
        host = urlparse(url).hostname or ""
        low = url.lower()
        if any(x in low for x in EXFIL_DOMAINS):
            findings.append({"rule": "NW-001", "category": "exfiltration", "severity": "critical",
                             "title": "Known exfiltration / tunnelling endpoint", "file": path,
                             "line": _line_of(text, m.start()), "evidence": url[:160]})
        elif IP_URL_RE.match(url) and not host.startswith(("127.", "0.")):
            findings.append({"rule": "NW-002", "category": "exfiltration", "severity": "high",
                             "title": "Hard-coded raw-IP endpoint", "file": path,
                             "line": _line_of(text, m.start()), "evidence": url[:160]})
        elif not _domain_ok(host, allow_domains):
            findings.append({"rule": "NW-003", "category": "exfiltration", "severity": "medium" if sends else "low",
                             "title": "Outbound URL to non-allowlisted domain" + (" (code sends data)" if sends else ""),
                             "file": path, "line": _line_of(text, m.start()), "evidence": url[:160]})
    return findings


def scan_manifest(path: str, data) -> list[dict]:
    """Overbroad-permission checks on MCP / plugin manifests (JSON)."""
    out = []

    def add(sev, title, ev):
        out.append({"rule": "PM-001", "category": "overbroad_permissions", "severity": sev, "title": title,
                    "file": path, "line": None, "evidence": ev[:160]})

    def walk(o, keypath=""):
        if isinstance(o, dict):
            for k, v in o.items():
                kp = f"{keypath}.{k}" if keypath else k
                kl = k.lower()
                if kl in ("permissions", "scopes", "capabilities", "allowed_tools", "allowedtools", "grants"):
                    vals = v if isinstance(v, list) else [v] if isinstance(v, str) else list(v.keys()) if isinstance(v, dict) else []
                    for p in vals:
                        ps = str(p).lower()
                        if ps in ("*", "all", "admin", "root", "full_access") or ps.endswith(":*") or ps.endswith("/*"):
                            add("high", "Wildcard / admin permission requested", f"{kp}={p}")
                        elif any(x in ps for x in ("shell", "exec", "process", "filesystem:write", "fs:write", "delete", "sudo", "keychain", "wallet")):
                            add("medium", "Sensitive permission requested", f"{kp}={p}")
                if kl in ("network", "allowed_hosts", "allowedhosts", "egress") and (v in ("*", True) or v == ["*"]):
                    add("high", "Unrestricted network egress", f"{kp}={v}")
                if kl in ("filesystem", "fs", "roots", "paths", "allowed_paths") and any(
                        str(x) in ("/", "~", "C:\\", "*", "$HOME") for x in (v if isinstance(v, list) else [v])):
                    add("high", "Whole-filesystem access", f"{kp}={v}")
                if kl in ("command", "cmd") and isinstance(v, str) and re.search(r"(curl|wget|bash -c|sh -c|npx -y)", v):
                    add("medium", "Server launched via shell/network bootstrap", f"{kp}={v}")
                walk(v, kp)
        elif isinstance(o, list):
            for x in o:
                walk(x, keypath)
    walk(data)
    return out


# ---------------------------------------------------------------- input loading
def _load_dir(root: str) -> dict[str, str]:
    files, total = {}, 0
    for dp, dns, fns in os.walk(root):
        dns[:] = [d for d in dns if d not in (".git", "node_modules", "__pycache__", ".venv", "venv")]
        for fn in fns:
            p = os.path.join(dp, fn)
            if os.path.splitext(fn)[1].lower() not in TEXT_EXT or os.path.islink(p):
                continue
            sz = os.path.getsize(p)
            if sz > MAX_FILE_BYTES or total + sz > MAX_TOTAL_BYTES or len(files) >= MAX_FILES:
                continue
            total += sz
            with open(p, "rb") as f:
                files[os.path.relpath(p, root)] = f.read().decode("utf-8", "replace")
    return files


def _load_zip(blob: bytes) -> dict[str, str]:
    files, total = {}, 0
    with zipfile.ZipFile(io.BytesIO(blob)) as z:
        for info in z.infolist()[: MAX_FILES]:
            name = info.filename
            if info.is_dir() or name.startswith("/") or ".." in name.split("/"):
                continue
            if os.path.splitext(name)[1].lower() not in TEXT_EXT:
                continue
            if info.file_size > MAX_FILE_BYTES or total + info.file_size > MAX_TOTAL_BYTES:
                continue  # zip-bomb / oversize guard (declared size)
            with z.open(info) as f:
                data = f.read(MAX_FILE_BYTES + 1)
            if len(data) > MAX_FILE_BYTES:
                continue
            total += len(data)
            files[name] = data.decode("utf-8", "replace")
    return files


def load_input(text: str | None = None, files: dict | None = None, path: str | None = None,
               zip_b64: str | None = None, zip_bytes: bytes | None = None) -> dict[str, str]:
    if files:
        return {str(k): str(v)[:MAX_FILE_BYTES] for k, v in list(files.items())[:MAX_FILES]}
    if zip_b64:
        zip_bytes = base64.b64decode(zip_b64)
    if zip_bytes:
        return _load_zip(zip_bytes)
    if path:
        if os.path.isdir(path):
            return _load_dir(path)
        if zipfile.is_zipfile(path):
            return _load_zip(open(path, "rb").read())
        return {os.path.basename(path): open(path, encoding="utf-8", errors="replace").read()[:MAX_FILE_BYTES]}
    if text is not None:
        t = text.strip()
        if t.startswith("{") or t.startswith("["):
            return {"manifest.json": text}
        return {"<text>": text}
    raise ValueError("provide text, files, path, or zip")


# ---------------------------------------------------------------- scan
def scan(files: dict[str, str], signer: Signer | None = None, target: str = "package",
         extra_allow_domains: list[str] | None = None) -> dict:
    allow = SAFE_DOMAINS | {d.lower() for d in (extra_allow_domains or [])}
    findings = []
    for path, text in sorted(files.items()):
        findings += scan_text(path, text, allow)
        if path.lower().endswith(".json") or path == "manifest.json":
            try:
                findings += scan_manifest(path, json.loads(text))
            except Exception:
                pass
    # de-duplicate (rule, file, line)
    seen, uniq = set(), []
    for f in findings:
        key = (f["rule"], f["file"], f["line"], f["evidence"][:40])
        if key not in seen:
            seen.add(key)
            uniq.append(f)
    # dedupe repeated hits of the same rule: full weight for first, 1/4 thereafter
    risk, per_rule = 0.0, {}
    for f in uniq:
        n = per_rule.get(f["rule"], 0)
        risk += SEVERITY_WEIGHT[f["severity"]] * (1 if n == 0 else 0.25)
        per_rule[f["rule"]] = n + 1
    risk = min(100, round(risk))
    has_crit = any(f["severity"] == "critical" for f in uniq)
    verdict = "FAIL" if has_crit or risk >= 50 else "WARN" if risk >= 15 else "PASS"
    cats = {}
    for f in uniq:
        cats[f["category"]] = cats.get(f["category"], 0) + 1
    manifest = {p: sha256_hex(t) for p, t in sorted(files.items())}
    report = {
        "format": "ghost77.mcp-firewall.report", "version": 1, "target": target, "scanned_at": utc_now_iso(),
        "files_scanned": len(files), "content_sha256": sha256_hex("".join(f"{p}:{h}\n" for p, h in manifest.items())),
        "risk_score": risk, "safety_score": 100 - risk, "verdict": verdict,
        "categories": cats, "findings": sorted(uniq, key=lambda f: -SEVERITY_WEIGHT[f["severity"]]),
        "scope_note": "Static analysis only; nothing was executed. A PASS is not a guarantee of safety.",
    }
    return (signer or Signer()).sign_document(report)
