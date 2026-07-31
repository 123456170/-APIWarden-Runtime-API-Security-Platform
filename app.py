"""
APIWarden – Runtime API Security Platform (offline demo)
Fully self-contained Streamlit application.
"""

import streamlit as st
import pandas as pd
import numpy as np
import plotly.express as px
import plotly.graph_objects as go
from datetime import datetime, timedelta
import random
import hashlib
import yaml
import json
import re
from collections import defaultdict, deque
from typing import Dict, List, Tuple, Any

# ---------------------------------------------------------------------------
# Synthetic data & declared schema
# ---------------------------------------------------------------------------

DECLARED_SCHEMA = {
    "openapi": "3.0.0",
    "paths": {
        "/api/v1/users": {
            "get": {"parameters": [{"name": "limit", "schema": {"type": "integer"}}],
                    "responses": {"200": {"schema": {"type": "array", "items": {"type": "object",
                        "properties": {"id": {"type": "integer"}, "email": {"type": "string"}, "name": {"type": "string"}}}}}}},
            "post": {"requestBody": {"schema": {"type": "object", "properties": {
                "email": {"type": "string"}, "password": {"type": "string"}, "name": {"type": "string"}}}}}
        },
        "/api/v1/users/{id}": {
            "get": {"parameters": [{"name": "id", "schema": {"type": "integer"}}],
                    "responses": {"200": {"schema": {"type": "object", "properties": {
                        "id": {"type": "integer"}, "email": {"type": "string"}, "name": {"type": "string"},
                        "ssn": {"type": "string"}  # intentionally sensitive
                    }}}}},
            "put": {"parameters": [{"name": "id", "schema": {"type": "integer"}}]},
            "delete": {"parameters": [{"name": "id", "schema": {"type": "integer"}}]}
        },
        "/api/v1/orders": {
            "get": {"parameters": [{"name": "user_id", "schema": {"type": "integer"}}]},
            "post": {}
        },
        "/api/v1/orders/{id}": {
            "get": {"parameters": [{"name": "id", "schema": {"type": "integer"}}]},
        },
        "/api/v1/auth/login": {
            "post": {"requestBody": {"schema": {"type": "object", "properties": {
                "email": {"type": "string"}, "password": {"type": "string"}}}}}
        },
        "/api/v1/payments": {
            "post": {"requestBody": {"schema": {"type": "object", "properties": {
                "card_number": {"type": "string"}, "cvv": {"type": "string"}, "amount": {"type": "number"}}}}}
        },
        # intentionally missing /api/v2/... and /internal/... to create shadow/zombie
    }
}

SENSITIVE_PATTERNS = {
    "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
    "email": r"[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}",
    "card": r"\b(?:4[0-9]{12}(?:[0-9]{3})?|5[1-5][0-9]{14}|3[47][0-9]{13})\b",
    "cvv": r"\b\d{3,4}\b",
    "password": r"(?i)password|passwd|pwd",
    "token": r"(?i)bearer\s+[a-zA-Z0-9\-._~+/]+=*",
}

AUTH_STRENGTH = {
    "/api/v1/users": "none",
    "/api/v1/users/{id}": "jwt",
    "/api/v1/orders": "jwt",
    "/api/v1/orders/{id}": "jwt+scope",
    "/api/v1/auth/login": "none",
    "/api/v1/payments": "jwt+mfa",
    "/api/v2/users": "none",          # shadow
    "/internal/admin/metrics": "none", # shadow / zombie candidate
}

# ---------------------------------------------------------------------------
# Core engines
# ---------------------------------------------------------------------------

class PassiveDiscovery:
    def __init__(self, declared: dict):
        self.declared = set()
        for path, methods in declared.get("paths", {}).items():
            for method in methods:
                self.declared.add((method.upper(), path))

    def classify(self, observed: List[Tuple[str, str]]) -> Dict[str, List]:
        known, shadow, deprecated, zombie = [], [], [], []
        seen = set()
        for method, path in observed:
            key = (method.upper(), self._normalize(path))
            seen.add(key)
            if key in self.declared:
                known.append(key)
            else:
                shadow.append(key)
        # simple zombie heuristic: declared but never observed in this window
        for d in self.declared:
            if d not in seen:
                zombie.append(d)
        return {"known": known, "shadow": shadow, "deprecated": [], "zombie": zombie}

    def _normalize(self, path: str) -> str:
        # turn /api/v1/users/123 → /api/v1/users/{id}
        return re.sub(r"/\d+", "/{id}", path)


class SchemaDriftDetector:
    def __init__(self, declared: dict):
        self.declared_fields = self._extract_fields(declared)

    def _extract_fields(self, schema: dict) -> Dict[str, set]:
        fields = defaultdict(set)
        for path, methods in schema.get("paths", {}).items():
            for method, detail in methods.items():
                # request
                props = detail.get("requestBody", {}).get("schema", {}).get("properties", {})
                for p in props:
                    fields[f"{method.upper()} {path}"].add(p)
                # response
                resp = detail.get("responses", {}).get("200", {}).get("schema", {})
                if resp.get("type") == "array":
                    props = resp.get("items", {}).get("properties", {})
                else:
                    props = resp.get("properties", {})
                for p in props:
                    fields[f"{method.upper()} {path}"].add(p)
        return fields

    def detect(self, observed_payloads: Dict[str, List[dict]]) -> List[dict]:
        findings = []
        for endpoint, payloads in observed_payloads.items():
            declared = self.declared_fields.get(endpoint, set())
            observed = set()
            for p in payloads:
                if isinstance(p, dict):
                    observed.update(p.keys())
            new_fields = observed - declared
            removed = declared - observed
            for f in new_fields:
                severity = "HIGH" if any(re.search(pat, f, re.I) for pat in SENSITIVE_PATTERNS) else "MEDIUM"
                findings.append({
                    "endpoint": endpoint,
                    "type": "new_field",
                    "field": f,
                    "severity": severity,
                    "score": 80 if severity == "HIGH" else 40
                })
            for f in removed:
                findings.append({
                    "endpoint": endpoint,
                    "type": "removed_field",
                    "field": f,
                    "severity": "LOW",
                    "score": 20
                })
        return sorted(findings, key=lambda x: -x["score"])


class BehavioralAbuseEngine:
    """Hybrid rule + lightweight statistical detector."""
    def __init__(self):
        self.client_history = defaultdict(lambda: deque(maxlen=200))
        self.token_usage = defaultdict(list)

    def ingest(self, client_id: str, method: str, path: str, headers: dict, ts: datetime):
        self.client_history[client_id].append({
            "method": method, "path": path, "ts": ts,
            "auth": headers.get("Authorization", "")[:32]
        })
        token = headers.get("Authorization")
        if token:
            self.token_usage[token].append((client_id, ts))

    def score(self, client_id: str) -> Dict[str, Any]:
        hist = list(self.client_history[client_id])
        if len(hist) < 5:
            return {"score": 0, "flags": []}

        flags = []
        score = 0

        # 1. Credential stuffing (many login failures / high login velocity)
        logins = [h for h in hist if "/auth/login" in h["path"]]
        if len(logins) > 8:
            flags.append("credential_stuffing")
            score += 40

        # 2. Token replay (same token used by multiple clients)
        tokens = set(h["auth"] for h in hist if h["auth"])
        for t in tokens:
            users = set(u for u, _ in self.token_usage.get(t, []))
            if len(users) > 1:
                flags.append("token_replay")
                score += 50

        # 3. BOLA / IDOR probing (sequential numeric IDs)
        ids = []
        for h in hist:
            m = re.search(r"/(\d+)$", h["path"])
            if m:
                ids.append(int(m.group(1)))
        if len(ids) > 6:
            diffs = np.diff(sorted(ids))
            if np.median(diffs) == 1:
                flags.append("bola_idor_probing")
                score += 45

        # 4. Scraping (high path diversity + sustained velocity under classic rate limits)
        paths = set(h["path"] for h in hist)
        window = (hist[-1]["ts"] - hist[0]["ts"]).total_seconds() or 1
        rps = len(hist) / window
        if len(paths) > 12 and 0.5 < rps < 4:  # under naive 5 rps limit
            flags.append("scraping")
            score += 35

        # Statistical velocity z-score (simple)
        if len(hist) > 20:
            intervals = [(hist[i]["ts"] - hist[i-1]["ts"]).total_seconds() for i in range(1, len(hist))]
            if intervals:
                z = (np.mean(intervals) - 2.0) / (np.std(intervals) + 1e-6)
                if z < -2:
                    flags.append("anomalous_velocity")
                    score += 20

        return {"score": min(score, 100), "flags": list(set(flags))}


class SensitiveExposureScanner:
    def scan(self, responses: List[dict], auth_map: dict) -> List[dict]:
        findings = []
        for r in responses:
            path = r["path"]
            body = str(r.get("body", ""))
            auth = auth_map.get(path, "none")
            for name, pat in SENSITIVE_PATTERNS.items():
                if re.search(pat, body):
                    risk = 90 if auth in ("none", "basic") else 60 if auth == "jwt" else 30
                    findings.append({
                        "endpoint": path,
                        "sensitive_type": name,
                        "auth_strength": auth,
                        "risk": risk,
                        "snippet": body[:80]
                    })
        return sorted(findings, key=lambda x: -x["risk"])


class RiskModel:
    def score_endpoint(self, exposure: float, sensitivity: float, auth_strength: str) -> float:
        auth_penalty = {"none": 1.0, "basic": 0.8, "jwt": 0.5, "jwt+scope": 0.3, "jwt+mfa": 0.1}.get(auth_strength, 0.7)
        return min(100, exposure * 0.4 + sensitivity * 0.4 + auth_penalty * 100 * 0.2)


class AdaptivePolicyEngine:
    def __init__(self, config: dict):
        self.config = config
        self.audit = []

    def evaluate(self, client_id: str, abuse_score: float) -> str:
        action = "allow"
        for rule in self.config.get("rules", []):
            if abuse_score >= rule["threshold"]:
                action = rule["action"]
                break
        self.audit.append({
            "ts": datetime.utcnow().isoformat(),
            "client_id": client_id,
            "score": abuse_score,
            "action": action
        })
        return action


# ---------------------------------------------------------------------------
# Synthetic traffic generator
# ---------------------------------------------------------------------------

def generate_traffic(n: int = 400) -> pd.DataFrame:
    methods = ["GET", "POST", "PUT", "DELETE"]
    clients = [f"client_{i:03d}" for i in range(30)]
    paths = [
        "/api/v1/users", "/api/v1/users/42", "/api/v1/users/43",
        "/api/v1/orders", "/api/v1/orders/1001",
        "/api/v1/auth/login", "/api/v1/payments",
        "/api/v2/users", "/internal/admin/metrics",  # shadow
        "/api/v1/users/999", "/api/v1/users/1000", "/api/v1/users/1001",  # BOLA
    ]
    rows = []
    base = datetime.utcnow() - timedelta(hours=2)
    for i in range(n):
        client = random.choice(clients)
        method = random.choice(methods)
        path = random.choice(paths)
        # inject some attack patterns
        if client == "client_007" and i % 3 == 0:
            path = f"/api/v1/users/{1000 + (i % 20)}"
            method = "GET"
        if client == "client_013":
            path = "/api/v1/auth/login"
            method = "POST"
        ts = base + timedelta(seconds=i * random.uniform(0.3, 2.5))
        headers = {"Authorization": f"Bearer tok_{client}" if random.random() > 0.3 else ""}
        if client == "client_021":  # token replay
            headers["Authorization"] = "Bearer tok_shared_replay"
        body = {}
        if "login" in path:
            body = {"email": f"user{i}@evil.com", "password": "guess"}
        elif "payments" in path:
            body = {"card_number": "4111111111111111", "cvv": "123", "amount": 99.0}
        elif "users" in path and method == "GET":
            body = {"id": 42, "email": "alice@corp.com", "name": "Alice", "ssn": "123-45-6789"}
        rows.append({
            "ts": ts,
            "client_id": client,
            "method": method,
            "path": path,
            "headers": json.dumps(headers),
            "payload": json.dumps(body),
            "status": random.choice([200, 200, 200, 401, 403, 404])
        })
    return pd.DataFrame(rows)


# ---------------------------------------------------------------------------
# Unit tests (embedded)
# ---------------------------------------------------------------------------

def run_unit_tests() -> str:
    results = []
    # Drift detector
    det = SchemaDriftDetector(DECLARED_SCHEMA)
    observed = {
        "GET /api/v1/users/{id}": [{"id": 1, "email": "a@b.com", "phone": "555-1234"}],  # new field
        "POST /api/v1/users": [{"email": "x", "password": "y"}]
    }
    findings = det.detect(observed)
    assert any(f["type"] == "new_field" and f["field"] == "phone" for f in findings), "new field missed"
    results.append("✓ SchemaDriftDetector new-field detection")

    # Abuse engine
    eng = BehavioralAbuseEngine()
    now = datetime.utcnow()
    for i in range(12):
        eng.ingest("attacker", "POST", "/api/v1/auth/login", {}, now + timedelta(seconds=i))
    s = eng.score("attacker")
    assert "credential_stuffing" in s["flags"], "credential stuffing missed"
    results.append("✓ BehavioralAbuseEngine credential stuffing")

    # sequential IDOR
    eng2 = BehavioralAbuseEngine()
    for i in range(10):
        eng2.ingest("prober", "GET", f"/api/v1/users/{100+i}", {}, now + timedelta(seconds=i*2))
    s2 = eng2.score("prober")
    assert "bola_idor_probing" in s2["flags"], "BOLA missed"
    results.append("✓ BehavioralAbuseEngine BOLA/IDOR")

    results.append("All unit tests passed.")
    return "\n".join(results)


# ---------------------------------------------------------------------------
# Streamlit UI
# ---------------------------------------------------------------------------

st.set_page_config(page_title="APIWarden", page_icon="🛡️", layout="wide")
st.title("🛡️ APIWarden – Runtime API Security Platform")
st.caption("Offline FAANG-scale demo • Passive discovery • Schema drift • Behavioral abuse • Risk scoring • Adaptive response")

# Sidebar controls
with st.sidebar:
    st.header("Controls")
    n_events = st.slider("Synthetic events", 100, 1000, 400, 50)
    if st.button("🔄 Regenerate traffic"):
        st.session_state.df = generate_traffic(n_events)
    if "df" not in st.session_state:
        st.session_state.df = generate_traffic(n_events)
    df = st.session_state.df

    st.divider()
    st.subheader("Adaptive Policy (YAML)")
    default_policy = """
rules:
  - threshold: 80
    action: block
  - threshold: 50
    action: step_up
  - threshold: 30
    action: throttle
  - threshold: 0
    action: allow
"""
    policy_yaml = st.text_area("Policy", default_policy, height=180)
    try:
        policy_cfg = yaml.safe_load(policy_yaml)
    except Exception as e:
        st.error(f"YAML error: {e}")
        policy_cfg = {"rules": []}

    if st.button("Run unit tests"):
        st.code(run_unit_tests())

# ---------- Pipeline ----------
discovery = PassiveDiscovery(DECLARED_SCHEMA)
observed_endpoints = list(zip(df["method"], df["path"]))
classification = discovery.classify(observed_endpoints)

# Drift
drift_det = SchemaDriftDetector(DECLARED_SCHEMA)
obs_payloads = defaultdict(list)
for _, row in df.iterrows():
    try:
        payload = json.loads(row["payload"])
        key = f"{row['method']} {discovery._normalize(row['path'])}"
        obs_payloads[key].append(payload)
    except Exception:
        pass
drift_findings = drift_det.detect(obs_payloads)

# Abuse
abuse_eng = BehavioralAbuseEngine()
for _, row in df.iterrows():
    try:
        headers = json.loads(row["headers"])
    except Exception:
        headers = {}
    abuse_eng.ingest(row["client_id"], row["method"], row["path"], headers, row["ts"])

client_scores = {}
for cid in df["client_id"].unique():
    client_scores[cid] = abuse_eng.score(cid)

# Exposure
scanner = SensitiveExposureScanner()
responses = []
for _, row in df.iterrows():
    if row["status"] == 200:
        try:
            body = json.loads(row["payload"])
        except Exception:
            body = {}
        responses.append({"path": discovery._normalize(row["path"]), "body": body})
exposure_findings = scanner.scan(responses, AUTH_STRENGTH)

# Risk queue
risk_model = RiskModel()
risk_queue = []
for path in set(discovery._normalize(p) for p in df["path"]):
    sens = 80 if any(f["endpoint"] == path for f in exposure_findings) else 20
    auth = AUTH_STRENGTH.get(path, "none")
    exp = 70 if path in [s[1] for s in classification["shadow"]] else 30
    score = risk_model.score_endpoint(exp, sens, auth)
    risk_queue.append({"endpoint": path, "risk": round(score, 1), "auth": auth, "exposure": exp, "sensitivity": sens})
risk_df = pd.DataFrame(risk_queue).sort_values("risk", ascending=False)

# Policy
policy_eng = AdaptivePolicyEngine(policy_cfg)
actions = {cid: policy_eng.evaluate(cid, client_scores[cid]["score"]) for cid in client_scores}

# ---------- Dashboard ----------
tab1, tab2, tab3, tab4, tab5, tab6 = st.tabs([
    "🗺 API Inventory", "📉 Schema Drift", "🚨 Abuse Detection",
    "🔓 Sensitive Exposure", "🎯 Risk Queue", "⚙️ Policy & Audit"
])

with tab1:
    st.subheader("Live API Inventory Map")
    col1, col2, col3, col4 = st.columns(4)
    col1.metric("Known", len(classification["known"]))
    col2.metric("Shadow", len(classification["shadow"]))
    col3.metric("Zombie", len(classification["zombie"]))
    col4.metric("Deprecated", len(classification["deprecated"]))

    inv = []
    for label, items in classification.items():
        for m, p in items:
            inv.append({"method": m, "path": p, "class": label})
    inv_df = pd.DataFrame(inv)
    if not inv_df.empty:
        fig = px.scatter(inv_df, x="path", y="method", color="class",
                         title="Endpoint Classification", height=400)
        st.plotly_chart(fig, use_container_width=True)
        st.dataframe(inv_df, use_container_width=True)

with tab2:
    st.subheader("Schema Drift Timeline & Findings")
    if drift_findings:
        drift_df = pd.DataFrame(drift_findings)
        st.dataframe(drift_df, use_container_width=True)
        fig = px.bar(drift_df, x="endpoint", y="score", color="severity",
                     title="Drift Severity by Endpoint")
        st.plotly_chart(fig, use_container_width=True)
    else:
        st.info("No drift detected in this window.")

with tab3:
    st.subheader("Active Abuse Campaigns")
    abuse_rows = []
    for cid, res in client_scores.items():
        if res["score"] > 0:
            abuse_rows.append({
                "client_id": cid,
                "score": res["score"],
                "flags": ", ".join(res["flags"]),
                "action": actions.get(cid, "allow")
            })
    abuse_df = pd.DataFrame(abuse_rows).sort_values("score", ascending=False)
    st.dataframe(abuse_df, use_container_width=True)

    if not abuse_df.empty:
        fig = px.bar(abuse_df.head(15), x="client_id", y="score", color="flags",
                     title="Top Abusive Clients")
        st.plotly_chart(fig, use_container_width=True)

with tab4:
    st.subheader("Sensitive Data Exposure")
    if exposure_findings:
        exp_df = pd.DataFrame(exposure_findings)
        st.dataframe(exp_df, use_container_width=True)
    else:
        st.success("No sensitive exposures found under current auth posture.")

with tab5:
    st.subheader("Prioritized Remediation Queue")
    st.dataframe(risk_df, use_container_width=True)
    fig = px.bar(risk_df.head(12), x="endpoint", y="risk", color="auth",
                 title="Risk Score by Endpoint")
    st.plotly_chart(fig, use_container_width=True)

with tab6:
    st.subheader("Adaptive Response Policy & Audit Log")
    st.json(policy_cfg)
    audit_df = pd.DataFrame(policy_eng.audit)
    if not audit_df.empty:
        st.dataframe(audit_df.tail(50), use_container_width=True)
    else:
        st.info("No policy decisions yet.")

st.divider()
st.markdown("""
**Architecture & Threat Model (summary)**  
- **Passive discovery** reconciles observed traffic against declared OpenAPI paths → known / shadow / zombie.  
- **Schema drift** compares observed payload keys vs declared properties; sensitive new fields scored HIGH.  
- **Behavioral abuse** hybrid rules (login velocity, sequential IDs, token multi-use, path diversity under rate limits) + simple statistical velocity.  
- **Exposure scanner** regexes PII/PCI patterns and cross-checks auth strength.  
- **Risk model** linear combination of exposure + sensitivity + auth penalty → prioritized queue.  
- **Policy engine** YAML-driven thresholds → throttle / step-up / block with full audit.  

Threats covered: credential stuffing, token replay, BOLA/IDOR, scraping, schema drift introducing sensitive fields, under-protected sensitive data.  
All data is synthetic; the system runs 100 % offline.
""")