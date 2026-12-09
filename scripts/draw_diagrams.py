"""Hand-drawn architecture diagrams for this repository: python scripts/draw_diagrams.py

Writes docs/diagrams/sketch-*.svg. Edit the specs here, never the SVGs. Output is deterministic.
"""

from pathlib import Path

from sketch import write_all

OUT = Path(__file__).resolve().parents[1] / "docs" / "diagrams"

CHECKS = [
    ("Gateway up?", "gateway_unavailable"),
    ("Token valid on the lab clock?", "credential_rejected"),
    ("Audience is this server?", "audience_mismatch"),
    ("Registry up · identity active\n· same tenant?", "registry_unavailable · identity_revoked\nidentity_inactive · tenant_forbidden"),
    ("Tool in catalog · scope matches?", "denied · policy_review_required"),
    ("Policy (default-deny Rego) permits?", "denied · policy_unavailable"),
    ("Sensitive tool: live grant\napproved by another human?", "approval_required · grant_expired\ngrant_revoked · self_approval"),
]
grid = []
for i, (check, stop) in enumerate(CHECKS, 1):
    grid += [(f"c{i}", check, None, "orange" if i == 7 else "yellow"), (f"r{i}", stop, None, "red")]
grid += [("ok", "permit / grant_permit", "mint 60 s credential → mock", "green"),
         ("au", "audit", "every permit and every stop", "purple")]

DIAGRAMS = {
    "sketch-architecture": {
        "title": "MCP security gateway: the enforced path",
        "subtitle": "In-process lab. SYN-TENANT-CEDAR is synthetic. Dashed boxes were not run or not contacted.",
        "rows": [
            {"groups": [
                {"label": "Workload identities (Ed25519 JWT, in-memory issuer)", "color": "blue", "frac": 3, "cols": 3,
                 "boxes": [
                     ("lg", "SYN-AGENT-LANGGRAPH", "inventory.query\nruntime not started", "blue"),
                     ("go", "SYN-AGENT-GO", "inventory.query\nmaintenance.apply", "blue"),
                     ("ta", "SYN-AGENT-TESTAUTO", "test.ping", "blue")]},
                {"label": "Humans", "color": "gray", "frac": 1.1, "cols": 1, "boxes": [
                    ("ada", "ADA", "registry-admin · reviews policy", "white"),
                    ("kiran", "KIRAN", "approver (JULES may not\napprove own request)", "white")]},
            ]},
            {"label": "Gateway call order: a miss returns a reason, writes audit, leaves the mock uncalled",
             "color": "ink", "chain": True, "boxes": [
                 ("tok", "1 Token", "signature · lab clock", "yellow"),
                 ("idn", "2 Identity", "audience · registry\ntenant · status", "yellow"),
                 ("dec", "3 Decide", "catalog scope\ndefault-deny Rego", "yellow"),
                 ("apr", "4 Approval", "sensitive tools need\na 300 s grant", "orange"),
                 ("fwd", "5 Forward", "new JWT, 60 s\none server · one tool", "green")]},
            {"groups": [
                {"label": "Evidence", "color": "purple", "frac": 1, "cols": 1, "boxes": [
                    ("aud", "Audit collector", "every permit and stop", "purple"),
                    ("tel", "Spans + metrics", "kept in memory", "purple")]},
                {"label": "Approved MCP servers (in-process)", "color": "green", "frac": 2, "cols": 2, "boxes": [
                    ("inv", "SYN-MCP-INVENTORY", "inventory.query · read\ntest.ping", "green"),
                    ("adm", "SYN-MCP-ADMIN", "inventory.admin · denied\nmaintenance.apply · grant", "green")]},
            ]},
            {"label": "Not run / not contacted", "color": "gray", "fill": "white", "dash": "6 5", "boxes": [
                ("p1", "Project 1 control plane", "contract b1294e2 only"),
                ("oidc", "OIDC · SPIRE", "not contacted"),
                ("otlp", "OTLP collector", "not contacted"),
                ("k8s", "Docker · Kubernetes", "no image, no apply")]},
        ],
        "edges": [
            ("lg", "@down"), ("go", "@down", "tool call"), ("ta", "@down"),
            ("kiran", "apr", "approves grant", {"dash": "6 5"}),
            ("tok", "aud", "audit"),
            ("fwd", "adm", "delegated credential"),
        ],
        "notes": ["Fail closed: gateway, registry or policy down → *_unavailable, and protected mock calls stay at 0."],
    },
    "sketch-decisions": {
        "title": "Every stop the gateway can return",
        "subtitle": "Checks run top to bottom (internal/mcp/proxy.go). The first failing check ends the call with its reason.",
        "rows": [{"label": None, "cols": 2, "boxes": grid}],
        "edges": [(f"c{i}", f"c{i + 1}") for i in range(1, 7)] + [("c7", "ok", "yes"), ("ok", "au")]
                 + [(f"c{i}", f"r{i}", "no") for i in range(1, 8)],
    },
}

if __name__ == "__main__":
    write_all(DIAGRAMS, OUT)
