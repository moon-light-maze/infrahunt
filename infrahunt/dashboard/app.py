"""Local FastAPI dashboard (127.0.0.1 only by default)."""
from __future__ import annotations

from pathlib import Path

from fastapi import FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, RedirectResponse
from fastapi.templating import Jinja2Templates

from .. import db
from ..budget import ledger
from ..feedback import burns as burnsmod
from ..workers.registry import catalog
from . import queries

TEMPLATES = Path(__file__).parent / "templates"

EXTRA_METHODS = [
    {"name": "ja4x_local", "technique": "JA4X from stored certificates", "signal_class": "tls_fp", "passive": True, "applies_to": ["certificate"],
     "description": "Compute certificate-generation fingerprints for every cert already in the graph (from CT/VT) — a tool-template pivot with zero host contact. Implemented inside tls_fp/ct_watch."},
    {"name": "spki_reuse", "technique": "SPKI / public-key reuse pivot (crt.sh)", "signal_class": "cert", "passive": True, "applies_to": ["certificate"],
     "description": "Operators copying a key pair between servers are linked by spkisha256 search. Implemented in ct_watch."},
    {"name": "ct_naming_watch", "technique": "Naming-convention CT watches", "signal_class": "cert", "passive": True, "applies_to": ["domain"],
     "description": "Recurring tokens in an actor's cert names become prospective watches (suggested by ct_watch; wire to a Certstream feed for live alerting — suggested future work)."},
    {"name": "port_signature", "technique": "Open-port profile pivot (InternetDB)", "signal_class": "scan", "passive": True, "applies_to": ["ip"],
     "description": "Keyless port-profile as a second signal inside an ASN scope. Implemented in scan_archive."},
    {"name": "wayback_history", "technique": "Wayback CDX page history", "signal_class": "http", "passive": True, "applies_to": ["domain"],
     "description": "Free page-history archive for redirectors. Implemented in http_profile."},
    {"name": "beacon_analysis", "technique": "Behavioral / beacon analysis (RITA, Zeek)", "signal_class": "behavior", "passive": True, "applies_to": [],
     "description": "OUT OF SCOPE for external vantage: needs your own network telemetry. If you deploy a Zeek sensor, RITA scores beaconing from its logs — recommended future addition."},
    {"name": "saas_egress", "technique": "SaaS-as-C2 egress monitoring (LOLC2)", "signal_class": "behavior", "passive": True, "applies_to": [],
     "description": "OUT OF SCOPE for external vantage: dead-drop C2 on trusted services is only visible in victim egress telemetry. LOLC2 catalogs per-transport detection logic."},
    {"name": "ja4_client", "technique": "JA4 client fingerprinting", "signal_class": "tls_fp", "passive": True, "applies_to": [],
     "description": "OUT OF SCOPE for external vantage: fingerprints the implant's outbound TLS at a sensor/proxy you control."},
    {"name": "dnstwist_watch", "technique": "Brand-permutation CT watches (dnstwist)", "signal_class": "cert", "passive": True, "applies_to": ["domain"],
     "description": "Generate typosquat permutations of brands named in a report and watch CT issuance for them — suggested future worker."},
    {"name": "ripe_prefix_history", "technique": "RIPEstat prefix history / abuse contacts", "signal_class": "hosting", "passive": True, "applies_to": ["asn"],
     "description": "Detect re-homing and enrich ASN neighbourhoods; abuse contacts support responsible notification. Partially implemented in asn_cluster."},
]


def create_app() -> FastAPI:
    db.engine()
    app = FastAPI(title="infrahunt", docs_url=None, redoc_url=None)
    tpl = Jinja2Templates(directory=str(TEMPLATES))

    def render(request: Request, name: str, **ctx):
        return tpl.TemplateResponse(request, name, {"counts": queries.summary_counts(), **ctx})

    @app.get("/", response_class=HTMLResponse)
    def index(request: Request):
        return render(request, "index.html", runs=queries.runs())

    @app.get("/runs/{run_id}", response_class=HTMLResponse)
    def run_page(request: Request, run_id: int):
        detail = queries.run_detail(run_id)
        if not detail:
            return RedirectResponse("/")
        return render(request, "run.html", run=detail)

    @app.get("/reports", response_class=HTMLResponse)
    def reports(request: Request):
        from ..sources import registry

        return render(request, "reports.html", reports=registry.list_reports(accepted_only=False))

    @app.get("/reports/{report_id}", response_class=HTMLResponse)
    def report(request: Request, report_id: str):
        page = queries.report_page(report_id)
        if not page:
            return RedirectResponse("/reports")
        return render(request, "report.html", **page)

    @app.get("/findings", response_class=HTMLResponse)
    def findings(request: Request, actor: str | None = None):
        return render(request, "findings.html", findings=queries.findings(actor=actor), actor=actor)

    @app.get("/unattributed", response_class=HTMLResponse)
    def unattributed(request: Request):
        return render(request, "unattributed.html", nodes=queries.unattributed())

    @app.get("/leads", response_class=HTMLResponse)
    def leads(request: Request):
        return render(request, "leads.html", leads=queries.leads())

    @app.get("/hypotheses", response_class=HTMLResponse)
    def hypotheses(request: Request):
        return render(request, "hypotheses.html", hypotheses=queries.hypotheses_page(), burns=burnsmod.open_burns())

    @app.get("/budget", response_class=HTMLResponse)
    def budget(request: Request):
        return render(request, "budget.html", usage=ledger.usage_all())

    @app.get("/methods", response_class=HTMLResponse)
    def methods(request: Request):
        return render(request, "methods.html", workers=catalog(), extras=EXTRA_METHODS)

    @app.get("/graph", response_class=HTMLResponse)
    def graph(request: Request, center: str | None = None, hops: int = 3):
        return render(request, "graph.html", center=center or "", hops=hops)

    @app.get("/api/graph", response_class=JSONResponse)
    def api_graph(center: str | None = None, hops: int = 3):
        return queries.graph_json(center=center, hops=hops)

    @app.get("/node/{node_id:path}", response_class=HTMLResponse)
    def node(request: Request, node_id: str):
        detail = queries.node_detail(node_id)
        if not detail:
            return RedirectResponse("/findings")
        return render(request, "node.html", node=detail)

    @app.post("/node/{node_id:path}/confirm")
    def confirm(node_id: str):
        with db.session() as s:
            n = s.get(db.Node, node_id)
            if n:
                n.status = "confirmed"
        return RedirectResponse(f"/node/{node_id}", status_code=303)

    @app.post("/node/{node_id:path}/benign")
    def mark_benign(node_id: str):
        with db.session() as s:
            n = s.get(db.Node, node_id)
            if n:
                n.status = "benign"
                n.ownership = "benign"
        return RedirectResponse(f"/node/{node_id}", status_code=303)

    @app.post("/leads/{lead_id}/dismiss")
    def dismiss_lead(lead_id: int):
        with db.session() as s:
            l = s.get(db.Lead, lead_id)
            if l:
                l.status = "dismissed"
        return RedirectResponse("/leads", status_code=303)

    return app
