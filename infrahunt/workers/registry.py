"""Worker registry and node-type -> applicable-workers routing."""
from __future__ import annotations

from .aggregator import AggregatorWorker
from .asn_cluster import ASNClusterWorker
from .base import RunContext, Worker
from .ct_watch import CTWorker
from .framework_defaults import FrameworkDefaultsWorker
from .http_profile import FaviconTitlePivotWorker, HTTPProfileWorker
from .malware_config import MalwareConfigWorker
from .passive_dns import PassiveDNSWorker
from .registration import RegistrationWorker
from .scan_archive import ScanArchiveWorker
from .tls_fp import TLSFingerprintWorker

WORKER_CLASSES: list[type[Worker]] = [
    TLSFingerprintWorker, CTWorker, PassiveDNSWorker, ScanArchiveWorker, HTTPProfileWorker,
    FaviconTitlePivotWorker, ASNClusterWorker, RegistrationWorker, FrameworkDefaultsWorker,
    MalwareConfigWorker, AggregatorWorker,
]
BY_NAME = {w.name: w for w in WORKER_CLASSES}


def workers_for(node_type: str, ctx: RunContext, enabled: set[str] | None = None) -> list[Worker]:
    out = []
    for cls in WORKER_CLASSES:
        if enabled is not None and cls.name not in enabled:
            continue
        if node_type in cls.applies_to:
            out.append(cls(ctx))
    return out


def catalog() -> list[dict]:
    return [
        {"name": w.name, "technique": w.technique, "description": w.description, "signal_class": w.signal_class,
         "applies_to": sorted(w.applies_to), "passive": w.passive}
        for w in WORKER_CLASSES
    ]
