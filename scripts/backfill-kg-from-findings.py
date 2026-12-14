#!/usr/bin/env python3
"""Backfill the Neo4j attack graph (KG) from committed finding artifacts.

Why: in stock v2.2.2 only the analyst/contract_auditor/ad_operator roles
receive kg_record/kg_ingest tools (SLOTS_PER_ROLE). Engagements driven by
recon/exploit/verifier/reporter therefore never populate the graph, even
though findings are committed as artifacts. This script replays the
committed artifacts into KGStore.record_observations() — the exact write
path KGMiddleware uses — with deterministic dedup keys:

    host::<ip>                       Host
    service::<ip>:<port>             Service   (Host -HOSTS-> Service)
    technology::<name>               Technology (Service -RUNS-> Technology)
    vuln::decepticon::<FIND-id>      Vulnerability (Service -HAS_VULN-> it)
    finding::<document_uuid>         Finding     (Finding -VALIDATES-> Vuln)

Run inside the langgraph container (has KGStore deps + DECEPTICON_NEO4J_*
env + the workspace bind-mounted at /workspace), e.g.:

    docker cp scripts/backfill-kg-from-findings.py decepticon-langgraph:/tmp/
    docker exec decepticon-langgraph python3 /tmp/backfill-kg-from-findings.py \
        --workspace /workspace --engagement my-servers            # dry-run
    docker exec decepticon-langgraph python3 /tmp/backfill-kg-from-findings.py \
        --workspace /workspace --engagement my-servers --write

Dry-run (default) prints the observation batch as JSON and writes nothing.
Re-running --write is idempotent (MERGE on key+engagement).
"""

from __future__ import annotations

import argparse
import json
import os
import sys


def scalar_props(d: dict) -> dict:
    return {k: v for k, v in d.items() if isinstance(v, (str, int, float, bool)) and v is not None}


def build_observations(workspace: str, engagement: str) -> list[dict]:
    with open(os.path.join(workspace, "plan", "roe.json")) as fh:
        roe = json.load(fh)
    scope = roe.get("in_scope") or (roe.get("machine_enforcement", {}).get("in_scope", []))
    with open(os.path.join(workspace, "plan", "artifact-registry.json")) as fh:
        registry = json.load(fh)

    findings = []
    for artifact in registry.get("artifacts", {}).values():
        draft = artifact.get("draft", {})
        if draft.get("kind") != "finding":
            continue
        findings.append((artifact, draft))

    observations: list[dict] = []
    host_edges: dict[str, list[dict]] = {host: [] for host in scope}
    service_edges: dict[str, list[dict]] = {}

    tech_by_finding = [
        (("valkey", "redis"), "Valkey"),
        (("vite",), "Vite"),
        (("mailpit",), "Mailpit"),
    ]

    for artifact, draft in findings:
        meta = draft.get("metadata", {})
        asset = str(meta.get("asset") or "")
        if not asset:
            continue
        host_edges.setdefault(asset, [])
        label = artifact.get("label", "")
        title = str(draft.get("title", ""))
        ports = [
            int(p) for p in str(meta.get("ports", "")).replace(" ", "").split(",") if p.isdigit()
        ]
        severity = draft.get("severity") or meta.get("severity") or ""
        vuln_key = f"vuln::decepticon::{label}"
        common = scalar_props(
            {
                "finding_id": label,
                "document_uuid": str(artifact.get("document_uuid", "")),
                "severity": severity,
                "cvss_score": meta.get("cvss_score"),
                "cvss_vector": meta.get("cvss_vector"),
                "cvss_version": meta.get("cvss_version"),
                "cwe": meta.get("cwe"),
                "verification_status": meta.get("verification_status"),
                "report_status": meta.get("report_status"),
                "evidence_pointer": meta.get("evidence_pointer"),
                "revision": len(artifact.get("revisions", [])),
            }
        )

        svc_keys = []
        for port in ports:
            svc_key = f"service::{asset}:{port}"
            svc_keys.append(svc_key)
            host_edges[asset].append({"to_key": svc_key, "kind": "HOSTS", "props": {"port": port}})
            service_edges.setdefault(svc_key, [])
            title_l = title.lower()
            for needles, tech in tech_by_finding:
                if any(n in title_l for n in needles):
                    service_edges[svc_key].append(
                        {
                            "to_key": f"technology::{tech}",
                            "kind": "RUNS",
                            "props": {"product": tech},
                        }
                    )
                    observations.append(
                        {
                            "kind": "Technology",
                            "key": f"technology::{tech}",
                            "label": tech,
                            "props": {"product": tech},
                        }
                    )
            service_edges[svc_key].append(
                {"to_key": vuln_key, "kind": "HAS_VULN", "props": {"finding_id": label}}
            )
            observations.append(
                {
                    "kind": "Service",
                    "key": svc_key,
                    "label": f"{asset}:{port}",
                    "props": {"host": asset, "port": port, "protocol": "tcp"},
                }
            )

        observations.append(
            {
                "kind": "Vulnerability",
                "key": vuln_key,
                "label": f"{label}: {title}",
                "props": dict(common),
            }
        )
        observations.append(
            {
                "kind": "Finding",
                "key": f"finding::{artifact.get('document_uuid', label)}",
                "label": f"{label}: {title}",
                "props": {
                    **common,
                    "status": "confirmed"
                    if meta.get("verification_status") == "verified"
                    else "draft",
                },
                "edges_out": [
                    {"to_key": vuln_key, "kind": "VALIDATES", "props": {"finding_id": label}}
                ],
            }
        )

    for host, edges in sorted(host_edges.items()):
        observations.append(
            {
                "kind": "Host",
                "key": f"host::{host}",
                "label": host,
                "props": {"ip": host, "in_scope": True},
                "edges_out": edges,
            }
        )
    for obs in observations:
        if obs["kind"] == "Service" and obs["key"] in service_edges:
            obs["edges_out"] = service_edges[obs["key"]]

    # Dedupe identical observations (same host may appear via roe + findings).
    seen: dict[str, dict] = {}
    for obs in observations:
        seen.setdefault(obs["key"], obs)
    return list(seen.values())


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--workspace", required=True, help="engagement workspace root")
    ap.add_argument("--engagement", required=True)
    ap.add_argument(
        "--write", action="store_true", help="actually write to Neo4j (default: dry-run)"
    )
    args = ap.parse_args()

    for p in ("/app/packages/decepticon", "/app/packages/decepticon-core"):
        if os.path.isdir(p) and p not in sys.path:
            sys.path.insert(0, p)

    observations = build_observations(args.workspace, args.engagement)
    kinds: dict[str, int] = {}
    for obs in observations:
        kinds[obs["kind"]] = kinds.get(obs["kind"], 0) + 1
    edges = sum(len(o.get("edges_out", [])) for o in observations)
    print(f"observations: {len(observations)} {kinds} edges: {edges}", file=sys.stderr)

    if not args.write:
        print(json.dumps(observations, indent=2))
        print("DRY-RUN: nothing written (pass --write to record)", file=sys.stderr)
        return 0

    from decepticon.middleware.kg_internal.store import KGStore

    store = KGStore.from_env()
    result = store.record_observations(
        observations,
        engagement=args.engagement,
        created_by="backfill-script",
        source_episode_id="manual-backfill-from-findings",
    )
    print(json.dumps(result))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
