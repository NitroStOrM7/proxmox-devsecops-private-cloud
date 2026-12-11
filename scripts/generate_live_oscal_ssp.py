#!/usr/bin/env python3
"""
Continuous Compliance Generator: NIST 800-53 Rev. 5 OSCAL 1.1.2 SSP.
Collects live runtime evidence from Proxmox VE, SPIRE, XAI-IDS, and SOAR,
then outputs a machine-readable OSCAL 1.1.2 System Security Plan JSON.
"""

import json
import subprocess
import time
import uuid

OUTPUT_PATH = "/var/log/proxmox-oscal-ssp.json"
TARGET_CT = "502"


def run_cmd(cmd: list[str]) -> tuple[int, str]:
    res = subprocess.run(cmd, capture_output=True, text=True)
    return res.returncode, (res.stdout + res.stderr).strip()


def gather_evidence() -> dict:
    _, ct_cfg = run_cmd(["pct", "config", TARGET_CT])
    is_unpriv = "unprivileged: 1" in ct_cfg
    has_fw = "firewall=1" in ct_cfg and "bridge=vnetA" in ct_cfg

    _, spire_srv = run_cmd(["systemctl", "is-active", "spire-server.service"])
    _, spire_entries = run_cmd(["/opt/spire/bin/spire-server", "entry", "show"])
    has_spiffe = (spire_srv == "active") and ("spiffe://proxmox.lab/tenant-a/app" in spire_entries)

    _, ids_status = run_cmd(["systemctl", "is-active", "xai-ids-vneta.service"])
    ids_active = ids_status == "active"

    _, soar_status = run_cmd(["systemctl", "is-active", "soar-responder.service"])
    soar_events = 0
    try:
        with open("/var/log/soar-audit.jsonl", "r", encoding="utf-8") as f:
            soar_events = sum(1 for _ in f)
    except FileNotFoundError:
        pass
    soar_active = (soar_status == "active") and (soar_events > 0)

    return {
        "ac-6": {
            "title": "Least Privilege",
            "status": "implemented" if is_unpriv else "planned",
            "evidence": f"LXC {TARGET_CT} unprivileged={is_unpriv} (verified via pct config {TARGET_CT})",
        },
        "sc-7": {
            "title": "Boundary Protection",
            "status": "implemented" if has_fw else "planned",
            "evidence": f"LXC {TARGET_CT} isolated on SDN vnetA with firewall={has_fw}",
        },
        "ia-3": {
            "title": "Device & Workload Identification and Authentication",
            "status": "implemented" if has_spiffe else "planned",
            "evidence": f"SPIRE server={spire_srv}; workload SVID spiffe://proxmox.lab/tenant-a/app registered={has_spiffe}",
        },
        "si-4": {
            "title": "System Monitoring",
            "status": "implemented" if ids_active else "planned",
            "evidence": f"Explainable ML IDS (xai-ids-vneta.service) status={ids_status}",
        },
        "ir-4": {
            "title": "Incident Handling",
            "status": "implemented" if soar_active else "planned",
            "evidence": f"SOAR Responder (soar-responder.service) status={soar_status}; {soar_events} verified audit/circuit-breaker events logged",
        },
    }


def build_oscal_ssp(evidence: dict) -> dict:
    now = time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime())
    reqs = []
    for ctrl_id, data in evidence.items():
        reqs.append({
            "uuid": str(uuid.uuid4()),
            "control-id": ctrl_id,
            "props": [
                {"name": "implementation-status", "value": data["status"]},
                {"name": "verification-timestamp", "value": now},
            ],
            "statements": [
                {
                    "statement-id": f"{ctrl_id}_smt",
                    "uuid": str(uuid.uuid4()),
                    "by-components": [
                        {
                            "component-uuid": "11111111-1111-4111-8111-111111111111",
                            "uuid": str(uuid.uuid4()),
                            "description": f"{data['title']}: {data['evidence']}",
                        }
                    ],
                }
            ],
        })

    return {
        "system-security-plan": {
            "uuid": str(uuid.uuid4()),
            "metadata": {
                "title": "Proxmox VE Zero-Trust DevSecOps Private Cloud — Live SSP",
                "last-modified": now,
                "version": "1.0.0",
                "oscal-version": "1.1.2",
            },
            "import-profile": {
                "href": "https://raw.githubusercontent.com/usnistgov/oscal-content/main/nist.gov/SP800-53/rev5/json/NIST_SP-800-53_rev5_MODERATE-baseline_profile.json"
            },
            "system-characteristics": {
                "system-ids": [{"id": "proxmox-devsecops-private-cloud"}],
                "system-name": "Proxmox VE Zero-Trust DevSecOps Private Cloud",
                "description": "Multi-tenant Proxmox VE private cloud with SDN isolation, SPIFFE/SPIRE mTLS, XAI-IDS, and weaponization-proof SOAR.",
                "security-sensitivity-level": "moderate",
                "status": {"state": "operational"},
                "authorization-boundary": {
                    "description": "Proxmox VE host, SDN vnetA (10.10.1.0/24), LXC 502, SPIRE trust domain proxmox.lab."
                },
            },
            "system-implementation": {
                "users": [
                    {
                        "uuid": str(uuid.uuid4()),
                        "role-ids": ["cloud-admin"],
                        "title": "Platform Security Engineer",
                    }
                ],
                "components": [
                    {
                        "uuid": "11111111-1111-4111-8111-111111111111",
                        "type": "this-system",
                        "title": "Proxmox VE Control Plane & Runtime Defense Stack",
                        "description": "OpenTofu, Ansible, SPIRE v1.11.2, XAI-IDS, and SOAR Responder.",
                        "status": {"state": "operational"},
                    }
                ],
            },
            "control-implementation": {
                "description": "Live runtime control evidence automatically collected from host services.",
                "implemented-requirements": reqs,
            },
        }
    }


def main():
    evidence = gather_evidence()
    ssp = build_oscal_ssp(evidence)
    with open(OUTPUT_PATH, "w", encoding="utf-8") as f:
        json.dump(ssp, f, indent=2)

    print(f"[+] Generated NIST OSCAL 1.1.2 SSP -> {OUTPUT_PATH}\n")
    print(f"{'CONTROL':<10} {'STATUS':<14} {'LIVE EVIDENCE'}")
    print("-" * 95)
    for cid, d in evidence.items():
        print(f"{cid.upper():<10} {d['status'].upper():<14} {d['evidence']}")


if __name__ == "__main__":
    main()
