#!/usr/bin/env python3
"""Convert Checkov JSON output into a NIST OSCAL 1.1.2 Assessment Results report."""

import datetime
import json
import os
import sys
import uuid

CONTROL_MAP = {
    "CKV_PROXMOX_1": {
        "control_id": "ac-6",
        "title": "NIST SP 800-53 AC-6: Least Privilege (Unprivileged LXC Isolation)",
    },
    "CKV_PROXMOX_2": {
        "control_id": "sc-7",
        "title": "NIST SP 800-53 SC-7: Boundary Protection (LXC Firewall Enabled)",
    },
}


def load_checkov_results(path: str) -> tuple[list, list]:
    with open(path, "r", encoding="utf-8") as f:
        data = json.load(f)

    blocks = data if isinstance(data, list) else [data]
    passed, failed = [], []
    for block in blocks:
        results = block.get("results", {})
        passed.extend(results.get("passed_checks", []))
        failed.extend(results.get("failed_checks", []))
    return passed, failed


def build_oscal_report(passed: list, failed: list) -> dict:
    now = datetime.datetime.now(datetime.timezone.utc).isoformat()
    run_id = os.getenv("GITHUB_RUN_ID", "local")
    commit_sha = os.getenv("GITHUB_SHA", "unknown")
    repo = os.getenv("GITHUB_REPOSITORY", "proxmox-devsecops")

    observations = []
    findings = []

    for status, checks in [("satisfied", passed), ("not-satisfied", failed)]:
        for chk in checks:
            check_id = chk.get("check_id", "UNKNOWN")
            mapping = CONTROL_MAP.get(
                check_id,
                {"control_id": "cm-6", "title": chk.get("check_name", check_id)},
            )
            obs_uuid = str(uuid.uuid4())
            resource = chk.get("resource", "unknown")
            file_path = chk.get("file_path", "unknown")

            observations.append(
                {
                    "uuid": obs_uuid,
                    "title": f"{check_id} on {resource}",
                    "description": f"Checkov evaluated {check_id} ({chk.get('check_name')}) in {file_path}: {status}.",
                    "methods": ["TEST"],
                    "collected": now,
                    "subjects": [
                        {
                            "subject-uuid": str(uuid.uuid4()),
                            "type": "component",
                            "title": resource,
                        }
                    ],
                }
            )

            findings.append(
                {
                    "uuid": str(uuid.uuid4()),
                    "title": mapping["title"],
                    "description": f"Resource `{resource}` ({file_path}) evaluated as `{status}` for `{check_id}`.",
                    "target": {
                        "type": "statement-id",
                        "target-id": mapping["control_id"],
                        "status": {"state": status},
                    },
                    "related-observations": [{"observation-uuid": obs_uuid}],
                }
            )

    return {
        "assessment-results": {
            "uuid": str(uuid.uuid4()),
            "metadata": {
                "title": f"Proxmox DevSecOps Continuous Compliance Report ({repo})",
                "last-modified": now,
                "version": commit_sha[:8],
                "oscal-version": "1.1.2",
            },
            "import-ap": {"href": "#automated-ci-assessment-plan"},
            "results": [
                {
                    "uuid": str(uuid.uuid4()),
                    "title": f"GitHub Actions Run #{run_id}",
                    "description": f"Automated Checkov Policy-as-Code evaluation for commit {commit_sha}.",
                    "start": now,
                    "end": now,
                    "reviewed-controls": {
                        "control-selections": [
                            {
                                "include-controls": [
                                    {"control-id": m["control_id"]}
                                    for m in CONTROL_MAP.values()
                                ]
                            }
                        ]
                    },
                    "observations": observations,
                    "findings": findings,
                }
            ],
        }
    }


def main() -> None:
    if len(sys.argv) != 3:
        sys.exit("Usage: checkov_to_oscal.py <checkov_results.json> <oscal_output.json>")

    passed, failed = load_checkov_results(sys.argv[1])
    report = build_oscal_report(passed, failed)

    with open(sys.argv[2], "w", encoding="utf-8") as f:
        json.dump(report, f, indent=2)

    print(f"OSCAL report written to {sys.argv[2]} ({len(passed)} satisfied, {len(failed)} not-satisfied)")


if __name__ == "__main__":
    main()
