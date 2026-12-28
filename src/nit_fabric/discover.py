import argparse
import json
import logging
import subprocess
import sys
from pathlib import Path
from typing import Any

from nit_fabric.aws_discoverer import AWSDiscoverer
from nit_fabric.gcp_discoverer import GCPDiscoverer
from nit_fabric.k8s_discoverer import APP_NAMESPACE, K8sDiscoverer
from nit_fabric.sovereignty_governor import SovereigntyGovernor

# --- SRE Configuration: Professional Logging ---
logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s [%(levelname)s] nit-fabric.discovery: %(message)s",
    stream=sys.stderr
)
logger = logging.getLogger("nit-fabric.discovery")

class CloudDiscoverer:
    def __init__(self, mode: str = "mock", namespace: str = APP_NAMESPACE):
        self.mode = mode
        self.namespace = namespace
        self.aws_disc = AWSDiscoverer()
        self.gcp_disc = GCPDiscoverer()
        self.governor = SovereigntyGovernor()

    def discover_all(self) -> dict[str, Any]:
        context = {}
        if self.mode == "mock":
            logger.info("Running in MOCK mode. Returning synthetic truth-report.")
            context = self._get_mock_data()
        elif self.mode == "k3s":
            logger.info("Initiating K3S discovery sequence...")
            context = {"mode": "k3s", "k8s_mesh": K8sDiscoverer(self.namespace).discover_all()}
        else:
            logger.info(f"Initiating {self.mode.upper()} discovery sequence...")
            # Run high-res AWS discoverer
            aws_data = self.aws_disc.discover_all()
            
            aws_unverified = aws_data.pop("unverified_sources", [])
            context.update(aws_data)
            if "vpcs" in aws_data:
                context["aws_cidrs"] = [vpc["CidrBlock"] for vpc in aws_data["vpcs"] if vpc.get("CidrBlock")]

            # Run high-res GCP discoverer
            unverified_sources: list[dict[str, str]] = []
            project_id = self._run_cli(["gcloud", "config", "get-value", "project"]).strip()
            # Try to get active folder/org parent id dynamically
            parent_id = ""
            if project_id:
                try:
                    proj_desc_out = self._run_cli(["gcloud", "projects", "describe", project_id, "--format=json"])
                    proj_desc = json.loads(proj_desc_out) if proj_desc_out else {}
                    parent = proj_desc.get("parent", {})
                    if parent:
                        parent_id = f"{parent.get('type')}s/{parent.get('id')}"
                except Exception as e:
                    logger.warning(f"Could not resolve project parent hierarchy: {e}")
                    # Without the parent nobody knows whether these apply, so they must not be waved through
                    unverified_sources += [
                        {"source": source, "reason": f"could not resolve project parent hierarchy: {e}"}
                        for source in ("gcp_hierarchical_firewalls", "gcp_vpc_sc")
                    ]

            if project_id:
                gcp_data = self.gcp_disc.discover_all(project_id, parent_id)
                known = {item["source"] for item in unverified_sources}
                gcp_data["unverified_sources"] = unverified_sources + [
                    item for item in gcp_data.get("unverified_sources", []) if item.get("source") not in known
                ]
                # Both clouds report NAT gateways; unknown in both is the only way to stay unknown
                nats = [d["nat_gateways"] for d in (aws_data, gcp_data) if d.get("nat_gateways") is not None]
                context.update(gcp_data)
                context["nat_gateways"] = [nat for found in nats for nat in found] if nats else None
                context.setdefault(
                    "gcp_cidrs", [c for s in gcp_data.get("gcp_subnets", []) for c in s.get("cidrs", [])]
                )
            else:
                logger.warning("No active gcloud project configured; skipping GCP discovery.")
                unverified_sources.append({
                    "source": "gcp",
                    "reason": "no active gcloud project configured",
                })
                context["unverified_sources"] = unverified_sources
            context["unverified_sources"] = aws_unverified + context["unverified_sources"]

        # Injects Sovereignty Audit & Score into context
        audit_results = self.governor.calculate_score(context)
        context.update(audit_results)
        
        return context

    def _run_cli(self, cmd: list[str]) -> str:
        logger.debug(f"Executing CLI command: {' '.join(cmd)}")
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            return result.stdout
        except subprocess.CalledProcessError as e:
            error_msg = f"CLI Command failed: {' '.join(cmd)}\nReturn Code: {e.returncode}\nStderr: {e.stderr}"
            logger.error(error_msg)
            raise RuntimeError(error_msg) from e
        except FileNotFoundError as e:
            error_msg = f"CLI Command not found: {cmd[0]}"
            logger.error(error_msg)
            raise RuntimeError(error_msg) from e

    def _get_mock_data(self) -> dict[str, Any]:
        return {
            "aws_cidrs": ["10.0.0.0/16", "10.0.1.0/24"],
            "gcp_cidrs": ["10.1.0.0/16", "192.168.1.0/24"],
            "aws_s3_buckets": [{"name": "prod-public-bucket", "public_access": True}],
            "gcp_instances": [{"name": "insecure-instance", "has_external_ip": True, "zone": "us-central1-a"}],
            "vpcs": [{"id": "vpc-001", "endpoints": [{"Service": "s3", "Type": "Interface", "DnsEnabled": False}]}],
            "gke_clusters": [{
                "name": "legacy-cluster", 
                "location": "us-central1",
                "workload_identity_enabled": False,
                "node_pools": ["default-pool", "highmem-pool"]
            }],
            "gcp_subnets": [{"name": "prod-subnet", "private_google_access": False, "region": "us-central1"}],
            "gcp_iam_policies": [
                {"role": "roles/owner", "members": ["user:unauthorized@example.com"]},
                {"role": "roles/editor", "members": ["serviceAccount:legacy-sa@project.iam.gserviceaccount.com"]}
            ],
            "gcp_firewall_rules": [
                {"name": "allow-all-ingress", "network": "default", "allowed": [{"IPProtocol": "all"}], "source_ranges": ["0.0.0.0/0"]}
            ],
            "gcp_vpc_sc": [],
            "gcp_scc_findings": [
                {"category": "OPEN_FIREWALL", "resource": "//compute.googleapis.com/projects/mock/zones/us-central1-a/instances/insecure", "severity": "HIGH"}
            ],
            "gcp_peerings": [],
            "gcp_assets": [],
            "gcp_shared_vpc": {
                "host_project": "mock-host",
                "service_projects": ["mock-service"],
                "usable_subnets": []
            },
            "gcp_resource_locations": []
        }

def main():
    parser = argparse.ArgumentParser(description="nit-fabric High-Resolution Discoverer")
    parser.add_argument("--mode", choices=["mock", "cli", "terraform", "k3s"], default="mock", help="Discovery mode")
    
    # Default to projects/nit-fabric/out/context.json
    default_output = Path(__file__).parent.parent.parent / "out" / "context.json"
    parser.add_argument("--output", default=str(default_output), help="Output file")
    parser.add_argument("--verbose", action="store_true", help="Show raw CLI commands being executed")
    parser.add_argument("--namespace", default=APP_NAMESPACE, help="Namespace to scan in k3s mode")
    args = parser.parse_args()

    if args.verbose:
        logger.setLevel(logging.DEBUG)

    # Ensure output directory exists
    Path(args.output).parent.mkdir(parents=True, exist_ok=True)

    discoverer = CloudDiscoverer(mode=args.mode, namespace=args.namespace)
    try:
        truth_report = discoverer.discover_all()
    except (RuntimeError, ValueError, KeyError) as e:
        logger.error(f"Discovery failed: {e}")
        # A report from an earlier run must not pass for this one
        Path(args.output).unlink(missing_ok=True)
        sys.exit(1)

    logger.info(
        f"Compliance: {truth_report['compliance_status']} (score {truth_report['sovereignty_score']})"
    )
    for tip in truth_report["remediation_tips"]:
        logger.warning(tip)
    for item in truth_report.get("unverified_sources", []):
        note = "not in use" if item.get("not_applicable") else "not verified"
        logger.warning(f"{item['source']}: {note}")

    with open(args.output, "w") as f:
        json.dump(truth_report, f, indent=2)
    
    logger.info(f"Discovery complete. Context archived to {args.output}")

if __name__ == "__main__":
    main()
