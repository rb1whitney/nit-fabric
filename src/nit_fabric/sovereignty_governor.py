import logging
from typing import Dict, Any, List

logger = logging.getLogger("nit-fabric.sovereignty")

class SovereigntyGovernor:
    def __init__(self, allowed_regions: List[str] = None):
        # Default to US/EU regions if not specified
        self.allowed_regions = allowed_regions or ["us-central1", "us-east1", "us-west1", "europe-west1"]

    def calculate_score(self, context: Dict[str, Any]) -> Dict[str, Any]:
        """Calculates a sovereignty score from 0 to 100 with detailed weights."""
        if context.get("mode") == "k3s":
            return self._score_k8s_mesh(context.get("k8s_mesh") or {})

        network_score = 100.0
        identity_score = 100.0
        data_score = 100.0
        tips = []

        # --- 1. Network Isolation (40% Weight) ---
        # Penalize for public IPs or wide open ingress
        public_instances = [inst for inst in context.get("gcp_instances", []) if inst.get("has_external_ip")]
        if public_instances:
            penalty = len(public_instances) * 20
            network_score = max(0.0, network_score - penalty)
            tips.append(f"Network: Disable public IPs for instances: {', '.join([i['name'] for i in public_instances])}.")

        public_buckets = [b for b in context.get("aws_s3_buckets", []) if b.get("public_access")]
        if public_buckets:
            penalty = len(public_buckets) * 30
            network_score = max(0.0, network_score - penalty)
            tips.append(f"Network: Enable Public Access Block for S3 Buckets: {', '.join([b['name'] for b in public_buckets])}.")

        open_ingress = [r for r in context.get("gcp_firewall_rules", []) if "0.0.0.0/0" in r.get("source_ranges", [])]
        if open_ingress:
            network_score = max(0.0, network_score - 40)
            tips.append(f"Network: Remove wide-open ingress (0.0.0.0/0) in firewall rules: {', '.join([r['name'] for r in open_ingress])}.")

        # --- 2. Identity Isolation (30% Weight) ---
        # Penalize for overprivileged roles or disabled Workload Identity
        gke_no_wi = [c for c in context.get("gke_clusters", []) if not c.get("workload_identity_enabled")]
        if gke_no_wi:
            identity_score = max(0.0, identity_score - 50)
            tips.append(f"Identity: Enable GKE Workload Identity on cluster(s): {', '.join([c['name'] for c in gke_no_wi])}.")

        owner_roles = [b for b in context.get("gcp_iam_policies", []) if b.get("role") in ["roles/owner", "roles/editor"]]
        if owner_roles:
            identity_score = max(0.0, identity_score - 30)
            tips.append("Identity: Restrict broad project-level Owner/Editor roles for service accounts.")

        # --- 3. Data Residency (30% Weight) ---
        # Check GCP subnets and resource locations
        misplaced_subnets = [s for s in context.get("gcp_subnets", []) if s.get("region") not in self.allowed_regions]
        if misplaced_subnets:
            penalty = len(misplaced_subnets) * 20
            data_score = max(0.0, data_score - penalty)
            tips.append(f"Residency: Relocate subnets outside allowed regions: {', '.join([s['name'] for s in misplaced_subnets])}.")

        # Weighted calculation
        final_score = (network_score * 0.40) + (identity_score * 0.30) + (data_score * 0.30)

        return {
            "sovereignty_score": round(final_score, 1),
            "dimensions": {
                "network_isolation": round(network_score, 1),
                "identity_isolation": round(identity_score, 1),
                "data_locality": round(data_score, 1)
            },
            "compliance_status": "COMPLIANT" if final_score >= 80 else "NON_COMPLIANT",
            "remediation_tips": tips
        }

    def _score_k8s_mesh(self, mesh: Dict[str, Any]) -> Dict[str, Any]:
        """Scores a k3s mesh. Every control is mandatory: one failure is NON_COMPLIANT."""
        pods = [
            p for p in mesh.get("pods", [])
            if not p.get("metadata", {}).get("deletionTimestamp")
            and p.get("status", {}).get("phase") not in ("Succeeded", "Failed")
            # smoke-test probes are deliberately uninjected or never Ready
            and "verify-deployment/probe" not in p.get("metadata", {}).get("labels", {})
        ]
        if not pods:
            return self._k8s_result(0.0, 0.0, 0.0, ["Mesh: no workload pods found; an empty mesh is non-compliant."])

        mtls = self._check_mtls(mesh)
        authz = self._check_authorization(mesh)
        network = self._check_network_policies(mesh)
        sidecars = self._check_sidecars(pods)

        return self._k8s_result(
            0.0 if network else 100.0,
            0.0 if authz else 100.0,
            0.0 if (mtls or sidecars) else 100.0,
            mtls + authz + network + sidecars,
        )

    def _k8s_result(self, network: float, identity: float, transport: float, tips: List[str]) -> Dict[str, Any]:
        score = (network * 0.30) + (identity * 0.30) + (transport * 0.40)
        return {
            "sovereignty_score": round(score, 1),
            "dimensions": {
                "network_isolation": network,
                "identity_isolation": identity,
                "transport_security": transport
            },
            "compliance_status": "NON_COMPLIANT" if tips else "COMPLIANT",
            "remediation_tips": tips
        }

    @staticmethod
    def _ref(kind: str, obj: Dict[str, Any]) -> str:
        meta = obj.get("metadata", {})
        return f"{kind} {meta.get('namespace')}/{meta.get('name')}"

    def _check_mtls(self, mesh: Dict[str, Any]) -> List[str]:
        tips = []
        local = mesh.get("peer_authentications", [])
        everywhere = local + mesh.get("mesh_peer_authentications", [])
        # A selector-less STRICT policy is what turns mTLS on for every workload
        baseline = any(
            not p.get("spec", {}).get("selector")
            and p.get("spec", {}).get("mtls", {}).get("mode") == "STRICT"
            for p in everywhere
        )
        if not baseline:
            tips.append("mTLS: no namespace-wide or mesh-wide STRICT PeerAuthentication.")

        for policy in everywhere:
            spec = policy.get("spec", {})
            mode = spec.get("mtls", {}).get("mode")
            # An unset mode inherits from the parent, which the baseline check covers
            if mode not in (None, "UNSET", "STRICT"):
                tips.append(f"mTLS: {self._ref('PeerAuthentication', policy)} sets mode {mode}.")
            for port, setting in (spec.get("portLevelMtls") or {}).items():
                port_mode = setting.get("mode")
                if port_mode not in (None, "UNSET", "STRICT"):
                    tips.append(
                        f"mTLS: {self._ref('PeerAuthentication', policy)} sets mode {port_mode} on port {port}."
                    )
        return tips

    def _check_authorization(self, mesh: Dict[str, Any]) -> List[str]:
        tips = []
        local = mesh.get("authorization_policies", [])
        everywhere = local + mesh.get("mesh_authorization_policies", [])

        # Istio default-deny is an ALLOW policy with no selector and no rules
        default_deny = any(
            not p.get("spec", {}).get("selector")
            and not p.get("spec", {}).get("targetRef")
            and not p.get("spec", {}).get("targetRefs")
            and p.get("spec", {}).get("action", "ALLOW") == "ALLOW"
            and not p.get("spec", {}).get("rules")
            for p in everywhere
        )
        if not default_deny:
            tips.append("Authorization: no default-deny AuthorizationPolicy.")

        for policy in everywhere:
            spec = policy.get("spec", {})
            if spec.get("action", "ALLOW") != "ALLOW":
                continue
            if any(not rule for rule in spec.get("rules") or []):
                tips.append(f"Authorization: {self._ref('AuthorizationPolicy', policy)} allows all requests.")
        return tips

    def _check_network_policies(self, mesh: Dict[str, Any]) -> List[str]:
        for policy in mesh.get("network_policies", []):
            spec = policy.get("spec", {})
            if (not spec.get("podSelector")
                    and "Ingress" in spec.get("policyTypes", [])
                    and not spec.get("ingress")):
                return []
        return ["Network: no default-deny ingress NetworkPolicy."]

    def _check_sidecars(self, pods: List[Dict[str, Any]]) -> List[str]:
        tips = []
        for pod in pods:
            status = pod.get("status", {})
            # Native sidecars report under initContainerStatuses
            statuses = status.get("containerStatuses", []) + status.get("initContainerStatuses", [])
            if not any(c.get("name") == "istio-proxy" and c.get("ready") is True for c in statuses):
                tips.append(f"Sidecar: {self._ref('Pod', pod)} has no ready istio-proxy.")
        return tips
