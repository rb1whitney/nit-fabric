import logging
from typing import Any

from nit_fabric.addresses import covers_internet

logger = logging.getLogger("nit-fabric.sovereignty")

MANDATORY_GCP_KEYS = (
    "gcp_firewall_rules",
    "gcp_iam_policies",
    "gcp_instances",
    "gke_clusters",
    "gcp_subnets",
)
MANDATORY_AWS_KEYS = (
    "aws_regions",
    "vpcs",
    "aws_security_groups",
    "aws_s3_account_block",
    "aws_s3_buckets",
    "aws_iam_summary",
    "aws_access_keys",
    "aws_external_trust",
    "aws_cloudtrails",
    "aws_guardduty_detectors",
    "aws_eks_clusters",
)
MAX_KEY_AGE_DAYS = 90
# Being refused one of these leaves a security question open, so the result cannot be COMPLIANT
SECURITY_SOURCES = (
    "aws_account", "gcp",  # a whole cloud
    "aws_ebs_volumes", "gcp_binauthz_policy", "gcp_hierarchical_firewalls", "gcp_resource_locations",
    "gcp_scc_findings", "gcp_vpc_sc",
)
EVERYONE = {"allUsers", "allAuthenticatedUsers"}
# bin/verify_deployment.py in managed-cloud-infra creates these on purpose without a working sidecar
PROBE_PODS = ("verify-probe-plaintext", "verify-probe-meshed")
AWS_EVIDENCE_KEYS = ("aws_s3_buckets", "vpcs", "aws_cidrs")


class SovereigntyGovernor:
    def __init__(self, allowed_regions: list[str] | None = None):
        # Default to US/EU regions if not specified
        self.allowed_regions = allowed_regions or ["us-central1", "us-east1", "us-west1", "europe-west1"]

    def calculate_score(self, context: dict[str, Any]) -> dict[str, Any]:
        """Calculates a sovereignty score from 0 to 100 with detailed weights."""
        if context.get("mode") == "k3s":
            mesh = context.get("k8s_mesh") or {}
            # Other namespaces are not read, so the result must not sound like the whole cluster
            return {**self._score_k8s_mesh(mesh), "scope": f"namespace {mesh.get('namespace', 'unknown')} only"}

        unverified_sources = list(context.get("unverified_sources") or [])
        has_aws = any(k in context and isinstance(context.get(k), list) for k in AWS_EVIDENCE_KEYS)
        has_any_gcp = any(
            k.startswith("gcp_") or k == "gke_clusters"
            for k in context
        )

        # Empty context or missing evidence must never score 100.0 / COMPLIANT.
        if not has_aws and not has_any_gcp:
            return {
                "sovereignty_score": 0.0,
                "dimensions": {
                    "network_isolation": 0.0,
                    "identity_isolation": 0.0,
                    "data_locality": 0.0
                },
                "compliance_status": "UNVERIFIED",
                "unverified_sources": unverified_sources,
                "remediation_tips": ["Evidence: no cloud discovery evidence present; cannot verify compliance."]
            }

        if has_any_gcp:
            missing_mandatory = [
                k for k in MANDATORY_GCP_KEYS
                if k not in context or not isinstance(context.get(k), list)
            ]
            if missing_mandatory:
                return {
                    "sovereignty_score": 0.0,
                    "dimensions": {
                        "network_isolation": 0.0,
                        "identity_isolation": 0.0,
                        "data_locality": 0.0
                    },
                    "compliance_status": "UNVERIFIED",
                    "unverified_sources": unverified_sources + [
                        {"source": k, "reason": "mandatory GCP evidence missing"} for k in missing_mandatory
                    ],
                    "remediation_tips": [
                        f"Evidence: missing mandatory GCP source(s): {', '.join(missing_mandatory)}."
                    ]
                }

        network_score = 100.0
        identity_score = 100.0
        data_score = 100.0
        tips = []
        posture_unverified = False
        for item in unverified_sources:
            if item.get("source") in SECURITY_SOURCES and not item.get("not_applicable"):
                posture_unverified = True
                tips.append(f"Evidence: {item['source']} was not scanned: {item.get('reason', 'unknown reason')}.")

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

        open_ingress = [
            r for r in context.get("gcp_firewall_rules", [])
            if not r.get("disabled", False)
            and str(r.get("direction", "INGRESS")).upper() == "INGRESS"
            and str(r.get("action", "allow")).lower() != "deny"
            and not r.get("denied")
            and any(covers_internet(source) for source in r.get("source_ranges", []))
        ]
        if open_ingress:
            network_score = max(0.0, network_score - 40)
            tips.append(f"Network: Remove wide-open ingress (0.0.0.0/0 or ::/0) in firewall rules: {', '.join([r['name'] for r in open_ingress])}.")

        # --- 2. Identity Isolation (30% Weight) ---
        # Penalize for overprivileged roles or GKE posture failures / unknowns.
        gke_clusters = context.get("gke_clusters", [])
        gke_no_wi = [c for c in gke_clusters if c.get("workload_identity_enabled") is False]
        if gke_no_wi:
            identity_score = max(0.0, identity_score - 50)
            tips.append(f"Identity: Enable GKE Workload Identity on cluster(s): {', '.join([c['name'] for c in gke_no_wi])}.")

        for c in gke_clusters:
            cname = c.get("name", "unknown")
            # Unknown posture fields prevent COMPLIANT without pretending they passed.
            if c.get("workload_identity_enabled") is None:
                posture_unverified = True
                unverified_sources.append({"source": f"gke:{cname}.workload_identity_enabled", "reason": "field absent from cluster JSON"})
                tips.append(f"GKE: Workload Identity posture unverified on cluster {cname}.")

            binauth = c.get("binary_authorization")
            if binauth is None:
                posture_unverified = True
                unverified_sources.append({"source": f"gke:{cname}.binary_authorization", "reason": "field absent from cluster JSON"})
                tips.append(f"GKE: Binary Authorization posture unverified on cluster {cname}.")
            elif binauth != "ENFORCED":
                identity_score = max(0.0, identity_score - 30)
                tips.append(f"GKE: Set Binary Authorization to ENFORCED on cluster {cname} (got {binauth}).")

            priv_ep = c.get("private_endpoint_enabled")
            if priv_ep is None:
                posture_unverified = True
                unverified_sources.append({"source": f"gke:{cname}.private_endpoint_enabled", "reason": "field absent from cluster JSON"})
                tips.append(f"GKE: Private endpoint posture unverified on cluster {cname}.")
            elif priv_ep is False:
                network_score = max(0.0, network_score - 30)
                tips.append(f"GKE: Enable private control-plane endpoint on cluster {cname}.")

            man = c.get("master_authorized_networks_enabled")
            if man is None:
                posture_unverified = True
                unverified_sources.append({"source": f"gke:{cname}.master_authorized_networks_enabled", "reason": "field absent from cluster JSON"})
                tips.append(f"GKE: Master authorized networks posture unverified on cluster {cname}.")
            elif man is False:
                network_score = max(0.0, network_score - 20)
                tips.append(f"GKE: Enable master authorized networks on cluster {cname}.")

            db_enc = c.get("database_encryption_state")
            if db_enc is None:
                posture_unverified = True
                unverified_sources.append({"source": f"gke:{cname}.database_encryption_state", "reason": "field absent from cluster JSON"})
                tips.append(f"GKE: Database encryption posture unverified on cluster {cname}.")
            elif db_enc != "ENCRYPTED":
                data_score = max(0.0, data_score - 30)
                tips.append(f"GKE: Enable etcd database encryption on cluster {cname} (got {db_enc}).")

        # People need an owner; machines, groups and the public must not have such broad roles
        broad = sorted({
            member
            for b in context.get("gcp_iam_policies", []) if b.get("role") in ("roles/owner", "roles/editor")
            for member in b.get("members") or ["unknown member"]
            if not member.startswith("user:")
        })
        if broad:
            identity_score = max(0.0, identity_score - 30)
            tips.append(f"Identity: Restrict broad project-level Owner/Editor roles: {', '.join(broad)}.")

        public_roles = sorted({
            b.get("role", "unknown role")
            for b in context.get("gcp_iam_policies", []) if EVERYONE & set(b.get("members") or [])
        })
        if public_roles:
            identity_score = max(0.0, identity_score - 50)
            tips.append(f"Identity: Remove allUsers/allAuthenticatedUsers from project roles: {', '.join(public_roles)}.")

        serious = [f for f in context.get("gcp_scc_findings") or [] if f.get("severity") in ("CRITICAL", "HIGH")]
        if serious:
            identity_score = max(0.0, identity_score - 30)
            names = sorted({f"{f['category']} ({f['severity']})" for f in serious})
            tips.append(f"Security Command Center: resolve {len(serious)} open finding(s): {', '.join(names)}.")

        aws_failed = bool(public_buckets)
        if "aws_account" in context:
            # Present is not enough: a source may hold only the regions that could be read
            refused = {item.get("source") for item in unverified_sources}
            if any(key not in context or key in refused for key in MANDATORY_AWS_KEYS):
                posture_unverified = True
            for dimension, penalty, tip in self._check_aws(context):
                aws_failed = True
                tips.append(f"AWS: {tip}")
                if dimension == "network":
                    network_score = max(0.0, network_score - penalty)
                elif dimension == "identity":
                    identity_score = max(0.0, identity_score - penalty)
                else:
                    data_score = max(0.0, data_score - penalty)

        # --- 3. Data Residency (30% Weight) ---
        # Check GCP subnets and resource locations
        misplaced_subnets = [s for s in context.get("gcp_subnets", []) if s.get("region") not in self.allowed_regions]
        if misplaced_subnets:
            penalty = len(misplaced_subnets) * 20
            data_score = max(0.0, data_score - penalty)
            tips.append(f"Residency: Relocate subnets outside allowed regions: {', '.join([s['name'] for s in misplaced_subnets])}.")

        # Weighted calculation
        final_score = (network_score * 0.40) + (identity_score * 0.30) + (data_score * 0.30)

        gke_posture_failed = bool(gke_no_wi) or any(
            t.startswith("GKE: ") and "unverified" not in t
            for t in tips
        )
        # One of these is serious enough to fail on its own, whatever the weighted score says
        gcp_failed = bool(open_ingress or broad or public_roles or serious)
        if final_score < 80 or gke_posture_failed or aws_failed or gcp_failed:
            status = "NON_COMPLIANT"
        elif posture_unverified:
            status = "UNVERIFIED"
        else:
            status = "COMPLIANT"

        return {
            "sovereignty_score": round(final_score, 1),
            "dimensions": {
                "network_isolation": round(network_score, 1),
                "identity_isolation": round(identity_score, 1),
                "data_locality": round(data_score, 1)
            },
            "compliance_status": status,
            "unverified_sources": unverified_sources,
            "remediation_tips": tips
        }

    @staticmethod
    def _check_aws(context: dict[str, Any]) -> list[tuple[str, int, str]]:
        """Each finding is (dimension, penalty, tip). Sources that were not collected are handled by the caller."""
        found = []
        for group in context.get("aws_security_groups", []):
            if group["open_to_world"]:
                ports = ", ".join(group["open_to_world"])
                found.append(("network", 40, f"Close security group {group['name']} ({group['id']}) to the internet: ports {ports}."))
        for block in context.get("aws_s3_account_block", []):
            if not block["enabled"]:
                found.append(("network", 20, "Turn on S3 Block Public Access for the whole account."))
        for cluster in context.get("aws_eks_clusters", []):
            if cluster["public_to_world"]:
                found.append(("network", 30, f"EKS {cluster['name']} API is open to the whole internet; restrict its CIDRs."))
            if not cluster["secrets_encrypted"]:
                found.append(("data", 30, f"Secrets of EKS {cluster['name']} are not encrypted with a KMS key."))
        if context["aws_account"].get("signed_in_as_root"):
            found.append(("identity", 50, "This machine is signed in as root; use a role or IAM Identity Center instead."))
        for summary in context.get("aws_iam_summary", []):
            if summary["root_keys_present"]:
                found.append(("identity", 50, "Delete the access keys of the root user."))
            if not summary["root_mfa_enabled"]:
                found.append(("identity", 50, "Turn on MFA for the root user."))
        for key in context.get("aws_access_keys", []):
            if key["active"] and key["age_days"] > MAX_KEY_AGE_DAYS:
                found.append(("identity", 30, f"Access key of user {key['user']} is {key['age_days']} days old, "
                                              f"older than {MAX_KEY_AGE_DAYS} days; replace it with a role or rotate it."))
        for trust in context.get("aws_external_trust", []):
            if trust["problem"]:
                found.append(("identity", 50, f"Role {trust['role']} trusts {trust['principal']}: {trust['problem']}."))
        if context.get("aws_cloudtrails") == []:
            found.append(("identity", 20, "No CloudTrail is logging, so nobody can see who did what."))
        elif "aws_cloudtrails" in context and not any(t["multi_region"] for t in context["aws_cloudtrails"]):
            found.append(("identity", 20, "No CloudTrail covers every region; make one multi-region."))
        covered = {detector.get("region") for detector in context.get("aws_guardduty_detectors", [])}
        missing = [
            region["name"] for region in context.get("aws_regions", [])
            if region["in_use"] and region["name"] not in covered and "aws_guardduty_detectors" not in region["unread"]
        ]
        if missing:
            found.append(("identity", 10, f"GuardDuty is off in {', '.join(missing)}."))
        silent = [vpc["id"] for vpc in context.get("vpcs", [])
                  if vpc.get("flow_logs_enabled") is False and not vpc.get("is_default")]
        if silent:
            found.append(("network", 10, f"Turn on flow logs for VPC {', '.join(silent)}."))
        plain = [volume["name"] for volume in context.get("aws_ebs_volumes", []) if not volume["encrypted"]]
        if plain:
            found.append(("data", 20, f"Disks are not encrypted: {', '.join(plain)}."))
        return found

    def _score_k8s_mesh(self, mesh: dict[str, Any]) -> dict[str, Any]:
        """Scores a k3s mesh. Every control is mandatory: one failure is NON_COMPLIANT."""
        pods = [
            p for p in mesh.get("pods", [])
            if not p.get("metadata", {}).get("deletionTimestamp")
            and p.get("status", {}).get("phase") not in ("Succeeded", "Failed")
            # The label alone is not enough: anyone could add it to hide a pod
            and not ("verify-deployment/probe" in p.get("metadata", {}).get("labels", {})
                     and p["metadata"].get("name") in PROBE_PODS)
        ]
        if not pods:
            return self._k8s_result(0.0, 0.0, 0.0, ["Mesh: no workload pods found; an empty mesh is non-compliant."])

        mtls = self._check_mtls(mesh)
        authz = self._check_authorization(mesh)
        network = self._check_network_policies(mesh)
        sidecars = self._check_sidecars(pods)
        control_plane = self._check_control_plane(mesh)
        secrets = self._check_secrets(mesh)
        quotas = self._check_quotas_and_events(mesh)
        admission = self._check_admission(mesh)

        return self._k8s_result(
            0.0 if (network or quotas) else 100.0,
            0.0 if (authz or secrets or admission) else 100.0,
            0.0 if (mtls or sidecars or control_plane) else 100.0,
            mtls + authz + network + sidecars + control_plane + secrets + quotas + admission,
        )

    def _k8s_result(self, network: float, identity: float, transport: float, tips: list[str]) -> dict[str, Any]:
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
    def _ref(kind: str, obj: dict[str, Any]) -> str:
        meta = obj.get("metadata", {})
        return f"{kind} {meta.get('namespace')}/{meta.get('name')}"

    def _check_mtls(self, mesh: dict[str, Any]) -> list[str]:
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

    @staticmethod
    def _admits_anyone(rule: dict[str, Any]) -> bool:
        """True unless every way to match this ALLOW rule names who may call."""
        def names_callers(source: dict[str, Any]) -> bool:
            # The not* fields only exclude some callers, so everyone else still gets in
            allowed = [values for field, values in source.items() if not field.startswith("not") and values]
            return any("*" not in values for values in allowed)

        if any(c.get("values") and "*" not in c["values"] and c.get("key", "").startswith(("source.", "request.auth."))
               for c in rule.get("when") or []):
            return False
        sources = [entry.get("source") or {} for entry in rule.get("from") or []]
        return not sources or not all(names_callers(source) for source in sources)

    def _check_authorization(self, mesh: dict[str, Any]) -> list[str]:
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
            if any(self._admits_anyone(rule) for rule in spec.get("rules") or []):
                tips.append(f"Authorization: {self._ref('AuthorizationPolicy', policy)} allows callers it does not name.")
        return tips

    def _check_network_policies(self, mesh: dict[str, Any]) -> list[str]:
        def admits_anyone(rule: dict[str, Any]) -> bool:
            peers = rule.get("from") or []
            return not peers or any(
                covers_internet((peer.get("ipBlock") or {}).get("cidr", ""))
                or ("ipBlock" not in peer and not peer.get("namespaceSelector") and not peer.get("podSelector")
                    and "namespaceSelector" in peer)
                for peer in peers
            )

        tips = []
        policies = mesh.get("network_policies", [])
        if not any(not p.get("spec", {}).get("podSelector")
                   and "Ingress" in p.get("spec", {}).get("policyTypes", [])
                   and not p.get("spec", {}).get("ingress") for p in policies):
            tips.append("Network: no default-deny ingress NetworkPolicy.")
        # Policies add up, so one open rule undoes the default deny for the pods it selects
        for policy in policies:
            if any(admits_anyone(rule) for rule in policy.get("spec", {}).get("ingress") or []):
                tips.append(f"Network: {self._ref('NetworkPolicy', policy)} allows ingress from anywhere.")
        return tips

    def _check_sidecars(self, pods: list[dict[str, Any]]) -> list[str]:
        tips = []
        for pod in pods:
            status = pod.get("status", {})
            # Native sidecars report under initContainerStatuses
            statuses = status.get("containerStatuses", []) + status.get("initContainerStatuses", [])
            if not any(c.get("name") == "istio-proxy" and c.get("ready") is True for c in statuses):
                tips.append(f"Sidecar: {self._ref('Pod', pod)} has no ready istio-proxy.")
            annotations = pod.get("metadata", {}).get("annotations") or {}
            if (annotations.get("traffic.sidecar.istio.io/excludeInboundPorts")
                    or annotations.get("traffic.sidecar.istio.io/includeInboundPorts", "*") != "*"):
                tips.append(f"Sidecar: {self._ref('Pod', pod)} lets some inbound ports skip istio-proxy.")
        return tips

    @staticmethod
    def _parse_quantity(value: Any) -> float | None:
        if value is None:
            return None
        s = str(value).strip()
        if not s:
            return None
        units = {
            "m": 1e-3,
            "Ki": 1024, "Mi": 1024 ** 2, "Gi": 1024 ** 3, "Ti": 1024 ** 4,
            "K": 1e3, "k": 1e3, "M": 1e6, "G": 1e9, "T": 1e12,
        }
        for suffix, mult in units.items():
            if s.endswith(suffix):
                try:
                    return float(s[: -len(suffix)]) * mult
                except ValueError:
                    return None
        try:
            return float(s)
        except ValueError:
            return None

    def _check_control_plane(self, mesh: dict[str, Any]) -> list[str]:
        tips = []
        if "istio_deployments" in mesh:
            deploys = {d.get("metadata", {}).get("name"): d for d in mesh.get("istio_deployments", [])}
            istiod = deploys.get("istiod")
            if not istiod or (istiod.get("status", {}).get("availableReplicas") or 0) < 1:
                tips.append("ControlPlane: Deployment istio-system/istiod has no available replicas.")
        if "istio_daemonsets" in mesh:
            for ds in mesh.get("istio_daemonsets", []):
                name = ds.get("metadata", {}).get("name", "")
                if "cni" in name:
                    st = ds.get("status", {})
                    desired = st.get("desiredNumberScheduled") or 0
                    ready = st.get("numberReady") or 0
                    if desired < 1 or ready < desired:
                        tips.append(
                            f"ControlPlane: {self._ref('DaemonSet', ds)} ready {ready}/{desired}."
                        )
        return tips

    def _check_secrets(self, mesh: dict[str, Any]) -> list[str]:
        tips = []
        for css in mesh.get("cluster_secret_stores", []):
            conds = css.get("status", {}).get("conditions", [])
            ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)
            if not ready:
                tips.append(f"Secrets: ClusterSecretStore {css.get('metadata', {}).get('name')} is not Ready.")
        for es in mesh.get("external_secrets", []):
            conds = es.get("status", {}).get("conditions", [])
            ready = any(c.get("type") == "Ready" and c.get("status") == "True" for c in conds)
            if not ready:
                tips.append(f"Secrets: {self._ref('ExternalSecret', es)} is not Ready.")
        return tips

    def _check_quotas_and_events(self, mesh: dict[str, Any]) -> list[str]:
        tips = []
        for rq in mesh.get("resource_quotas", []):
            status = rq.get("status", {})
            hard = status.get("hard") or rq.get("spec", {}).get("hard") or {}
            used = status.get("used") or {}
            for key, hard_val in hard.items():
                if key not in used:
                    continue
                h = self._parse_quantity(hard_val)
                u = self._parse_quantity(used[key])
                if h is not None and u is not None and u > h:
                    tips.append(
                        f"Quota: {self._ref('ResourceQuota', rq)} {key} used {used[key]} exceeds hard limit {hard_val}."
                    )
        seen = set()
        for ev in mesh.get("events", []):
            if ev.get("reason") != "FailedCreate":
                continue
            msg = str(ev.get("message") or "")
            if "PodSecurity" in msg or "exceeded quota" in msg:
                reason_key = "PodSecurity" if "PodSecurity" in msg else "ResourceQuota"
                if reason_key not in seen:
                    seen.add(reason_key)
                    tips.append(f"Admission: FailedCreate event blocked by {reason_key}: {msg[:120]}")
        return tips

    def _check_admission(self, mesh: dict[str, Any]) -> list[str]:
        tips = []
        ns_obj = mesh.get("namespace_obj")
        if isinstance(ns_obj, dict):
            labels = ns_obj.get("metadata", {}).get("labels") or {}
            ns_name = ns_obj.get("metadata", {}).get("name") or mesh.get("namespace")
            if labels.get("istio-injection") != "enabled" and not labels.get("istio.io/rev"):
                tips.append(f"Admission: Namespace {ns_name} lacks istio-injection=enabled (or istio.io/rev) label.")
            enforce = labels.get("pod-security.kubernetes.io/enforce")
            if enforce not in ("restricted", "baseline"):
                tips.append(
                    f"Admission: Namespace {ns_name} lacks pod-security.kubernetes.io/enforce=restricted|baseline."
                )
        def works(configs: list[dict[str, Any]]) -> bool:
            return any(
                "istio" in (config.get("metadata", {}).get("name") or "").lower()
                and config.get("webhooks")
                and all(hook.get("failurePolicy", "Fail") == "Fail" for hook in config["webhooks"])
                for config in configs
            )

        if "mutating_webhooks" in mesh and not works(mesh["mutating_webhooks"]):
            tips.append("Admission: no enforcing Istio MutatingWebhookConfiguration found for mesh injection.")
        if "validating_webhooks" in mesh and not works(mesh["validating_webhooks"]):
            tips.append("Admission: no enforcing Istio ValidatingWebhookConfiguration found for mesh policy validation.")
        return tips
