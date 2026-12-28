import json
import logging
import re
import subprocess
from typing import Any

logger = logging.getLogger("nit-fabric.discovery.gcp")

# The project does not use the service at all, which is not the same as being refused an answer
NOT_IN_USE = ("SERVICE_DISABLED", "has not been used in project")
# Registries where only the maintainers can publish, so allowing all of them opens nothing to strangers
CLOSED_REGISTRIES = ("gke.gcr.io", "registry.k8s.io")


class GCPDiscoverer:
    def __init__(self):
        pass

    def _sanitize_string(self, val: str, regex: str = r"[a-zA-Z0-9][a-zA-Z0-9\-\.\@\_\/]*") -> str:
        """Prevents argument injection by validating parameters against strict character classes."""
        if not val:
            return ""
        if not re.fullmatch(regex, val):
            raise ValueError(f"Security Constraint: Input string contains invalid characters: {val}")
        return val


    def _run_cli(self, cmd: list[str]) -> str:
        logger.debug(f"Executing GCP CLI command: {' '.join(cmd)}")
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=True)
            return result.stdout
        except subprocess.CalledProcessError as e:
            error_msg = f"GCP CLI Command failed: {' '.join(cmd)}\nReturn Code: {e.returncode}\nStderr: {e.stderr}"
            logger.error(error_msg)
            raise RuntimeError(error_msg) from e
        except FileNotFoundError as e:
            error_msg = f"gcloud SDK command not found: {cmd[0]}"
            logger.error(error_msg)
            raise RuntimeError(error_msg) from e

    def _query(self, cmd: list[str], expected_type: type = list, source: str = "") -> Any:
        label = source or " ".join(cmd)
        out = self._run_cli(cmd)
        if not out or not out.strip():
            raise RuntimeError(f"Empty response from GCP CLI for {label}: {' '.join(cmd)}")
        try:
            data = json.loads(out)
        except json.JSONDecodeError as e:
            raise RuntimeError(f"Malformed JSON from GCP CLI for {label}: {e}") from e
        if not isinstance(data, expected_type):
            raise RuntimeError(
                f"Unexpected JSON shape for {label}: expected {expected_type.__name__}, got {type(data).__name__}"
            )
        return data

    @staticmethod
    def _metadata_map(resource: dict[str, Any], field: str = "metadata") -> dict[str, str]:
        items = (resource.get(field) or {}).get("items") or []
        return {
            str(item.get("key", "")).lower(): str(item.get("value", "")).strip()
            for item in items
            if isinstance(item, dict) and "key" in item
        }

    def get_project_metadata(self, project_id: str) -> dict[str, Any]:
        """Fetches Compute Engine project metadata (used for inherited enable-oslogin checks)."""
        project_id = self._sanitize_string(project_id)
        return self._query([
            "gcloud", "compute", "project-info", "describe",
            f"--project={project_id}", "--format=json"
        ], expected_type=dict, source="gcp_project_metadata")

    def get_shared_vpc_topology(self, host_project: str) -> dict[str, Any]:
        """Maps host project and associated service projects + usable subnets."""
        host_project = self._sanitize_string(host_project)
        try:
            srv_data = self._query([
                "gcloud", "compute", "shared-vpc", "list-associated-resources",
                host_project, "--format=json"
            ], expected_type=list, source="gcp_shared_vpc")
        except RuntimeError as e:
            # gcloud reports an ordinary project as an error, but that is an answer: nothing is shared
            if "is not a shared VPC host project" not in str(e):
                raise
            srv_data = []
        service_projects = [
            item["resourceId"] for item in srv_data
            if item.get("resourceType") == "PROJECT"
        ]

        sub_data = self._query([
            "gcloud", "compute", "networks", "subnets", "list-usable",
            f"--project={host_project}", "--format=json"
        ], expected_type=list, source="gcp_shared_vpc")

        return {
            "host_project": host_project,
            "service_projects": service_projects,
            "usable_subnets": sub_data
        }

    def get_vpc_peerings(self, project_id: str) -> list[dict[str, Any]]:
        """Audits active VPC network peerings to verify project isolation."""
        project_id = self._sanitize_string(project_id)
        return self._query([
            "gcloud", "compute", "networks", "peerings", "list",
            f"--project={project_id}", "--format=json"
        ], expected_type=list, source="gcp_peerings")

    def get_hierarchical_firewalls(self, parent_id: str) -> list[dict[str, Any]]:
        """Audits Org or Folder level effective firewall policies."""
        parent_id = self._sanitize_string(parent_id)
        # e.g., parent_id = "organizations/123456" or "folders/78910"
        return self._query([
            "gcloud", "compute", "firewall-policies", "list",
            f"--parent={parent_id}", "--format=json"
        ], expected_type=list, source="gcp_hierarchical_firewalls")

    def get_project_firewall_rules(self, project_id: str) -> list[dict[str, Any]]:
        """Fetches project-level firewall rules to detect shadow policies."""
        project_id = self._sanitize_string(project_id)
        data = self._query([
            "gcloud", "compute", "firewall-rules", "list",
            f"--project={project_id}", "--format=json"
        ], expected_type=list, source="gcp_firewall_rules")
        return [
            {
                "name": f["name"],
                "network": f["network"].split("/")[-1],
                "direction": f.get("direction", "INGRESS"),
                "allowed": f.get("allowed", []),
                "denied": f.get("denied", []),
                "action": "deny" if f.get("denied") else "allow",
                "source_ranges": f.get("sourceRanges", []),
                "disabled": f.get("disabled", False),
                "priority": f.get("priority", 1000)
            } for f in data
        ]

    def audit_workload_identity(self, gsa_email: str) -> list[str]:
        """Audits KSA-to-GSA Workload Identity bindings."""
        gsa_email = self._sanitize_string(gsa_email)
        policy = self._query([
            "gcloud", "iam", "service-accounts", "get-iam-policy",
            gsa_email, "--format=json"
        ], expected_type=dict, source="gcp_workload_identity")
        bindings = []
        for b in policy.get("bindings", []):
            if b.get("role") == "roles/iam.workloadIdentityUser":
                for member in b.get("members", []):
                    if "svc.id.goog" in member:
                        # Extract KSA namespace/name e.g., serviceAccount:project.svc.id.goog[ns/ksa]
                        ksa = member.split("[")[-1].rstrip("]")
                        bindings.append(ksa)
        return bindings

    def get_project_iam_policy(self, project_id: str) -> list[dict[str, Any]]:
        """Audits project-level IAM bindings to detect GSA over-privileges."""
        project_id = self._sanitize_string(project_id)
        data = self._query([
            "gcloud", "projects", "get-iam-policy", project_id, "--format=json"
        ], expected_type=dict, source="gcp_iam_policies")
        return data.get("bindings", [])

    def get_asset_inventory_resources(self, project_id: str) -> list[dict[str, Any]]:
        """Fetches a point-in-time snapshot of resources via Cloud Asset Inventory."""
        project_id = self._sanitize_string(project_id)
        return self._query([
            "gcloud", "asset", "search-all-resources",
            f"--scope=projects/{project_id}", "--format=json"
        ], expected_type=list, source="gcp_assets")

    def get_instances(self, project_id: str, project_oslogin_enabled: bool = False) -> list[dict[str, Any]]:
        """Fetches Compute Engine instances to audit public IP, SA, and SSH key posture."""
        project_id = self._sanitize_string(project_id)
        data = self._query([
            "gcloud", "compute", "instances", "list",
            f"--project={project_id}", "--format=json"
        ], expected_type=list, source="gcp_instances")
        results = []
        for i in data:
            has_external = False
            for ni in i.get("networkInterfaces", []):
                for ac in ni.get("accessConfigs", []):
                    if ac.get("type") == "ONE_TO_ONE_NAT":
                        has_external = True
                        break
            using_default_sa = any(
                str(sa.get("email", "")).endswith("-compute@developer.gserviceaccount.com")
                for sa in i.get("serviceAccounts", [])
            )
            meta = self._metadata_map(i, "metadata")
            if "enable-oslogin" in meta:
                oslogin_enabled = meta["enable-oslogin"].upper() == "TRUE"
            else:
                oslogin_enabled = bool(project_oslogin_enabled)
            # GCE ignores metadata SSH keys when OS Login is enabled on the instance or inherited from project metadata.
            if oslogin_enabled:
                block_project_ssh_keys = True
            else:
                block_project_ssh_keys = meta.get("block-project-ssh-keys", "").upper() == "TRUE"
            results.append({
                "name": i["name"],
                "has_external_ip": has_external,
                "zone": i["zone"].split("/")[-1],
                "using_default_service_account": using_default_sa,
                "oslogin_enabled": oslogin_enabled,
                "block_project_ssh_keys": block_project_ssh_keys,
            })
        return results

    @staticmethod
    def _flag(config: Any, key: str) -> bool | None:
        """gcloud omits false booleans, so a missing key means False only when its config object is present."""
        return bool(config.get(key, False)) if isinstance(config, dict) else None

    @classmethod
    def _private_endpoint(cls, cluster: dict[str, Any]) -> bool | None:
        endpoints = cluster.get("controlPlaneEndpointsConfig")
        if isinstance(endpoints, dict) and isinstance(endpoints.get("ipEndpointsConfig"), dict):
            public_ip = cls._flag(endpoints["ipEndpointsConfig"], "enablePublicEndpoint")
            public_dns = cls._flag(endpoints.get("dnsEndpointConfig"), "allowExternalTraffic")
            if public_ip or public_dns:
                return False
            return None if public_dns is None else True
        return cls._flag(cluster.get("privateClusterConfig"), "enablePrivateEndpoint")

    @staticmethod
    def _binauthz_bypassed(policy: dict[str, Any]) -> bool:
        """An allowlist entry or a narrower rule can let any image in, however strict the default rule is."""
        for entry in policy.get("admissionWhitelistPatterns") or []:
            host, _, image = entry.get("namePattern", "").partition("/")
            # A wildcard in the first part after the host covers names that anyone can register
            if "*" in host or ("*" in image.split("/")[0] and ":" not in image and "@" not in image
                               and host not in CLOSED_REGISTRIES):
                return True
        return any(
            rule.get("evaluationMode") == "ALWAYS_ALLOW"
            for kind in ("kubernetesNamespaceAdmissionRules", "kubernetesServiceAccountAdmissionRules",
                         "istioServiceIdentityAdmissionRules")
            for rule in (policy.get(kind) or {}).values()
        )

    def apply_binauthz_policy(self, project_id: str, clusters: list[dict[str, Any]]) -> None:
        """A cluster set to enforce is only as strict as the project policy it enforces."""
        enforced = [c for c in clusters if c["binary_authorization"] == "ENFORCED"]
        if not enforced:
            return
        # Unknown until the policy has been read, so a failed query cannot leave ENFORCED behind
        for cluster in enforced:
            cluster["binary_authorization"] = None
        project_id = self._sanitize_string(project_id)
        policy = self._query([
            "gcloud", "container", "binauthz", "policy", "export",
            f"--project={project_id}", "--format=json"
        ], expected_type=dict, source="gcp_binauthz_policy")
        default_rule = policy.get("defaultAdmissionRule")
        if not isinstance(default_rule, dict):
            raise RuntimeError("Binary Authorization policy has no defaultAdmissionRule")
        cluster_rules = policy.get("clusterAdmissionRules") or {}
        bypassed = self._binauthz_bypassed(policy)
        for cluster in enforced:
            rule = cluster_rules.get(f"{cluster['location']}.{cluster['name']}", default_rule)
            if rule.get("evaluationMode") == "ALWAYS_ALLOW":
                cluster["binary_authorization"] = "ALWAYS_ALLOW"
            elif bypassed:
                cluster["binary_authorization"] = "BYPASSED"
            elif rule.get("enforcementMode") == "ENFORCED_BLOCK_AND_AUDIT_LOG":
                cluster["binary_authorization"] = "ENFORCED"
            else:
                cluster["binary_authorization"] = rule.get("enforcementMode")

    def get_gke_clusters(self, project_id: str) -> list[dict[str, Any]]:
        """Fetches GKE clusters to audit control-plane, identity, encryption, and admission posture."""
        project_id = self._sanitize_string(project_id)
        data = self._query([
            "gcloud", "container", "clusters", "list",
            f"--project={project_id}", "--format=json"
        ], expected_type=list, source="gke_clusters")
        results = []
        for c in data:
            autopilot_enabled = bool((c.get("autopilot") or {}).get("enabled", False))

            wi_cfg = c.get("workloadIdentityConfig")
            if isinstance(wi_cfg, dict) and wi_cfg.get("workloadPool"):
                workload_identity_enabled = True
            elif "workloadIdentityConfig" in c:
                workload_identity_enabled = False
            elif autopilot_enabled:
                workload_identity_enabled = True
            else:
                workload_identity_enabled = None

            binauth_cfg = c.get("binaryAuthorization")
            if isinstance(binauth_cfg, dict):
                eval_mode = binauth_cfg.get("evaluationMode")
                if eval_mode == "PROJECT_SINGLETON_POLICY_ENFORCE":
                    binary_authorization = "ENFORCED"
                elif eval_mode:
                    binary_authorization = str(eval_mode)
                else:
                    binary_authorization = "ENFORCED" if binauth_cfg.get("enabled") else "DISABLED"
            else:
                binary_authorization = None

            private_endpoint_enabled = self._private_endpoint(c)
            master_authorized_networks_enabled = self._flag(c.get("masterAuthorizedNetworksConfig"), "enabled")

            db_cfg = c.get("databaseEncryption")
            database_encryption_state = (
                str(db_cfg["state"])
                if isinstance(db_cfg, dict) and db_cfg.get("state")
                else None
            )

            addons_cfg = c.get("addonsConfig")
            if isinstance(addons_cfg, dict):
                k8s_dash = addons_cfg.get("kubernetesDashboard")
                if isinstance(k8s_dash, dict) and "disabled" in k8s_dash:
                    dashboard_enabled = not bool(k8s_dash["disabled"])
                else:
                    dashboard_enabled = False
            elif autopilot_enabled:
                dashboard_enabled = False
            else:
                dashboard_enabled = None

            legacy_auth_enabled = self._flag(c.get("legacyAbac"), "enabled")
            if legacy_auth_enabled is None and autopilot_enabled:
                legacy_auth_enabled = False

            results.append({
                "name": c["name"],
                "location": c["location"],
                "autopilot_enabled": autopilot_enabled,
                "workload_identity_enabled": workload_identity_enabled,
                "binary_authorization": binary_authorization,
                "private_endpoint_enabled": private_endpoint_enabled,
                "master_authorized_networks_enabled": master_authorized_networks_enabled,
                "database_encryption_state": database_encryption_state,
                "dashboard_enabled": dashboard_enabled,
                "legacy_auth_enabled": legacy_auth_enabled,
                "node_pools": [np["name"] for np in c.get("nodePools", [])],
            })
        return results

    def get_subnets(self, project_id: str) -> list[dict[str, Any]]:
        """Fetches VPC subnets to audit Private Google Access and flow log properties."""
        project_id = self._sanitize_string(project_id)
        data = self._query([
            "gcloud", "compute", "networks", "subnets", "list",
            f"--project={project_id}", "--format=json"
        ], expected_type=list, source="gcp_subnets")
        return [
            {
                "name": s["name"],
                "private_google_access": s.get("privateIpGoogleAccess", False),
                "flow_logs_enabled": bool(s.get("enableFlowLogs", False)),
                "region": s["region"].split("/")[-1],
                # An IPv6-only subnet has no ipCidrRange
                "cidrs": [r["ipCidrRange"] for r in (s, *(s.get("secondaryIpRanges") or [])) if r.get("ipCidrRange")],
            } for s in data
        ]

    def get_vpc_service_controls(self, parent_id: str) -> list[dict[str, Any]]:
        """Audits active VPC Service Controls policies, which exist only at organization level."""
        kind, _, org_id = parent_id.partition("/")
        if kind != "organizations" or not org_id:
            raise RuntimeError("VPC Service Controls need an organization; none is the direct parent of this project")
        org_id = self._sanitize_string(org_id)
        return self._query([
            "gcloud", "access-context-manager", "policies", "list",
            f"--organization={org_id}", "--format=json"
        ], expected_type=list, source="gcp_vpc_sc")

    def get_scc_findings(self, project_id: str) -> list[dict[str, Any]]:
        """Audits Security Command Center findings for vulnerabilities."""
        project_id = self._sanitize_string(project_id)
        data = self._query([
            "gcloud", "scc", "findings", "list",
            f"projects/{project_id}", "--format=json"
        ], expected_type=list, source="gcp_scc_findings")
        return [
            {
                "category": f["finding"]["category"],
                "resource": f["finding"]["resourceName"],
                "severity": f["finding"]["severity"]
            } for f in data
            if f["finding"].get("state", "ACTIVE") == "ACTIVE" and f["finding"].get("mute") != "MUTED"
        ]

    def get_resource_locations(self, project_id: str) -> list[dict[str, Any]]:
        """Reads the resource location constraint in effect on the project, inherited rules included."""
        project_id = self._sanitize_string(project_id)
        policy = self._query([
            "gcloud", "resource-manager", "org-policies", "describe",
            "constraints/gcp.resourceLocations", f"--project={project_id}", "--effective", "--format=json"
        ], expected_type=dict, source="gcp_resource_locations")
        return [policy] if policy else []

    def get_logging_sinks(self, project_id: str) -> list[dict[str, Any]]:
        """Fetches user-made log sinks; every project already has _Default and _Required."""
        project_id = self._sanitize_string(project_id)
        data = self._query([
            "gcloud", "logging", "sinks", "list", f"--project={project_id}", "--format=json"
        ], expected_type=list, source="gcp_logging_sinks")
        return [
            {"name": s["name"], "destination": s.get("destination", "")}
            for s in data if s["name"] not in ("_Default", "_Required")
        ]

    def get_nat_gateways(self, project_id: str) -> list[dict[str, Any]]:
        """Fetches Cloud NAT gateways, which gcloud reports as part of their router."""
        project_id = self._sanitize_string(project_id)
        data = self._query([
            "gcloud", "compute", "routers", "list", f"--project={project_id}", "--format=json"
        ], expected_type=list, source="nat_gateways")
        return [
            {"name": nat["name"], "router": r["name"], "region": r["region"].split("/")[-1]}
            for r in data for nat in r.get("nats") or []
        ]

    def get_probes(self, project_id: str) -> list[dict[str, Any]]:
        """Cloud Run services labelled as nit-fabric probes that already have a URL."""
        project_id = self._sanitize_string(project_id)
        data = self._query([
            "gcloud", "run", "services", "list", f"--project={project_id}", "--format=json"
        ], expected_type=list, source="gcp_probes")
        return [
            {"name": s["metadata"]["name"], "url": s["status"]["url"], "cloud": "gcp"}
            for s in data
            if (s["metadata"].get("labels") or {}).get("nit-fabric-type") == "probe"
            and (s.get("status") or {}).get("url")
        ]

    def discover_all(self, project_id: str, parent_id: str = "") -> dict[str, Any]:
        """Orchestrates comprehensive GCP sovereignty mapping."""
        unverified_sources: list[dict[str, Any]] = []

        def _optional(source: str, fn, default: Any):
            try:
                return fn()
            except Exception as e:
                logger.warning(f"Optional GCP source '{source}' unverified: {e}")
                item: dict[str, Any] = {"source": source, "reason": str(e)}
                if any(sign in str(e) for sign in NOT_IN_USE) or (source == "gcp_vpc_sc" and not parent_id):
                    item["not_applicable"] = True
                unverified_sources.append(item)
                return default

        project_meta = _optional(
            "gcp_project_metadata",
            lambda: self.get_project_metadata(project_id),
            {},
        )
        project_oslogin = (
            self._metadata_map(project_meta, "commonInstanceMetadata")
            .get("enable-oslogin", "")
            .upper() == "TRUE"
        )

        # Mandatory sources raise RuntimeError directly on failure.
        result: dict[str, Any] = {
            "gcp_firewall_rules": self.get_project_firewall_rules(project_id),
            "gcp_iam_policies": self.get_project_iam_policy(project_id),
            "gcp_instances": self.get_instances(project_id, project_oslogin_enabled=project_oslogin),
            "gke_clusters": self.get_gke_clusters(project_id),
            "gcp_subnets": self.get_subnets(project_id),
            "gcp_shared_vpc": _optional(
                "gcp_shared_vpc",
                lambda: self.get_shared_vpc_topology(project_id),
                {"host_project": project_id, "service_projects": [], "usable_subnets": []},
            ),
            "gcp_peerings": _optional(
                "gcp_peerings",
                lambda: self.get_vpc_peerings(project_id),
                [],
            ),
            "gcp_assets": _optional(
                "gcp_assets",
                lambda: self.get_asset_inventory_resources(project_id),
                [],
            ),
            "gcp_vpc_sc": _optional(
                "gcp_vpc_sc",
                lambda: self.get_vpc_service_controls(parent_id),
                [],
            ),
            "gcp_scc_findings": _optional(
                "gcp_scc_findings",
                lambda: self.get_scc_findings(project_id),
                [],
            ),
            "gcp_resource_locations": _optional(
                "gcp_resource_locations",
                lambda: self.get_resource_locations(project_id),
                [],
            ),
            # None, not []: an empty list would claim that none exist
            "gcp_logging_sinks": _optional(
                "gcp_logging_sinks",
                lambda: self.get_logging_sinks(project_id),
                None,
            ),
            "nat_gateways": _optional(
                "nat_gateways",
                lambda: self.get_nat_gateways(project_id),
                None,
            ),
            "gcp_probes": _optional(
                "gcp_probes",
                lambda: self.get_probes(project_id),
                None,
            ),
        }

        _optional(
            "gcp_binauthz_policy",
            lambda: self.apply_binauthz_policy(project_id, result["gke_clusters"]),
            None,
        )

        if parent_id:
            result["gcp_hierarchical_firewalls"] = _optional(
                "gcp_hierarchical_firewalls",
                lambda: self.get_hierarchical_firewalls(parent_id),
                [],
            )
        else:
            result["gcp_hierarchical_firewalls"] = []
            unverified_sources.append({
                "source": "gcp_hierarchical_firewalls",
                "reason": "no parent org/folder ID resolved",
                "not_applicable": True,
            })

        result["unverified_sources"] = unverified_sources
        return result
