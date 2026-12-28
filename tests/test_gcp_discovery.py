import importlib.util
import json
import os
import sys
import unittest
from unittest.mock import patch

# Adjust path to import nit_fabric modules
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from nit_fabric.discover import CloudDiscoverer
from nit_fabric.gcp_discoverer import GCPDiscoverer
from nit_fabric.policies import ResourceAttributePolicy, ResourceExistencePolicy
from nit_fabric.sovereignty_governor import SovereigntyGovernor

# Shape captured from a live Autopilot cluster: gcloud omits false booleans instead of printing them.
LIVE_CLUSTER = {
    "name": "live-gke",
    "location": "us-central1",
    "autopilot": {"enabled": True},
    "workloadIdentityConfig": {"workloadPool": "p.svc.id.goog"},
    "binaryAuthorization": {"evaluationMode": "PROJECT_SINGLETON_POLICY_ENFORCE"},
    "databaseEncryption": {"state": "ENCRYPTED"},
    "legacyAbac": {},
    "addonsConfig": {"kubernetesDashboard": {"disabled": True}},
    "masterAuthorizedNetworksConfig": {"enabled": True},
    "privateClusterConfig": {"enablePrivateNodes": True},
    "controlPlaneEndpointsConfig": {
        "dnsEndpointConfig": {"allowExternalTraffic": False},
        "ipEndpointsConfig": {"enabled": True, "enablePublicEndpoint": True},
    },
}
DENY_POLICY = {"defaultAdmissionRule": {
    "evaluationMode": "ALWAYS_DENY", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"}}
ALLOW_POLICY = {"defaultAdmissionRule": {
    "evaluationMode": "ALWAYS_ALLOW", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"}}


class TestLiveGcloudShapes(unittest.TestCase):
    def setUp(self):
        self.discoverer = GCPDiscoverer()
        self.calls = []

    def _cluster(self, **changes):
        cluster = {**LIVE_CLUSTER, **changes}
        with patch.object(GCPDiscoverer, "_run_cli", return_value=json.dumps([cluster])):
            return self.discoverer.get_gke_clusters("my-project")[0]

    def _discover(self, policy=DENY_POLICY, parent="", cluster=None, shared_vpc="[]"):
        def fake_cli(cmd):
            joined = " ".join(cmd)
            self.calls.append(joined)
            if "clusters list" in joined:
                return json.dumps([cluster or LIVE_CLUSTER])
            if "binauthz policy" in joined:
                if isinstance(policy, Exception):
                    raise policy
                return json.dumps(policy)
            if "shared-vpc" in joined:
                if isinstance(shared_vpc, Exception):
                    raise shared_vpc
                return shared_vpc
            if "get-iam-policy" in joined or "project-info" in joined or "org-policies" in joined:
                return "{}"
            return "[]"

        with patch.object(GCPDiscoverer, "_run_cli", side_effect=fake_cli):
            return self.discoverer.discover_all("my-project", parent)

    @staticmethod
    def _unverified(context):
        return {u["source"]: u["reason"] for u in context["unverified_sources"]}

    def test_public_endpoint_is_a_failure_not_an_unknown(self):
        self.assertIs(self._cluster()["private_endpoint_enabled"], False)
        result = SovereigntyGovernor().calculate_score(self._discover())
        self.assertEqual(result["compliance_status"], "NON_COMPLIANT")
        self.assertTrue(any("private control-plane endpoint" in t for t in result["remediation_tips"]))

    def test_private_endpoint_shapes(self):
        private_ip = {"dnsEndpointConfig": {}, "ipEndpointsConfig": {"enabled": True}}
        self.assertIs(self._cluster(controlPlaneEndpointsConfig=private_ip)["private_endpoint_enabled"], True)
        open_dns = {"dnsEndpointConfig": {"allowExternalTraffic": True}, "ipEndpointsConfig": {"enabled": True}}
        self.assertIs(self._cluster(controlPlaneEndpointsConfig=open_dns)["private_endpoint_enabled"], False)
        legacy = self._cluster(controlPlaneEndpointsConfig=None)
        self.assertIs(legacy["private_endpoint_enabled"], False)
        legacy = self._cluster(controlPlaneEndpointsConfig=None, privateClusterConfig={"enablePrivateEndpoint": True})
        self.assertIs(legacy["private_endpoint_enabled"], True)
        absent = self._cluster(controlPlaneEndpointsConfig=None, privateClusterConfig=None)
        self.assertIsNone(absent["private_endpoint_enabled"])

    def test_empty_config_objects_mean_disabled(self):
        cluster = self._cluster(autopilot={}, masterAuthorizedNetworksConfig={}, binaryAuthorization={})
        self.assertIs(cluster["master_authorized_networks_enabled"], False)
        self.assertIs(cluster["legacy_auth_enabled"], False)
        self.assertEqual(cluster["binary_authorization"], "DISABLED")

    def test_enforced_cluster_with_allow_all_policy_is_not_enforced(self):
        self.assertEqual(self._discover(DENY_POLICY)["gke_clusters"][0]["binary_authorization"], "ENFORCED")
        self.assertEqual(self._discover(ALLOW_POLICY)["gke_clusters"][0]["binary_authorization"], "ALWAYS_ALLOW")
        dry_run = {"defaultAdmissionRule": {
            "evaluationMode": "ALWAYS_DENY", "enforcementMode": "DRYRUN_AUDIT_LOG_ONLY"}}
        self.assertEqual(self._discover(dry_run)["gke_clusters"][0]["binary_authorization"], "DRYRUN_AUDIT_LOG_ONLY")

    def test_cluster_specific_admission_rule_wins_over_the_default(self):
        policy = {**ALLOW_POLICY, "clusterAdmissionRules": {
            "us-central1.live-gke": DENY_POLICY["defaultAdmissionRule"]}}
        self.assertEqual(self._discover(policy)["gke_clusters"][0]["binary_authorization"], "ENFORCED")

    def test_a_binauthz_policy_with_a_hole_is_not_enforced(self):
        strict = {"defaultAdmissionRule": {"evaluationMode": "ALWAYS_DENY",
                                           "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"}}
        allow = {"evaluationMode": "ALWAYS_ALLOW", "enforcementMode": "ENFORCED_BLOCK_AND_AUDIT_LOG"}

        def result(**changes):
            clusters = [{"name": "c", "location": "l", "binary_authorization": "ENFORCED"}]
            disc = GCPDiscoverer()
            with patch.object(disc, "_query", return_value={**strict, **changes}):
                disc.apply_binauthz_policy("p", clusters)
            return clusters[0]["binary_authorization"]

        def images(*patterns):
            return {"admissionWhitelistPatterns": [{"namePattern": p} for p in patterns]}

        self.assertEqual(result(), "ENFORCED")
        self.assertEqual(result(**images("gke.gcr.io/**", "registry.k8s.io/*", "docker.io/org/*")), "ENFORCED")
        for pattern in ("*", "**", "docker.io/*", "docker.io/**", "docker.io/l**"):
            self.assertEqual(result(**images(pattern)), "BYPASSED", pattern)
        for kind in ("kubernetesNamespaceAdmissionRules", "kubernetesServiceAccountAdmissionRules",
                     "istioServiceIdentityAdmissionRules"):
            self.assertEqual(result(**{kind: {"default": allow}}), "BYPASSED", kind)

    def test_sources_that_do_not_apply_are_told_apart_from_refused_ones(self):
        disc = GCPDiscoverer()
        for reason, unused in (("SERVICE_DISABLED", True), ("PERMISSION_DENIED", False)):
            def query(cmd, reason=reason, **_):
                if "scc" in cmd:
                    raise RuntimeError(reason)
                return {} if "describe" in cmd or "get-iam-policy" in cmd else []

            with patch.object(disc, "_query", side_effect=query):
                found = {u["source"]: u for u in disc.discover_all("p")["unverified_sources"]}
            self.assertEqual(found["gcp_scc_findings"].get("not_applicable", False), unused, reason)
            self.assertTrue(found["gcp_vpc_sc"]["not_applicable"])
            self.assertTrue(found["gcp_hierarchical_firewalls"]["not_applicable"])

    def test_closed_and_muted_scc_findings_are_left_out(self):
        disc = GCPDiscoverer()
        base = {"category": "c", "resourceName": "r", "severity": "HIGH"}
        with patch.object(disc, "_query", return_value=[
            {"finding": {**base, "state": "ACTIVE"}}, {"finding": {**base, "state": "INACTIVE"}},
            {"finding": {**base, "state": "ACTIVE", "mute": "MUTED"}},
        ]):
            self.assertEqual(len(disc.get_scc_findings("p")), 1)

    def test_unknown_dns_endpoint_is_not_private(self):
        def private(**endpoints):
            return GCPDiscoverer._private_endpoint({"controlPlaneEndpointsConfig": endpoints})

        self.assertIsNone(private(ipEndpointsConfig={"enabled": True}))
        self.assertFalse(private(ipEndpointsConfig={"enablePublicEndpoint": True}))

    def test_unreadable_binauthz_policy_is_unknown_and_reported(self):
        context = self._discover(RuntimeError("PERMISSION_DENIED"))
        self.assertIsNone(context["gke_clusters"][0]["binary_authorization"])
        self.assertIn("PERMISSION_DENIED", self._unverified(context)["gcp_binauthz_policy"])
        empty = self._discover({})
        self.assertIsNone(empty["gke_clusters"][0]["binary_authorization"])
        self.assertIn("defaultAdmissionRule", self._unverified(empty)["gcp_binauthz_policy"])

    def test_org_level_commands_carry_their_required_arguments(self):
        self._discover(parent="organizations/123")
        self.assertTrue(any("access-context-manager" in c and "--organization=123" in c for c in self.calls))
        self.assertTrue(any("org-policies" in c and "--project=my-project" in c for c in self.calls))

    def test_vpc_sc_without_an_organization_is_unverified_and_not_called(self):
        context = self._discover(parent="")
        self.assertIn("organization", self._unverified(context)["gcp_vpc_sc"])
        self.assertFalse(any("access-context-manager" in c for c in self.calls))

    def test_existence_policy_separates_uncollected_from_missing(self):
        policy = ResourceExistencePolicy("SINK", "d", params={"resource_type": "gcp_logging_sinks"})
        for uncollected in ({}, {"gcp_logging_sinks": None}):
            violation = policy.evaluate(uncollected)[0]
            self.assertTrue(violation.metadata["unverified"])
            self.assertNotIn("Deploy", violation.remediation_proposal)
        missing = policy.evaluate({"gcp_logging_sinks": []})[0]
        self.assertNotIn("unverified", missing.metadata)
        self.assertIn("Deploy", missing.remediation_proposal)
        self.assertEqual(policy.evaluate({"gcp_logging_sinks": [{"name": "central"}]}), [])

    def test_log_sinks_exclude_the_two_every_project_has(self):
        sinks = json.dumps([{"name": "_Default"}, {"name": "_Required"}, {"name": "central", "destination": "bq"}])
        with patch.object(GCPDiscoverer, "_run_cli", return_value=sinks):
            self.assertEqual([s["name"] for s in self.discoverer.get_logging_sinks("my-project")], ["central"])

    def test_cloud_nat_is_read_from_routers(self):
        routers = json.dumps([
            {"name": "r1", "region": "regions/us-central1", "nats": [{"name": "nat1"}]},
            {"name": "r2", "region": "regions/us-east1"},
        ])
        with patch.object(GCPDiscoverer, "_run_cli", return_value=routers):
            self.assertEqual(
                self.discoverer.get_nat_gateways("my-project"),
                [{"name": "nat1", "router": "r1", "region": "us-central1"}],
            )

    def test_failed_sink_and_nat_queries_are_unverified_not_missing(self):
        def fake_cli(cmd):
            joined = " ".join(cmd)
            if "sinks list" in joined or "routers list" in joined:
                raise RuntimeError("PERMISSION_DENIED")
            return "{}" if "policy" in joined or "project-info" in joined or "org-policies" in joined else "[]"

        with patch.object(GCPDiscoverer, "_run_cli", side_effect=fake_cli):
            context = self.discoverer.discover_all("my-project")
        for key in ("gcp_logging_sinks", "nat_gateways"):
            self.assertIsNone(context[key])
            self.assertIn(key, self._unverified(context))

    def test_not_a_shared_vpc_host_is_an_answer_but_other_errors_are_not(self):
        not_host = RuntimeError("HTTPError 400: 'projects/my-project' is not a shared VPC host project.")
        self.assertNotIn("gcp_shared_vpc", self._unverified(self._discover(shared_vpc=not_host)))
        denied = self._discover(shared_vpc=RuntimeError("PERMISSION_DENIED"))
        self.assertIn("gcp_shared_vpc", self._unverified(denied))


class TestGCPDiscovery(unittest.TestCase):
    def setUp(self):
        self.discoverer = GCPDiscoverer()

    def test_values_that_look_like_options_are_refused(self):
        for value in ("--project=other", "-x", "a b", "good\n"):
            with self.assertRaises(ValueError, msg=repr(value)):
                self.discoverer._sanitize_string(value)
        self.assertEqual(self.discoverer._sanitize_string("organizations/123"), "organizations/123")

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_only_labelled_services_with_a_url_are_probes(self, mock_cli):
        mock_cli.return_value = """[
            {"metadata": {"name": "probe", "labels": {"nit-fabric-type": "probe"}}, "status": {"url": "https://p"}},
            {"metadata": {"name": "starting", "labels": {"nit-fabric-type": "probe"}}, "status": {}},
            {"metadata": {"name": "web"}, "status": {"url": "https://w"}}]"""
        self.assertEqual(self.discoverer.get_probes("p"), [{"name": "probe", "url": "https://p", "cloud": "gcp"}])

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_shared_vpc_resolver(self, mock_cli):
        """Verify host and service project subnets are mapped correctly."""
        mock_cli.side_effect = [
            # gcloud compute shared-vpc list-associated-resources
            '[{"resourceId":"service-proj-01", "resourceType":"PROJECT"}]',
            # gcloud compute networks subnets list-usable
            '[{"ipCidrRange":"10.10.1.0/24", "network":"host-vpc", "subnet":"usable-sub-01"}]'
        ]
        
        shared_vpc_data = self.discoverer.get_shared_vpc_topology("host-proj-01")
        self.assertEqual(shared_vpc_data["host_project"], "host-proj-01")
        self.assertIn("service-proj-01", shared_vpc_data["service_projects"])
        self.assertEqual(len(shared_vpc_data["usable_subnets"]), 1)
        self.assertEqual(shared_vpc_data["usable_subnets"][0]["subnet"], "usable-sub-01")

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_vpc_peerings(self, mock_cli):
        """Verify VPC network peerings are parsed correctly."""
        mock_cli.return_value = '[{"name": "peering-01", "network": "https://www.googleapis.com/.../default", "peerNetwork": "https://www.googleapis.com/.../peer-vpc", "state": "ACTIVE"}]'
        peerings = self.discoverer.get_vpc_peerings("my-project")
        self.assertEqual(len(peerings), 1)
        self.assertEqual(peerings[0]["name"], "peering-01")
        self.assertEqual(peerings[0]["state"], "ACTIVE")

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_hierarchical_firewalls(self, mock_cli):
        """Verify Org/Folder level firewall policies are resolved."""
        mock_cli.return_value = '[{"name":"org-policy-01", "rules":[{"priority":10, "action":"deny", "direction":"EGRESS", "match":{"destRanges":["0.0.0.0/0"]}}]}]'
        
        policies = self.discoverer.get_hierarchical_firewalls("organizations/12345")
        self.assertEqual(len(policies), 1)
        self.assertEqual(policies[0]["name"], "org-policy-01")
        self.assertEqual(policies[0]["rules"][0]["action"], "deny")

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_project_firewall_rules(self, mock_cli):
        """Verify project firewall rules are parsed and formatted correctly."""
        mock_cli.return_value = '[{"name": "allow-ssh", "network": "global/networks/default", "allowed": [{"IPProtocol": "tcp", "ports": ["22"]}], "sourceRanges": ["0.0.0.0/0"], "disabled": false, "priority": 1000}]'
        rules = self.discoverer.get_project_firewall_rules("my-project")
        self.assertEqual(len(rules), 1)
        self.assertEqual(rules[0]["name"], "allow-ssh")
        self.assertEqual(rules[0]["network"], "default")
        self.assertEqual(rules[0]["priority"], 1000)

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_workload_identity_validator(self, mock_cli):
        """Verify GKE Workload Identity bindings are audited."""
        mock_cli.return_value = '{"bindings": [{"role": "roles/iam.workloadIdentityUser", "members": ["serviceAccount:my-project.svc.id.goog[default/ksa-01]"]}]}'
        
        bindings = self.discoverer.audit_workload_identity("gsa-01@my-project.iam.gserviceaccount.com")
        self.assertEqual(len(bindings), 1)
        self.assertEqual(bindings[0], "default/ksa-01")

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_project_iam_policy(self, mock_cli):
        """Verify project IAM policy bindings are parsed correctly."""
        mock_cli.return_value = '{"bindings": [{"role": "roles/editor", "members": ["serviceAccount:my-sa@my-project.iam.gserviceaccount.com"]}]}'
        bindings = self.discoverer.get_project_iam_policy("my-project")
        self.assertEqual(len(bindings), 1)
        self.assertEqual(bindings[0]["role"], "roles/editor")

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_asset_inventory_resources(self, mock_cli):
        """Verify asset inventory query parsing."""
        mock_cli.return_value = '[{"name": "//compute.googleapis.com/projects/my-project/zones/us-central1-a/instances/my-vm", "assetType": "compute.googleapis.com/Instance"}]'
        assets = self.discoverer.get_asset_inventory_resources("my-project")
        self.assertEqual(len(assets), 1)
        self.assertEqual(assets[0]["assetType"], "compute.googleapis.com/Instance")

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_get_instances(self, mock_cli):
        """Verify compute instance scanning handles external IP auditing correctly."""
        mock_cli.return_value = '[{"name": "secure-instance", "zone": "global/zones/us-central1-a", "networkInterfaces": [{"accessConfigs": [{"type": "ONE_TO_ONE_NAT", "natIP": "34.56.78.90"}]}]}]'
        instances = self.discoverer.get_instances("my-project")
        self.assertEqual(len(instances), 1)
        self.assertEqual(instances[0]["name"], "secure-instance")
        self.assertTrue(instances[0]["has_external_ip"])
        self.assertEqual(instances[0]["zone"], "us-central1-a")

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_gke_clusters(self, mock_cli):
        """Verify GKE cluster workload identity config audit."""
        mock_cli.return_value = '[{"name": "prod-cluster", "location": "us-central1", "workloadIdentityConfig": {"workloadPool": "my-project.svc.id.goog"}, "nodePools": [{"name": "system-pool"}]}]'
        clusters = self.discoverer.get_gke_clusters("my-project")
        self.assertEqual(len(clusters), 1)
        self.assertEqual(clusters[0]["name"], "prod-cluster")
        self.assertTrue(clusters[0]["workload_identity_enabled"])

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_get_subnets(self, mock_cli):
        """Verify subnet scanning mapping."""
        mock_cli.return_value = '[{"name": "sub-1", "privateIpGoogleAccess": true, "region": "global/regions/us-central1"}]'
        subnets = self.discoverer.get_subnets("my-project")
        self.assertEqual(len(subnets), 1)
        self.assertEqual(subnets[0]["name"], "sub-1")
        self.assertTrue(subnets[0]["private_google_access"])
        self.assertEqual(subnets[0]["region"], "us-central1")

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_discover_all_orchestrator(self, mock_cli):
        """Verify discover_all triggers all internal mapping sub-methods correctly."""
        # Setup mock responses matching the exact call order in discover_all
        mock_cli.side_effect = [
            # get_project_metadata
            '{}',
            # get_project_firewall_rules
            '[]',
            # get_project_iam_policy
            '{}',
            # get_instances
            '[]',
            # get_gke_clusters
            '[]',
            # get_subnets
            '[]',
            # get_shared_vpc_topology (associated resources + usable subnets)
            '[]', '[]',
            # get_vpc_peerings
            '[]',
            # get_asset_inventory_resources
            '[]',
            # get_vpc_service_controls
            '[]',
            # get_scc_findings
            '[]',
            # get_resource_locations (dict)
            '{}',
            # get_logging_sinks
            '[]',
            # get_nat_gateways
            '[]',
            # get_probes
            '[]',
            # get_hierarchical_firewalls
            '[]',
        ]

        data = self.discoverer.discover_all("my-project", "organizations/123")
        self.assertIn("gcp_shared_vpc", data)
        self.assertIn("gcp_peerings", data)
        self.assertIn("gcp_hierarchical_firewalls", data)
        self.assertIn("gcp_firewall_rules", data)
        self.assertIn("gcp_iam_policies", data)
        self.assertIn("gcp_assets", data)
        self.assertEqual(data["unverified_sources"], [])

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_mandatory_sources_raise_on_auth_empty_json_and_shape_errors(self, mock_cli):
        mandatory_methods = [
            lambda: self.discoverer.get_project_firewall_rules("my-project"),
            lambda: self.discoverer.get_project_iam_policy("my-project"),
            lambda: self.discoverer.get_instances("my-project"),
            lambda: self.discoverer.get_gke_clusters("my-project"),
            lambda: self.discoverer.get_subnets("my-project"),
        ]
        bad_responses = [
            RuntimeError("ERROR: (gcloud) auth failed"),
            "",
            "   \n",
            "{not-valid-json",
            '"wrong-type"',
        ]
        for fn in mandatory_methods:
            for resp in bad_responses:
                if isinstance(resp, Exception):
                    mock_cli.side_effect = resp
                else:
                    mock_cli.side_effect = None
                    mock_cli.return_value = resp
                with self.assertRaises(RuntimeError):
                    fn()

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_optional_source_failures_are_recorded_as_unverified(self, mock_cli):
        def fake_cli(cmd):
            joined = " ".join(cmd)
            if "scc" in joined or "access-context-manager" in joined or "org-policies" in joined:
                raise RuntimeError("PERMISSION_DENIED")
            if "get-iam-policy" in joined or "project-info" in joined:
                return "{}"
            return "[]"

        mock_cli.side_effect = fake_cli
        data = self.discoverer.discover_all("my-project", "")
        sources = {item["source"] for item in data["unverified_sources"]}
        self.assertIn("gcp_scc_findings", sources)
        self.assertIn("gcp_vpc_sc", sources)
        self.assertIn("gcp_resource_locations", sources)
        self.assertIn("gcp_hierarchical_firewalls", sources)

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_emits_five_policy_attributes_and_oslogin_inheritance(self, mock_cli):
        # Instance: default compute SA, no block-project-ssh-keys, no OS Login
        mock_cli.return_value = (
            '[{"name": "vm-bad", "zone": "zones/us-central1-a", '
            '"serviceAccounts": [{"email": "123-compute@developer.gserviceaccount.com"}], '
            '"metadata": {"items": []}}]'
        )
        vm_bad = self.discoverer.get_instances("my-project")[0]
        self.assertTrue(vm_bad["using_default_service_account"])
        self.assertFalse(vm_bad["block_project_ssh_keys"])

        # Instance with enable-oslogin=TRUE on instance metadata must not be flagged
        mock_cli.return_value = (
            '[{"name": "vm-oslogin-inst", "zone": "zones/us-central1-a", '
            '"metadata": {"items": [{"key": "enable-oslogin", "value": "TRUE"}]}}]'
        )
        vm_inst = self.discoverer.get_instances("my-project")[0]
        self.assertTrue(vm_inst["oslogin_enabled"])
        self.assertTrue(vm_inst["block_project_ssh_keys"])

        # Instance inheriting enable-oslogin=TRUE from project metadata must not be flagged
        mock_cli.return_value = '[{"name": "vm-oslogin-proj", "zone": "zones/us-central1-a"}]'
        vm_proj = self.discoverer.get_instances("my-project", project_oslogin_enabled=True)[0]
        self.assertTrue(vm_proj["oslogin_enabled"])
        self.assertTrue(vm_proj["block_project_ssh_keys"])

        # Instance overriding project OS Login with FALSE and missing block-project-ssh-keys is flagged
        mock_cli.return_value = (
            '[{"name": "vm-oslogin-off", "zone": "zones/us-central1-a", '
            '"metadata": {"items": [{"key": "enable-oslogin", "value": "FALSE"}]}}]'
        )
        vm_off = self.discoverer.get_instances("my-project", project_oslogin_enabled=True)[0]
        self.assertFalse(vm_off["oslogin_enabled"])
        self.assertFalse(vm_off["block_project_ssh_keys"])

        # GKE cluster with legacyAbac enabled and dashboard enabled
        mock_cli.return_value = (
            '[{"name": "bad-gke", "location": "us-central1", '
            '"legacyAbac": {"enabled": true}, '
            '"addonsConfig": {"kubernetesDashboard": {"disabled": false}}, '
            '"workloadIdentityConfig": {"workloadPool": "p.svc.id.goog"}, '
            '"binaryAuthorization": {"evaluationMode": "DISABLED"}, '
            '"privateClusterConfig": {"enablePrivateEndpoint": false}, '
            '"masterAuthorizedNetworksConfig": {"enabled": false}, '
            '"databaseEncryption": {"state": "DECRYPTED"}}]'
        )
        gke = self.discoverer.get_gke_clusters("my-project")[0]
        self.assertTrue(gke["legacy_auth_enabled"])
        self.assertTrue(gke["dashboard_enabled"])
        self.assertEqual(gke["binary_authorization"], "DISABLED")
        self.assertFalse(gke["private_endpoint_enabled"])
        self.assertFalse(gke["master_authorized_networks_enabled"])
        self.assertEqual(gke["database_encryption_state"], "DECRYPTED")

        # Subnet with enableFlowLogs false
        mock_cli.return_value = (
            '[{"name": "sub-noflow", "privateIpGoogleAccess": true, '
            '"enableFlowLogs": false, "region": "regions/us-central1"}]'
        )
        subnet = self.discoverer.get_subnets("my-project")[0]
        self.assertFalse(subnet["flow_logs_enabled"])

    @patch.object(GCPDiscoverer, "_run_cli")
    def test_firewall_rules_emit_direction_and_action(self, mock_cli):
        mock_cli.return_value = (
            '[{"name": "deny-all", "network": "global/networks/vpc", '
            '"direction": "INGRESS", "denied": [{"IPProtocol": "all"}], '
            '"sourceRanges": ["0.0.0.0/0"], "disabled": false, "priority": 100}]'
        )
        rules = self.discoverer.get_project_firewall_rules("my-project")
        self.assertEqual(rules[0]["direction"], "INGRESS")
        self.assertEqual(rules[0]["action"], "deny")

    def test_resource_attribute_policy_labels_uncollected_gcp_attr_unverified(self):
        policy = ResourceAttributePolicy(
            "GCP_GKE_DASHBOARD_DISABLED",
            "desc",
            severity="MEDIUM",
            params={"resource_type": "gke_clusters", "attribute": "dashboard_enabled", "expected_value": False},
        )
        violations = policy.evaluate({"gke_clusters": [{"name": "c1"}]})
        self.assertEqual(len(violations), 1)
        self.assertTrue(violations[0].metadata.get("unverified"))
        self.assertIn("Unverified", violations[0].remediation_proposal)

        # AWS buckets follow the same rule
        aws_policy = ResourceAttributePolicy(
            "AWS_S3_VERSIONING",
            "desc",
            severity="MEDIUM",
            params={"resource_type": "aws_s3_buckets", "attribute": "versioning", "expected_value": "Enabled"},
        )
        aws_violations = aws_policy.evaluate({"aws_s3_buckets": [{"name": "b1"}]})
        self.assertEqual(len(aws_violations), 1)
        self.assertTrue(aws_violations[0].metadata["unverified"])

    @unittest.skipIf(importlib.util.find_spec("yaml") is None, "PyYAML not installed")
    @patch.object(GCPDiscoverer, "_run_cli")
    def test_five_bad_attributes_raise_policy_violations(self, mock_cli):
        from nit_fabric.policies import PolicyEngine

        def fake_cli(cmd):
            joined = " ".join(cmd)
            if "instances list" in joined:
                return (
                    '[{"name": "vm-bad", "zone": "zones/us-central1-a", '
                    '"serviceAccounts": [{"email": "123-compute@developer.gserviceaccount.com"}]}]'
                )
            if "clusters list" in joined:
                return (
                    '[{"name": "gke-bad", "location": "us-central1", '
                    '"legacyAbac": {"enabled": true}, '
                    '"addonsConfig": {"kubernetesDashboard": {"disabled": false}}}]'
                )
            if "subnets list" in joined:
                return (
                    '[{"name": "sub-bad", "privateIpGoogleAccess": true, '
                    '"enableFlowLogs": false, "region": "regions/us-central1"}]'
                )
            if "get-iam-policy" in joined or "project-info" in joined:
                return "{}"
            return "[]"

        mock_cli.side_effect = fake_cli
        context = self.discoverer.discover_all("my-project", "")
        names = {v.violation_type for v in PolicyEngine().run_all(context)}
        for expected in (
            "GCP_DEFAULT_SVC_ACCT_USAGE",
            "GCP_PROJECT_SSH_KEYS_ENABLED",
            "GCP_GKE_DASHBOARD_DISABLED",
            "GCP_GKE_LEGACY_AUTH_DISABLED",
            "GCP_VPC_FLOW_LOGS_ENABLED",
        ):
            self.assertIn(expected, names)

    def test_discover_missing_project_keeps_aws_score_but_is_unverified(self):
        disc = CloudDiscoverer(mode="cli")
        with patch.object(disc.aws_disc, "discover_all", return_value={"aws_s3_buckets": [{"name": "ok", "public_access": False}], "vpcs": []}), \
             patch.object(disc, "_run_cli", return_value="\n"):
            ctx = disc.discover_all()
        self.assertEqual(ctx["compliance_status"], "UNVERIFIED")
        self.assertEqual(ctx["sovereignty_score"], 100.0)
        self.assertTrue(any(u["source"] == "gcp" for u in ctx["unverified_sources"]))

    def test_security_sanitization(self):
        """Verify illegal input characters raise ValueError to prevent injection."""
        with self.assertRaises(ValueError):
            self.discoverer.get_vpc_peerings("my-project; rm -rf /")
        with self.assertRaises(ValueError):
            self.discoverer.get_vpc_peerings("project-with-spaces ")
        with self.assertRaises(ValueError):
            self.discoverer.get_vpc_peerings("project|some-command")

if __name__ == "__main__":
    unittest.main()

