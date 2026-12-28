import os
import sys
import unittest

# Adjust path to import nit_fabric modules
sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from nit_fabric.sovereignty_governor import MANDATORY_GCP_KEYS, SovereigntyGovernor


class TestSovereigntyGovernor(unittest.TestCase):
    def test_calculate_score_fully_compliant(self):
        """Verify 100/100 score under complete, healthy evidence."""
        context = {
            "gcp_instances": [{"name": "inst-1", "has_external_ip": False}],
            "aws_s3_buckets": [{"name": "bucket-1", "public_access": False}],
            "gcp_firewall_rules": [{"name": "rule-1", "source_ranges": ["10.0.0.0/8"]}],
            "gcp_iam_policies": [],
            "gke_clusters": [{
                "name": "cluster-1",
                "workload_identity_enabled": True,
                "binary_authorization": "ENFORCED",
                "private_endpoint_enabled": True,
                "master_authorized_networks_enabled": True,
                "database_encryption_state": "ENCRYPTED",
            }],
            "gcp_subnets": [{"name": "sub-1", "region": "us-central1"}]
        }

        governor = SovereigntyGovernor()
        res = governor.calculate_score(context)
        self.assertEqual(res["sovereignty_score"], 100.0)
        self.assertEqual(res["compliance_status"], "COMPLIANT")
        self.assertEqual(len(res["remediation_tips"]), 0)

    def test_broad_roles_are_judged_by_who_holds_them(self):
        base = {"gcp_instances": [], "gcp_firewall_rules": [], "gke_clusters": [], "gcp_subnets": []}
        robot = "serviceAccount:robot@p.iam.gserviceaccount.com"
        for members, flagged in (
            (["user:owner@example.com"], False), ([robot], True), (["user:owner@example.com", robot], True),
            (["group:devs@example.com"], True), (["allUsers"], True), (None, True),
        ):
            binding = {"role": "roles/owner", **({"members": members} if members else {})}
            tips = SovereigntyGovernor().calculate_score({**base, "gcp_iam_policies": [binding]})["remediation_tips"]
            self.assertEqual(any("Owner/Editor" in tip for tip in tips), flagged, members)
            if members and robot in members:
                self.assertIn("robot@", " ".join(tips))

    def test_empty_context_is_unverified_zero(self):
        res = SovereigntyGovernor().calculate_score({})
        self.assertEqual(res["sovereignty_score"], 0.0)
        self.assertEqual(res["compliance_status"], "UNVERIFIED")

    def test_missing_mandatory_gcp_evidence_is_unverified_zero(self):
        context = {
            "gcp_instances": [{"name": "inst-1", "has_external_ip": False}],
        }
        res = SovereigntyGovernor().calculate_score(context)
        self.assertEqual(res["sovereignty_score"], 0.0)
        self.assertEqual(res["compliance_status"], "UNVERIFIED")
        missing = {u["source"] for u in res["unverified_sources"]}
        self.assertIn("gcp_firewall_rules", missing)
        self.assertIn("gcp_iam_policies", missing)

    def test_unreadable_security_sources_block_compliant(self):
        clean = {key: [] for key in MANDATORY_GCP_KEYS}
        for source, status in (("gcp_scc_findings", "UNVERIFIED"), ("gcp_vpc_sc", "UNVERIFIED"),
                               ("gcp_peerings", "COMPLIANT")):
            item = {"source": source, "reason": "PERMISSION_DENIED"}
            res = SovereigntyGovernor().calculate_score({**clean, "unverified_sources": [item]})
            self.assertEqual(res["compliance_status"], status, source)
            unused = {**item, "not_applicable": True}
            res = SovereigntyGovernor().calculate_score({**clean, "unverified_sources": [unused]})
            self.assertEqual(res["compliance_status"], "COMPLIANT", source)

    def test_serious_scc_findings_fail(self):
        clean = {key: [] for key in MANDATORY_GCP_KEYS}
        for severity, status in (("CRITICAL", "NON_COMPLIANT"), ("HIGH", "NON_COMPLIANT"), ("LOW", "COMPLIANT")):
            finding = {"category": "OPEN_THING", "resource": "r", "severity": severity}
            res = SovereigntyGovernor().calculate_score({**clean, "gcp_scc_findings": [finding]})
            self.assertEqual(res["compliance_status"], status, severity)

    def test_optional_unverified_sources_do_not_block_compliant(self):
        context = {
            "gcp_instances": [{"name": "inst-1", "has_external_ip": False}],
            "gcp_firewall_rules": [],
            "gcp_iam_policies": [],
            "gke_clusters": [{
                "name": "autopilot-1",
                "autopilot_enabled": True,
                "workload_identity_enabled": True,
                "binary_authorization": "ENFORCED",
                "private_endpoint_enabled": True,
                "master_authorized_networks_enabled": True,
                "database_encryption_state": "ENCRYPTED",
            }],
            "gcp_subnets": [{"name": "sub-1", "region": "us-central1"}],
            "unverified_sources": [{"source": "gcp_peerings", "reason": "PERMISSION_DENIED"}],
        }
        res = SovereigntyGovernor().calculate_score(context)
        self.assertEqual(res["compliance_status"], "COMPLIANT")
        self.assertEqual(res["sovereignty_score"], 100.0)
        self.assertEqual(res["unverified_sources"][0]["source"], "gcp_peerings")

    def test_healthy_autopilot_and_standard_gke_fixtures(self):
        for name, autopilot in (("autopilot-ok", True), ("standard-ok", False)):
            context = {
                "gcp_instances": [],
                "gcp_firewall_rules": [],
                "gcp_iam_policies": [],
                "gke_clusters": [{
                    "name": name,
                    "autopilot_enabled": autopilot,
                    "workload_identity_enabled": True,
                    "binary_authorization": "ENFORCED",
                    "private_endpoint_enabled": True,
                    "master_authorized_networks_enabled": True,
                    "database_encryption_state": "ENCRYPTED",
                }],
                "gcp_subnets": [{"name": "sub-1", "region": "us-central1"}],
            }
            res = SovereigntyGovernor().calculate_score(context)
            self.assertEqual(res["compliance_status"], "COMPLIANT", res["remediation_tips"])
            self.assertEqual(res["sovereignty_score"], 100.0)

    def test_unknown_gke_posture_prevents_compliant(self):
        context = {
            "gcp_instances": [],
            "gcp_firewall_rules": [],
            "gcp_iam_policies": [],
            "gke_clusters": [{
                "name": "partial-cluster",
                "workload_identity_enabled": True,
                "binary_authorization": None,
                "private_endpoint_enabled": True,
                "master_authorized_networks_enabled": True,
                "database_encryption_state": "ENCRYPTED",
            }],
            "gcp_subnets": [{"name": "sub-1", "region": "us-central1"}],
        }
        res = SovereigntyGovernor().calculate_score(context)
        self.assertEqual(res["compliance_status"], "UNVERIFIED")

    def test_failed_gke_posture_is_non_compliant(self):
        context = {
            "gcp_instances": [],
            "gcp_firewall_rules": [],
            "gcp_iam_policies": [],
            "gke_clusters": [{
                "name": "bad-binauth",
                "workload_identity_enabled": True,
                "binary_authorization": "DISABLED",
                "private_endpoint_enabled": True,
                "master_authorized_networks_enabled": True,
                "database_encryption_state": "ENCRYPTED",
            }],
            "gcp_subnets": [{"name": "sub-1", "region": "us-central1"}],
        }
        res = SovereigntyGovernor().calculate_score(context)
        self.assertEqual(res["compliance_status"], "NON_COMPLIANT")

    def test_disabled_workload_identity_alone_is_non_compliant(self):
        context = {
            "gcp_instances": [],
            "gcp_firewall_rules": [],
            "gcp_iam_policies": [],
            "gke_clusters": [{
                "name": "no-wi-only",
                "workload_identity_enabled": False,
                "binary_authorization": "ENFORCED",
                "private_endpoint_enabled": True,
                "master_authorized_networks_enabled": True,
                "database_encryption_state": "ENCRYPTED",
            }],
            "gcp_subnets": [{"name": "sub-1", "region": "us-central1"}],
        }
        res = SovereigntyGovernor().calculate_score(context)
        self.assertEqual(res["sovereignty_score"], 85.0)
        self.assertEqual(res["compliance_status"], "NON_COMPLIANT")

    def test_firewall_ignores_disabled_egress_and_deny_rules(self):
        context = {
            "gcp_instances": [],
            "gcp_firewall_rules": [
                {"name": "disabled-open", "source_ranges": ["0.0.0.0/0"], "disabled": True, "direction": "INGRESS", "action": "allow"},
                {"name": "egress-open", "source_ranges": ["0.0.0.0/0"], "disabled": False, "direction": "EGRESS", "action": "allow"},
                {"name": "deny-open", "source_ranges": ["0.0.0.0/0"], "disabled": False, "direction": "INGRESS", "action": "deny"},
            ],
            "gcp_iam_policies": [],
            "gke_clusters": [],
            "gcp_subnets": [],
        }
        res = SovereigntyGovernor().calculate_score(context)
        self.assertEqual(res["compliance_status"], "COMPLIANT")
        self.assertEqual(res["sovereignty_score"], 100.0)

    def test_one_serious_gcp_finding_is_enough_to_fail(self):
        clean = {key: [] for key in MANDATORY_GCP_KEYS}
        self.assertEqual(SovereigntyGovernor().calculate_score(clean)["compliance_status"], "COMPLIANT")
        for finding in (
            {"gcp_firewall_rules": [{"name": "open-v4", "source_ranges": ["0.0.0.0/0"]}]},
            {"gcp_firewall_rules": [{"name": "open-v6", "source_ranges": ["::/0"]}]},
            {"gcp_firewall_rules": [{"name": "halves", "source_ranges": ["0.0.0.0/1", "128.0.0.0/1"]}]},
            {"gcp_iam_policies": [{"role": "roles/editor", "members": ["serviceAccount:x"]}]},
            {"gcp_iam_policies": [{"role": "roles/storage.objectViewer", "members": ["allUsers"]}]},
            {"gcp_iam_policies": [{"role": "roles/run.invoker", "members": ["user:a", "allAuthenticatedUsers"]}]},
        ):
            res = SovereigntyGovernor().calculate_score({**clean, **finding})
            self.assertEqual(res["compliance_status"], "NON_COMPLIANT", finding)

    def test_aws_only_public_bucket_fails(self):
        res_clean = SovereigntyGovernor().calculate_score({
            "aws_s3_buckets": [{"name": "private", "public_access": False}],
        })
        self.assertEqual(res_clean["sovereignty_score"], 100.0)
        self.assertEqual(res_clean["compliance_status"], "COMPLIANT")

        res_pub = SovereigntyGovernor().calculate_score({
            "aws_s3_buckets": [{"name": "public", "public_access": True}],
        })
        self.assertEqual(res_pub["sovereignty_score"], 88.0)
        self.assertEqual(res_pub["compliance_status"], "NON_COMPLIANT")

    def test_calculate_score_violations(self):
        """Verify deductions and compliance failure on security breaches."""
        context = {
            "gcp_instances": [{"name": "inst-public", "has_external_ip": True}], # -20 Network
            "aws_s3_buckets": [{"name": "bucket-public", "public_access": True}], # -30 Network
            "gcp_firewall_rules": [{"name": "rule-wide", "source_ranges": ["0.0.0.0/0"]}], # -40 Network
            "gcp_iam_policies": [],
            "gke_clusters": [{
                "name": "cluster-no-wi",
                "workload_identity_enabled": False,
                "binary_authorization": "ENFORCED",
                "private_endpoint_enabled": True,
                "master_authorized_networks_enabled": True,
                "database_encryption_state": "ENCRYPTED",
            }], # -50 Identity
            "gcp_subnets": [{"name": "sub-foreign", "region": "asia-east1"}] # -20 Data
        }
        
        governor = SovereigntyGovernor()
        res = governor.calculate_score(context)
        
        # Network: 100 - 20 - 30 - 40 = 10
        # Identity: 100 - 50 = 50
        # Data: 100 - 20 = 80
        # Score: (10 * 0.40) + (50 * 0.30) + (80 * 0.30) = 4 + 15 + 24 = 43
        self.assertEqual(res["sovereignty_score"], 43.0)
        self.assertEqual(res["compliance_status"], "NON_COMPLIANT")
        self.assertGreater(len(res["remediation_tips"]), 0)

if __name__ == "__main__":
    unittest.main()
