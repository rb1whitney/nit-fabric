import copy
import importlib
import importlib.util
import json
import os
import subprocess
import sys
import tempfile
import types
import unittest
from pathlib import Path
from unittest.mock import MagicMock, patch

SRC = Path(__file__).resolve().parents[1] / "src"
sys.path.insert(0, str(SRC))

from nit_fabric import discover  # noqa: E402
from nit_fabric.preflight import PreFlightChecker  # noqa: E402
from nit_fabric.sovereignty_governor import SovereigntyGovernor  # noqa: E402

NS = "cloud-boot-app"


def obj(name, spec=None, namespace=NS, **extra):
    return {"metadata": {"name": name, "namespace": namespace}, "spec": spec or {}, **extra}


def healthy_mesh():
    ready = [{"name": "istio-proxy", "ready": True}]
    return {
        "namespace": NS,
        # one native sidecar, one classic
        "pods": [
            obj("edge-gateway-1", status={"phase": "Running", "initContainerStatuses": ready}),
            obj("audit-service-1", status={"phase": "Running", "containerStatuses": ready}),
        ],
        "services": [obj("audit-service")],
        "peer_authentications": [obj("default-strict-mtls", {"mtls": {"mode": "STRICT"}})],
        "authorization_policies": [
            obj("default-deny-all"),
            obj("audit-allow", {
                "selector": {"matchLabels": {"app": "audit-service"}},
                "action": "ALLOW",
                "rules": [{"from": [{"source": {"principals": ["cluster.local/ns/x/sa/y"]}}]}],
            }),
        ],
        "network_policies": [obj("default-deny-all", {"podSelector": {}, "policyTypes": ["Ingress", "Egress"]})],
        "gateways": [obj("edge-gateway")],
        "virtual_services": [obj("edge-gateway")],
        "mesh_peer_authentications": [],
        "mesh_authorization_policies": [],
    }


def score(mesh):
    return SovereigntyGovernor().calculate_score({"mode": "k3s", "k8s_mesh": mesh})


class TestK3sScoring(unittest.TestCase):
    def assert_non_compliant(self, mesh, name):
        res = score(mesh)
        self.assertEqual(res["compliance_status"], "NON_COMPLIANT")
        self.assertTrue(any(name in t for t in res["remediation_tips"]), res["remediation_tips"])

    def test_healthy_mesh_is_compliant(self):
        res = score(healthy_mesh())
        self.assertEqual(res["compliance_status"], "COMPLIANT", res["remediation_tips"])
        self.assertEqual(res["sovereignty_score"], 100.0)

    def test_empty_mesh_scores_zero(self):
        for mesh in ({}, {"pods": []}):
            res = score(mesh)
            self.assertEqual(res["sovereignty_score"], 0.0)
            self.assertEqual(res["compliance_status"], "NON_COMPLIANT")

    def test_permissive_overrides_in_either_namespace(self):
        for key, ns in (("peer_authentications", NS), ("mesh_peer_authentications", "istio-system")):
            mesh = healthy_mesh()
            mesh[key].append(obj("audit-debug", {
                "selector": {"matchLabels": {"app": "audit-service"}},
                "mtls": {"mode": "PERMISSIVE"},
            }, ns))
            self.assert_non_compliant(mesh, f"{ns}/audit-debug")

    def test_port_level_override(self):
        mesh = healthy_mesh()
        mesh["peer_authentications"].append(obj("port-hole", {
            "selector": {"matchLabels": {"app": "audit-service"}},
            "portLevelMtls": {"8000": {"mode": "DISABLE"}},
        }))
        self.assert_non_compliant(mesh, "port-hole")

    def test_allow_all_in_either_namespace_with_or_without_action(self):
        for key, ns in (("authorization_policies", NS), ("mesh_authorization_policies", "istio-system")):
            for spec in ({"action": "ALLOW", "rules": [{}]}, {"rules": [{}]}):
                mesh = healthy_mesh()
                mesh[key].append(obj("open-door", spec, ns))
                self.assert_non_compliant(mesh, f"{ns}/open-door")

    def test_a_policy_that_cancels_a_good_one_fails(self):
        def rule(**source):
            return {"from": [{"source": source}]}

        for open_rule in (
            {"to": [{"operation": {"paths": ["/*"]}}]},
            {"when": [{"key": "request.headers[x-any]", "values": ["*"]}]},
            {"from": [{"source": {}}]},
            rule(principals=["*"]),
            rule(notNamespaces=["other"]),
        ):
            mesh = healthy_mesh()
            mesh["authorization_policies"].append(obj("side-door", {"action": "ALLOW", "rules": [open_rule]}))
            self.assert_non_compliant(mesh, "side-door")
        for ingress in ({}, {"ports": [{"port": 8000}]}, {"from": [{"ipBlock": {"cidr": "0.0.0.0/0"}}]},
                        {"from": [{"ipBlock": {"cidr": "::/0"}}]},
                        {"from": [{"ipBlock": {"cidr": "128.0.0.0/1"}}]}, {"from": [{"namespaceSelector": {}}]}):
            mesh = healthy_mesh()
            mesh["network_policies"].append(obj("side-gate", {"podSelector": {}, "ingress": [ingress]}))
            self.assert_non_compliant(mesh, "side-gate")

    def test_narrow_policies_stay_compliant(self):
        mesh = healthy_mesh()
        mesh["authorization_policies"].append(obj("narrow", {"rules": [
            {"from": [{"source": {"namespaces": ["monitoring"]}}]},
            {"when": [{"key": "request.auth.claims[iss]", "values": ["https://issuer.example"]}]},
        ]}))
        mesh["network_policies"].append(obj("narrow", {"podSelector": {}, "ingress": [
            {"from": [{"namespaceSelector": {"matchLabels": {"name": "monitoring"}}}]},
            {"from": [{"namespaceSelector": {}, "podSelector": {"matchLabels": {"app": "alloy"}}}]},
        ]}))
        res = score(mesh)
        self.assertEqual(res["compliance_status"], "COMPLIANT", res["remediation_tips"])

    def test_traffic_that_skips_the_sidecar_fails(self):
        ready = {"phase": "Running", "containerStatuses": [{"name": "istio-proxy", "ready": True}]}
        for annotation, value in (("excludeInboundPorts", "8000"), ("includeInboundPorts", "8080"),
                                  ("includeInboundPorts", "")):
            mesh = healthy_mesh()
            pod = obj("bypass", status=ready)
            pod["metadata"]["annotations"] = {f"traffic.sidecar.istio.io/{annotation}": value}
            mesh["pods"].append(pod)
            self.assert_non_compliant(mesh, "bypass")

    def test_only_the_real_probe_pods_are_ignored(self):
        for name, status in (("verify-probe-plaintext", "COMPLIANT"), ("intruder", "NON_COMPLIANT")):
            mesh = healthy_mesh()
            pod = obj(name, status={"phase": "Running"})
            pod["metadata"]["labels"] = {"verify-deployment/probe": "true"}
            mesh["pods"].append(pod)
            self.assertEqual(score(mesh)["compliance_status"], status, name)

    def test_a_webhook_that_does_nothing_is_not_admission_control(self):
        for key in ("mutating_webhooks", "validating_webhooks"):
            for hooks in ([], [{"name": "x", "failurePolicy": "Ignore"}]):
                mesh = healthy_mesh()
                mesh[key] = [obj("istio-thing", namespace="", webhooks=hooks)]
                self.assert_non_compliant(mesh, "WebhookConfiguration")

    def test_the_result_says_what_was_scanned(self):
        self.assertEqual(score(healthy_mesh())["scope"], f"namespace {NS} only")

    def test_each_mandatory_control(self):
        for key, expected in (
            ("peer_authentications", "STRICT"),
            ("authorization_policies", "default-deny"),
            ("network_policies", "NetworkPolicy"),
        ):
            mesh = healthy_mesh()
            mesh[key] = []
            self.assert_non_compliant(mesh, expected)

    def test_unready_sidecar(self):
        mesh = healthy_mesh()
        mesh["pods"].append(obj("cloud-boot-app-1", status={"phase": "Running"}))
        self.assert_non_compliant(mesh, "cloud-boot-app-1")

    def test_cloud_scoring_is_unchanged(self):
        # Empty context must never score 100.0 / COMPLIANT without evidence.
        res = SovereigntyGovernor().calculate_score({})
        self.assertEqual(res["sovereignty_score"], 0.0)
        self.assertEqual(res["compliance_status"], "UNVERIFIED")

    def test_control_plane_and_cni_unhealthy(self):
        mesh = healthy_mesh()
        mesh["istio_deployments"] = [obj("istiod", namespace="istio-system", status={"availableReplicas": 0})]
        self.assert_non_compliant(mesh, "istiod")

        mesh2 = healthy_mesh()
        mesh2["istio_daemonsets"] = [obj(
            "istio-cni-node", namespace="istio-system",
            status={"desiredNumberScheduled": 1, "numberReady": 0},
        )]
        self.assert_non_compliant(mesh2, "istio-cni-node")

    def test_secrets_not_ready(self):
        mesh = healthy_mesh()
        mesh["cluster_secret_stores"] = [obj(
            "openbao-local", namespace="", status={"conditions": [{"type": "Ready", "status": "False"}]},
        )]
        self.assert_non_compliant(mesh, "openbao-local")

        mesh2 = healthy_mesh()
        mesh2["external_secrets"] = [obj(
            "edge-gateway-secrets", status={"conditions": [{"type": "Ready", "status": "False"}]},
        )]
        self.assert_non_compliant(mesh2, "edge-gateway-secrets")

    def test_quota_over_limit_and_failed_create_event(self):
        mesh = healthy_mesh()
        mesh["resource_quotas"] = [obj(
            "cloud-boot-app-workload-quota",
            status={"hard": {"limits.cpu": "4"}, "used": {"limits.cpu": "10400m"}},
        )]
        self.assert_non_compliant(mesh, "exceeds hard limit")

        mesh2 = healthy_mesh()
        mesh2["events"] = [{"reason": "FailedCreate", "message": 'violates PodSecurity "restricted:latest"'}]
        self.assert_non_compliant(mesh2, "PodSecurity")

    def test_admission_and_mesh_join_guardrails(self):
        mesh = healthy_mesh()
        mesh["namespace_obj"] = {"metadata": {"name": NS, "labels": {}}}
        self.assert_non_compliant(mesh, "istio-injection")
        self.assert_non_compliant(mesh, "pod-security.kubernetes.io/enforce")

        mesh2 = healthy_mesh()
        mesh2["mutating_webhooks"] = []
        mesh2["validating_webhooks"] = []
        self.assert_non_compliant(mesh2, "MutatingWebhookConfiguration")
        self.assert_non_compliant(mesh2, "ValidatingWebhookConfiguration")


def fake_kubectl(mesh):
    def run(cmd, **_kwargs):
        resource = cmd[2]
        if resource == "namespace":
            ns_obj = mesh.get("namespace_obj") or {
                "metadata": {
                    "name": NS,
                    "labels": {"istio-injection": "enabled", "pod-security.kubernetes.io/enforce": "restricted"},
                }
            }
            return MagicMock(returncode=0, stdout=json.dumps(copy.deepcopy(ns_obj)), stderr="")
        namespace = cmd[4] if len(cmd) > 4 and cmd[3] == "-n" else None
        base = resource.split(".")[0]
        key = {
            "peerauthentications": "peer_authentications",
            "authorizationpolicies": "authorization_policies",
            "networkpolicies": "network_policies",
            "virtualservices": "virtual_services",
            "resourcequotas": "resource_quotas",
            "externalsecrets": "external_secrets",
            "clustersecretstores": "cluster_secret_stores",
            "mutatingwebhookconfigurations": "mutating_webhooks",
            "validatingwebhookconfigurations": "validating_webhooks",
            "deployments": "istio_deployments",
            "daemonsets": "istio_daemonsets",
        }.get(base, base)
        if namespace == "istio-system" and key in ("peer_authentications", "authorization_policies"):
            key = f"mesh_{key}"
        defaults = {
            "istio_deployments": [obj("istiod", namespace="istio-system", status={"availableReplicas": 1})],
            "istio_daemonsets": [obj("istio-cni-node", namespace="istio-system",
                                     status={"desiredNumberScheduled": 1, "numberReady": 1})],
            "mutating_webhooks": [obj("istio-sidecar-injector", namespace="",
                                      webhooks=[{"name": "i", "failurePolicy": "Fail"}])],
            "validating_webhooks": [obj("istio-validator-istio-system", namespace="",
                                        webhooks=[{"name": "v", "failurePolicy": "Fail"}])],
        }
        items = mesh.get(key, defaults.get(key, []))
        return MagicMock(returncode=0, stdout=json.dumps({"items": copy.deepcopy(items)}), stderr="")
    return run


class TestK3sDiscovery(unittest.TestCase):
    def test_healthy_discovery_reads_both_namespaces(self):
        with patch("subprocess.run", side_effect=fake_kubectl(healthy_mesh())) as run:
            context = discover.CloudDiscoverer(mode="k3s").discover_all()
        self.assertEqual(context["mode"], "k3s")
        self.assertEqual(context["compliance_status"], "COMPLIANT", context["remediation_tips"])
        seen_ns = {c.args[0][4] for c in run.call_args_list if len(c.args[0]) > 4 and c.args[0][3] == "-n"}
        self.assertEqual(seen_ns, {NS, "istio-system"})

    def run_discover_main(self, **run_kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, "context.json")
            Path(output).write_text("{}")  # stale report from an earlier run
            argv = ["discover.py", "--mode", "k3s", "--output", output]
            with (
                patch("sys.argv", argv), patch("subprocess.run", **run_kwargs), self.assertRaises(SystemExit) as ctx
            ):
                discover.main()
            self.assertNotEqual(ctx.exception.code, 0)
            self.assertFalse(os.path.exists(output))

    def test_missing_kubectl_exits_non_zero(self):
        self.run_discover_main(side_effect=FileNotFoundError("kubectl"))

    def test_kubectl_error_exits_non_zero(self):
        self.run_discover_main(return_value=MagicMock(returncode=1, stdout="", stderr="connection refused"))

    def test_preflight(self):
        checker = PreFlightChecker()
        with patch("subprocess.run") as run:
            self.assertTrue(checker.run_all(mode="k3s"))
        self.assertEqual(run.call_args.args[0], ["kubectl", "cluster-info"])
        for error in (FileNotFoundError(), subprocess.CalledProcessError(1, "kubectl")):
            with patch("subprocess.run", side_effect=error):
                self.assertFalse(checker.run_all(mode="k3s"))


def missing_dependency_stubs():
    """Minimal stand-ins so policy filtering is tested even without pydantic or PyYAML."""
    stubs = {}
    # Import what is installed up front: patch.dict would otherwise evict it, and C extensions
    # cannot always be imported twice
    for name in ("pydantic", "yaml"):
        if importlib.util.find_spec(name) is not None:
            importlib.import_module(name)
    if importlib.util.find_spec("pydantic") is None:
        class BaseModel:
            def __init__(self, **kwargs):
                self.__dict__.update(kwargs)

        stubs["pydantic"] = types.SimpleNamespace(BaseModel=BaseModel, Field=lambda *a, **k: None)
    if importlib.util.find_spec("yaml") is None:
        stubs["yaml"] = types.SimpleNamespace()
    return stubs


def load_policies_module():
    # patch.dict drops the stubbed imports afterwards so other tests see the real environment
    with patch.dict(sys.modules, missing_dependency_stubs()):
        return importlib.import_module("nit_fabric.policies")


class TestPolicyScope(unittest.TestCase):
    def test_run_all_filters_by_scope(self):
        policies = load_policies_module()
        engine = policies.PolicyEngine.__new__(policies.PolicyEngine)
        engine.policies = [
            policies.ResourceExistencePolicy("NAT", "d", params={"resource_type": "nat_gateways"}, scope="cloud"),
            policies.InspectionVPCPolicy("INSPECTION", "d"),
            policies.ResourceExistencePolicy("PODS", "d", params={"resource_type": "k8s_mesh.pods"}, scope="k3s"),
        ]

        def names(context):
            return [v.violation_type for v in engine.run_all(context)]

        self.assertEqual(names({"mode": "k3s", "k8s_mesh": {}}), ["PODS"])
        self.assertEqual(names({"mode": "k3s", "k8s_mesh": healthy_mesh()}), [])
        self.assertEqual(names({}), ["NAT", "INSPECTION"])

    def test_policy_file_tags(self):
        text = (SRC / "nit_fabric" / "policies.yaml").read_text()
        blocks = [b for b in text.split("  - name: ")[1:] if "class: ResourceExistencePolicy" in b]
        cloud = {b.split()[0] for b in blocks if "scope: cloud" in b}
        k3s = [b for b in blocks if "scope: k3s" in b]
        self.assertEqual(len(cloud), 6)
        self.assertIn("NETWORK_FIREWALL_PRESENCE", cloud)
        self.assertIn("NAT_GATEWAY_PRESENCE", cloud)
        self.assertEqual(len(blocks), len(cloud) + len(k3s))

    @unittest.skipIf(importlib.util.find_spec("yaml") is None, "PyYAML not installed")
    def test_real_policy_file_end_to_end(self):
        engine = load_policies_module().PolicyEngine()
        healthy = engine.run_all({"mode": "k3s", "k8s_mesh": healthy_mesh()})
        self.assertEqual([v.violation_type for v in healthy], [])
        empty = [v.violation_type for v in engine.run_all({"mode": "k3s", "k8s_mesh": {}})]
        self.assertTrue(empty)
        self.assertTrue(all(n.startswith("K8S_") for n in empty), empty)


if __name__ == "__main__":
    unittest.main()
