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
        res = SovereigntyGovernor().calculate_score({})
        self.assertEqual(res["sovereignty_score"], 100.0)


def fake_kubectl(mesh):
    def run(cmd, **_kwargs):
        resource, namespace = cmd[2], cmd[4]
        key = {
            "peerauthentications": "peer_authentications",
            "authorizationpolicies": "authorization_policies",
            "networkpolicies": "network_policies",
            "virtualservices": "virtual_services",
        }.get(resource.split(".")[0], resource.split(".")[0])
        if namespace == "istio-system":
            key = f"mesh_{key}"
        return MagicMock(returncode=0, stdout=json.dumps({"items": copy.deepcopy(mesh[key])}), stderr="")
    return run


class TestK3sDiscovery(unittest.TestCase):
    def test_healthy_discovery_reads_both_namespaces(self):
        with patch("subprocess.run", side_effect=fake_kubectl(healthy_mesh())) as run:
            context = discover.CloudDiscoverer(mode="k3s").discover_all()
        self.assertEqual(context["mode"], "k3s")
        self.assertEqual(context["compliance_status"], "COMPLIANT", context["remediation_tips"])
        self.assertEqual({c.args[0][4] for c in run.call_args_list}, {NS, "istio-system"})

    def run_discover_main(self, **run_kwargs):
        with tempfile.TemporaryDirectory() as tmp:
            output = os.path.join(tmp, "context.json")
            Path(output).write_text("{}")  # stale report from an earlier run
            argv = ["discover.py", "--mode", "k3s", "--output", output]
            with patch("sys.argv", argv), patch("subprocess.run", **run_kwargs):
                with self.assertRaises(SystemExit) as ctx:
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
