"""Read-only discovery of the service mesh on a k3s cluster through kubectl."""

import json
import logging
import subprocess
from typing import Any, Dict, List

logger = logging.getLogger("nit-fabric.discovery.k8s")

APP_NAMESPACE = "cloud-boot-app"
MESH_ROOT_NAMESPACE = "istio-system"

# Fully qualified names: "gateways" alone can resolve to the Kubernetes Gateway API instead
APP_RESOURCES = {
    "pods": "pods",
    "services": "services",
    "peer_authentications": "peerauthentications.security.istio.io",
    "authorization_policies": "authorizationpolicies.security.istio.io",
    "network_policies": "networkpolicies.networking.k8s.io",
    "gateways": "gateways.networking.istio.io",
    "virtual_services": "virtualservices.networking.istio.io",
    "resource_quotas": "resourcequotas",
    "events": "events",
    "external_secrets": "externalsecrets.external-secrets.io",
}
# Policies and control-plane health in the root namespace apply to every workload in the mesh
ROOT_RESOURCES = {
    "mesh_peer_authentications": "peerauthentications.security.istio.io",
    "mesh_authorization_policies": "authorizationpolicies.security.istio.io",
    "istio_deployments": "deployments",
    "istio_daemonsets": "daemonsets",
}
# Cluster-scoped resources that gate admission and secret backing
CLUSTER_RESOURCES = {
    "cluster_secret_stores": "clustersecretstores.external-secrets.io",
    "mutating_webhooks": "mutatingwebhookconfigurations.admissionregistration.k8s.io",
    "validating_webhooks": "validatingwebhookconfigurations.admissionregistration.k8s.io",
}


class K8sDiscoverer:
    def __init__(self, namespace: str = APP_NAMESPACE, root_namespace: str = MESH_ROOT_NAMESPACE):
        self.namespace = namespace
        self.root_namespace = root_namespace

    def _run_get(self, cmd: List[str]) -> Dict[str, Any]:
        logger.debug(f"Executing CLI command: {' '.join(cmd)}")
        # Any failure raises: an empty list would be indistinguishable from an empty cluster
        try:
            result = subprocess.run(cmd, capture_output=True, text=True, check=False, timeout=30)
        except (OSError, subprocess.TimeoutExpired) as e:
            raise RuntimeError(f"kubectl could not run: {' '.join(cmd)}: {e}") from e
        if result.returncode != 0:
            raise RuntimeError(
                f"kubectl failed ({result.returncode}): {' '.join(cmd)}: {result.stderr.strip()}"
            )
        try:
            return json.loads(result.stdout)
        except (json.JSONDecodeError, TypeError) as e:
            raise RuntimeError(f"kubectl returned unreadable output: {' '.join(cmd)}") from e

    def _get(self, resource: str, namespace: str) -> List[Dict[str, Any]]:
        data = self._run_get(["kubectl", "get", resource, "-n", namespace, "-o", "json"])
        try:
            return data["items"]
        except (KeyError, TypeError) as e:
            raise RuntimeError(f"kubectl returned unreadable items for {resource}") from e

    def _get_cluster(self, resource: str) -> List[Dict[str, Any]]:
        data = self._run_get(["kubectl", "get", resource, "-o", "json"])
        try:
            return data["items"]
        except (KeyError, TypeError) as e:
            raise RuntimeError(f"kubectl returned unreadable items for {resource}") from e

    def discover_all(self) -> Dict[str, Any]:
        mesh: Dict[str, Any] = {"namespace": self.namespace}
        mesh["namespace_obj"] = self._run_get(["kubectl", "get", "namespace", self.namespace, "-o", "json"])
        for key, resource in APP_RESOURCES.items():
            mesh[key] = self._get(resource, self.namespace)
        for key, resource in ROOT_RESOURCES.items():
            mesh[key] = self._get(resource, self.root_namespace)
        for key, resource in CLUSTER_RESOURCES.items():
            mesh[key] = self._get_cluster(resource)
        return mesh
