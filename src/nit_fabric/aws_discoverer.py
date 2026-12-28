"""Read-only discovery of one AWS account in every region it has turned on.

A source that could not be read is listed under `unverified_sources`. What other regions returned is kept, so a
blocked region cannot hide their problems. An empty list always means "asked everywhere, and there are none"."""

import logging
from collections.abc import Callable
from concurrent.futures import ThreadPoolExecutor
from datetime import datetime, timezone
from typing import Any

from nit_fabric.addresses import covers_internet

try:
    import boto3
    from botocore.config import Config
    from botocore.exceptions import BotoCoreError, ClientError
except ImportError:
    boto3 = None

    class ClientError(Exception):
        pass

    class BotoCoreError(Exception):
        pass

logger = logging.getLogger("nit-fabric.discovery.aws")

REGIONAL_SERVICES = ("ec2", "guardduty", "config", "eks", "lambda")


def _error_code(error: Exception) -> str:
    return getattr(error, "response", {}).get("Error", {}).get("Code", "")


def _as_list(value: Any) -> list[Any]:
    return value if isinstance(value, list) else [value]


class AWSDiscoverer:
    def __init__(self, region: str | None = None) -> None:
        self._region = region
        self._clients: dict[str, Any] = {}

    def _client(self, service: str) -> Any:
        if boto3 is None:
            raise RuntimeError("boto3 is not installed")
        if service not in self._clients:
            config = Config(connect_timeout=5, read_timeout=20, retries={"max_attempts": 3, "mode": "standard"})
            self._clients[service] = boto3.client(service, region_name=self._region, config=config)
        return self._clients[service]

    def _pages(self, service: str, operation: str, key: str, **params: Any) -> list[dict[str, Any]]:
        pages = self._client(service).get_paginator(operation).paginate(**params)
        return [item for page in pages for item in page.get(key, [])]

    @staticmethod
    def _tags(resource: dict[str, Any]) -> dict[str, str]:
        return {tag["Key"]: tag["Value"] for tag in resource.get("Tags", [])}

    def get_account(self) -> dict[str, Any]:
        identity = self._client("sts").get_caller_identity()
        return {
            "account_id": identity["Account"],
            "region": self._client("ec2").meta.region_name,
            "signed_in_as_root": identity["Arn"].endswith(":root"),
        }

    def get_regions(self) -> list[str]:
        """Only regions turned on for this account; nothing can run in the others."""
        return [region["RegionName"] for region in self._client("ec2").describe_regions()["Regions"]]

    # --- network ---

    def get_vpcs(self) -> list[dict[str, Any]]:
        """Every VPC, tagged or not: an audit that skips untagged ones misses what nobody manages."""
        logged = {
            log["ResourceId"] for log in self._pages("ec2", "describe_flow_logs", "FlowLogs")
            if log.get("FlowLogStatus") == "ACTIVE"
        }
        endpoints: dict[str, list[dict[str, Any]]] = {}
        for endpoint in self._pages("ec2", "describe_vpc_endpoints", "VpcEndpoints"):
            endpoints.setdefault(endpoint["VpcId"], []).append({
                "Service": endpoint["ServiceName"],
                "Type": endpoint["VpcEndpointType"],
                "DnsEnabled": endpoint.get("PrivateDnsEnabled", False),
            })
        return [
            {
                "id": vpc["VpcId"],
                "name": self._tags(vpc).get("Name", vpc["VpcId"]),
                "CidrBlock": vpc["CidrBlock"],
                "is_default": vpc.get("IsDefault", False),
                "managed": self._tags(vpc).get("nit-fabric:managed") == "true",
                "flow_logs_enabled": vpc["VpcId"] in logged,
                "endpoints": endpoints.get(vpc["VpcId"], []),
            }
            for vpc in self._pages("ec2", "describe_vpcs", "Vpcs")
        ]

    def get_security_groups(self) -> list[dict[str, Any]]:
        groups = []
        for group in self._pages("ec2", "describe_security_groups", "SecurityGroups"):
            open_ports = []
            for rule in group.get("IpPermissions", []):
                sources = [r["CidrIp"] for r in rule.get("IpRanges", [])]
                sources += [r["CidrIpv6"] for r in rule.get("Ipv6Ranges", [])]
                if any(covers_internet(source) for source in sources):
                    ports = "all" if "FromPort" not in rule else f"{rule['FromPort']}-{rule['ToPort']}"
                    open_ports.append(ports)
            groups.append({
                "id": group["GroupId"], "name": group["GroupName"], "vpc_id": group.get("VpcId"),
                "open_to_world": open_ports,
            })
        return groups

    def get_nat_gateways(self) -> list[dict[str, Any]]:
        return [
            {"name": nat["NatGatewayId"], "vpc_id": nat["VpcId"], "region": self._client("ec2").meta.region_name}
            for nat in self._pages("ec2", "describe_nat_gateways", "NatGateways") if nat["State"] == "available"
        ]

    def get_transit_gateways(self) -> list[dict[str, Any]]:
        attachments: dict[str, list[dict[str, Any]]] = {}
        for item in self._pages("ec2", "describe_transit_gateway_vpc_attachments", "TransitGatewayVpcAttachments"):
            attachments.setdefault(item["TransitGatewayId"], []).append({
                "attachment_id": item["TransitGatewayAttachmentId"],
                "vpc_id": item["VpcId"],
                "subnet_ids": item.get("SubnetIds", []),
            })
        return [
            {"id": tgw["TransitGatewayId"], "state": tgw["State"],
             "attachments": attachments.get(tgw["TransitGatewayId"], [])}
            for tgw in self._pages("ec2", "describe_transit_gateways", "TransitGateways")
        ]

    def get_direct_connect_gateways(self) -> list[dict[str, Any]]:
        gateways = []
        for gateway in self._pages(
            "directconnect", "describe_direct_connect_gateways", "directConnectGateways"
        ):
            links = self._pages(
                "directconnect", "describe_direct_connect_gateway_associations",
                "directConnectGatewayAssociations", directConnectGatewayId=gateway["directConnectGatewayId"],
            )
            gateways.append({
                "id": gateway["directConnectGatewayId"],
                "name": gateway.get("directConnectGatewayName"),
                "associations": [
                    {"associated_gateway_id": link.get("associatedGateway", {}).get("id"),
                     "association_state": link.get("associationState")}
                    for link in links
                ],
            })
        return gateways

    def get_route_tables(self) -> list[dict[str, Any]]:
        targets = ("GatewayId", "TransitGatewayId", "VpcPeeringConnectionId", "NatGatewayId", "NetworkInterfaceId")
        return [
            {
                "id": table["RouteTableId"],
                "vpc_id": table["VpcId"],
                "associations": [
                    {"subnet_id": a.get("SubnetId"), "main": a.get("Main", False)}
                    for a in table.get("Associations", [])
                ],
                "routes": [
                    {
                        "destination_cidr": r.get("DestinationCidrBlock") or r.get("DestinationIpv6CidrBlock"),
                        "target": next((r[t] for t in targets if r.get(t)), None),
                        "state": r.get("State"),
                    }
                    for r in table.get("Routes", [])
                ],
            }
            for table in self._pages("ec2", "describe_route_tables", "RouteTables")
        ]

    # --- data ---

    def get_s3_account_block(self, account_id: str) -> list[dict[str, Any]]:
        try:
            block = self._client("s3control").get_public_access_block(AccountId=account_id)
            settings = block["PublicAccessBlockConfiguration"]
        except ClientError as error:
            if _error_code(error) != "NoSuchPublicAccessBlockConfiguration":
                raise
            settings = {}
        return [{"name": account_id, "enabled": self._blocks_everything(settings)}]

    @staticmethod
    def _blocks_everything(settings: dict[str, bool]) -> bool:
        names = ("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets")
        return all(settings.get(name) for name in names)

    def get_s3_buckets(self) -> list[dict[str, Any]]:
        s3 = self._client("s3")
        buckets = []
        for bucket in self._pages("s3", "list_buckets", "Buckets"):
            name = bucket["Name"]
            try:
                settings = s3.get_public_access_block(Bucket=name)["PublicAccessBlockConfiguration"]
            except ClientError as error:
                if _error_code(error) != "NoSuchPublicAccessBlockConfiguration":
                    raise
                settings = {}
            versioning = s3.get_bucket_versioning(Bucket=name)
            buckets.append({
                "name": name,
                "public_access": not self._blocks_everything(settings),
                "versioning": versioning.get("Status", "Disabled"),
                "mfa_delete": versioning.get("MFADelete", "Disabled"),
            })
        return buckets

    def get_ebs_volumes(self) -> list[dict[str, Any]]:
        return [
            {"name": volume["VolumeId"], "encrypted": volume["Encrypted"]}
            for volume in self._pages("ec2", "describe_volumes", "Volumes")
        ]

    # --- identity ---

    def get_iam_summary(self) -> list[dict[str, Any]]:
        summary = self._client("iam").get_account_summary()["SummaryMap"]
        return [{
            "name": "account",
            "root_keys_present": summary["AccountAccessKeysPresent"] > 0,
            "root_mfa_enabled": summary["AccountMFAEnabled"] > 0,
        }]

    def get_access_keys(self) -> list[dict[str, Any]]:
        """Key IDs are left out on purpose: the user name is enough to act on."""
        now = datetime.now(timezone.utc)
        return [
            {"user": user["UserName"], "active": key["Status"] == "Active", "age_days": (now - key["CreateDate"]).days}
            for user in self._pages("iam", "list_users", "Users")
            for key in self._pages("iam", "list_access_keys", "AccessKeyMetadata", UserName=user["UserName"])
        ]

    def get_external_trust(self, account_id: str) -> list[dict[str, Any]]:
        """Roles that something outside this account can assume, and what is wrong with the trust, if anything."""
        found = []
        for role in self._pages("iam", "list_roles", "Roles"):
            for statement in _as_list(role["AssumeRolePolicyDocument"]["Statement"]):
                if statement["Effect"] != "Allow":
                    continue
                principal = statement.get("Principal", {})
                principals = {"AWS": "*"} if principal == "*" else principal
                conditions = statement.get("Condition", {})
                for kind, values in principals.items():
                    for value in _as_list(values):
                        trust = self._judge_trust(kind, value, conditions, account_id)
                        if trust:
                            found.append({"role": role["RoleName"], "principal": value, **trust})
        return found

    @staticmethod
    def _judge_trust(kind: str, value: str, conditions: dict[str, Any], account_id: str) -> dict[str, Any] | None:
        # Only StringEquals pins a value: the other operators allow wildcards or a missing key.
        # AWS ignores case in condition keys.
        exact = {key.lower() for key, values in conditions.get("StringEquals", {}).items() if all(_as_list(values))}
        if kind == "Federated":
            if ":saml-provider/" in value:
                return {"kind": "federated", "problem": None if "saml:aud" in exact else "does not pin SAML:aud"}
            if ":oidc-provider/" not in value:
                # Built-in providers such as Cognito, Google, Amazon and Facebook serve everyone's applications
                pinned = {f"{value}:aud".lower(), f"{value}:app_id".lower()} & exact
                return {"kind": "federated", "problem": None if pinned else "does not pin aud or app_id"}
            issuer = value.split(":oidc-provider/", 1)[1]
            missing = [claim for claim in ("sub", "aud") if f"{issuer}:{claim}".lower() not in exact]
            problem = f"does not pin {' and '.join(missing)}" if missing else None
            return {"kind": "oidc", "problem": problem}
        if kind != "AWS":
            return None
        if value == "*":
            pinned = {"aws:principalorgid", "aws:principalaccount", "aws:principalarn"} & exact
            return {"kind": "anyone", "problem": None if pinned else "any AWS account may assume it"}
        owner = value.split(":")[4] if value.startswith("arn:") else value
        if owner == account_id or not owner.isdigit():
            return None
        return {"kind": "account", "problem": None if "sts:externalid" in exact else "other account without an external ID"}

    # --- detection ---

    def get_cloudtrails(self) -> list[dict[str, Any]]:
        client = self._client("cloudtrail")
        return [
            {"name": trail["Name"], "multi_region": trail.get("IsMultiRegionTrail", False)}
            for trail in client.describe_trails()["trailList"]
            if client.get_trail_status(Name=trail["TrailARN"])["IsLogging"]
        ]

    def get_guardduty_detectors(self) -> list[dict[str, Any]]:
        client = self._client("guardduty")
        return [
            {"name": detector} for detector in self._pages("guardduty", "list_detectors", "DetectorIds")
            if client.get_detector(DetectorId=detector)["Status"] == "ENABLED"
        ]

    def get_config_recorders(self) -> list[dict[str, Any]]:
        status = self._client("config").describe_configuration_recorder_status()
        return [{"name": r["name"]} for r in status["ConfigurationRecordersStatus"] if r["recording"]]

    # --- compute ---

    def get_eks_clusters(self) -> list[dict[str, Any]]:
        clusters = []
        for name in self._pages("eks", "list_clusters", "clusters"):
            cluster = self._client("eks").describe_cluster(name=name)["cluster"]
            network = cluster["resourcesVpcConfig"]
            logging_setup = cluster.get("logging", {}).get("clusterLogging", [])
            clusters.append({
                "name": name,
                "version": cluster["version"],
                "public_endpoint": network["endpointPublicAccess"],
                "public_to_world": network["endpointPublicAccess"]
                and any(covers_internet(cidr) for cidr in network.get("publicAccessCidrs", ["0.0.0.0/0"])),
                "secrets_encrypted": any(
                    "secrets" in item.get("resources", []) for item in cluster.get("encryptionConfig", [])
                ),
                "audit_logs": any(item["enabled"] and "audit" in item["types"] for item in logging_setup),
            })
        return clusters

    def get_probes(self) -> list[dict[str, Any]]:
        """Lambda functions tagged as nit-fabric probes that have a public URL."""
        client = self._client("lambda")
        probes = []
        for function in self._pages("lambda", "list_functions", "Functions"):
            try:
                if client.list_tags(Resource=function["FunctionArn"]).get("Tags", {}).get("nit-fabric:type") != "probe":
                    continue
                url = client.get_function_url_config(FunctionName=function["FunctionName"])["FunctionUrl"]
            except ClientError as error:
                # No URL yet, or deleted since it was listed
                if _error_code(error) != "ResourceNotFoundException":
                    raise
                continue
            probes.append({"name": function["FunctionName"], "url": url, "cloud": "aws"})
        return probes

    def _regional_queries(self) -> dict[str, Callable[[], list[dict[str, Any]]]]:
        return {
            "vpcs": self.get_vpcs,
            "aws_security_groups": self.get_security_groups,
            "nat_gateways": self.get_nat_gateways,
            "transit_gateways": self.get_transit_gateways,
            "route_tables": self.get_route_tables,
            "aws_ebs_volumes": self.get_ebs_volumes,
            "aws_guardduty_detectors": self.get_guardduty_detectors,
            "aws_config_recorders": self.get_config_recorders,
            "aws_eks_clusters": self.get_eks_clusters,
            "aws_probes": self.get_probes,
        }

    def _scan_region(self) -> tuple[dict[str, list[dict[str, Any]]], dict[str, str]]:
        found, errors = {}, {}
        for source, query in self._regional_queries().items():
            try:
                found[source] = [{**item, "region": self._region} for item in query()]
            except (ClientError, BotoCoreError, RuntimeError) as error:
                errors[source] = f"{self._region}: {error}"
        return found, errors

    @staticmethod
    def _in_use(found: dict[str, list[dict[str, Any]]]) -> bool:
        """Every region starts with a default VPC, so that alone does not count. Unread sources might hide something."""
        signs = ("aws_eks_clusters", "aws_ebs_volumes", "nat_gateways", "aws_probes")
        return any(found.get(source, True) for source in signs) or any(
            not vpc["is_default"] for vpc in found.get("vpcs", [{"is_default": False}]))

    def discover_all(self) -> dict[str, Any]:
        result: dict[str, Any] = {}
        unverified: list[dict[str, str]] = []

        def refuse(source: str, reason: str) -> None:
            logger.warning(f"{source} unverified: {reason}")
            unverified.append({"source": source, "reason": reason})

        def collect(source: str, query: Callable[[], Any]) -> None:
            try:
                result[source] = query()
            except (ClientError, BotoCoreError, RuntimeError) as error:
                refuse(source, str(error))

        collect("aws_account", self.get_account)
        if "aws_account" in result:
            account_id, home = result["aws_account"]["account_id"], result["aws_account"]["region"]
            for source, query in (
                ("aws_regions", self.get_regions),
                ("direct_connect_gateways", self.get_direct_connect_gateways),
                ("aws_s3_account_block", lambda: self.get_s3_account_block(account_id)),
                ("aws_s3_buckets", self.get_s3_buckets),
                ("aws_iam_summary", self.get_iam_summary),
                ("aws_access_keys", self.get_access_keys),
                ("aws_external_trust", lambda: self.get_external_trust(account_id)),
                ("aws_cloudtrails", self.get_cloudtrails),
            ):
                collect(source, query)

            regions = sorted(result.get("aws_regions", [home]), key=lambda name: (name != home, name))
            scanners = [AWSDiscoverer(region) for region in regions]
            for scanner in scanners:
                # boto3 may only create clients from one thread; using them from several is fine
                for service in REGIONAL_SERVICES:
                    scanner._client(service)
            with ThreadPoolExecutor(max_workers=8) as pool:
                scans = list(pool.map(AWSDiscoverer._scan_region, scanners))
            for source in self._regional_queries():
                errors = [failed[source] for _, failed in scans if source in failed]
                if errors:
                    refuse(source, "; ".join(errors))
                items = [item for found, _ in scans for item in found.get(source, [])]
                if items or not errors:
                    result[source] = items
            if "aws_regions" in result:
                result["aws_regions"] = [
                    {"name": region, "in_use": region == home or self._in_use(found), "unread": sorted(failed)}
                    for region, (found, failed) in zip(regions, scans, strict=True)
                ]
        result["unverified_sources"] = unverified
        return result
