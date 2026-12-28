import os
import sys
import unittest
from datetime import datetime, timedelta, timezone
from unittest.mock import patch

from botocore.exceptions import ClientError, NoCredentialsError

sys.path.insert(0, os.path.abspath(os.path.join(os.path.dirname(__file__), "..", "src")))

from nit_fabric.aws_discoverer import AWSDiscoverer
from nit_fabric.discover import CloudDiscoverer
from nit_fabric.policies import ResourceAttributePolicy
from nit_fabric.sovereignty_governor import SovereigntyGovernor

ACCOUNT = "111122223333"
OIDC = f"arn:aws:iam::{ACCOUNT}:oidc-provider/issuer.example/id/1"
FAKE_ENV = {
    "AWS_ACCESS_KEY_ID": "x", "AWS_SECRET_ACCESS_KEY": "x", "AWS_DEFAULT_REGION": "us-east-2",
    "AWS_EC2_METADATA_DISABLED": "true",
}


def role(name, principal, condition=None):
    statement = {"Effect": "Allow", "Principal": principal, "Action": "sts:AssumeRole", "Condition": condition or {}}
    return {"RoleName": name, "AssumeRolePolicyDocument": {"Statement": [statement]}}


def healthy():
    old = datetime.now(timezone.utc) - timedelta(days=10)
    block = dict.fromkeys(("BlockPublicAcls", "IgnorePublicAcls", "BlockPublicPolicy", "RestrictPublicBuckets"), True)
    return {
        "GetCallerIdentity": {"Account": ACCOUNT, "Arn": f"arn:aws:sts::{ACCOUNT}:assumed-role/audit/me"},
        "DescribeVpcs": {"Vpcs": [
            {"VpcId": "vpc-1", "CidrBlock": "10.0.0.0/16", "Tags": [{"Key": "nit-fabric:managed", "Value": "true"}]},
            {"VpcId": "vpc-2", "CidrBlock": "172.31.0.0/16", "IsDefault": True},
        ]},
        "DescribeRegions": {"Regions": [{"RegionName": "us-east-2"}]},
        "DescribeFlowLogs": {"FlowLogs": [{"ResourceId": "vpc-1", "FlowLogStatus": "ACTIVE"}]},
        "DescribeVpcEndpoints": {"VpcEndpoints": [
            {"VpcId": "vpc-1", "ServiceName": "com.amazonaws.us-east-2.s3", "VpcEndpointType": "Gateway"}]},
        "DescribeSecurityGroups": {"SecurityGroups": [{"GroupId": "sg-1", "GroupName": "nodes", "IpPermissions": [
            {"FromPort": 443, "ToPort": 443, "IpRanges": [{"CidrIp": "203.0.113.7/32"}]}]}]},
        "DescribeNatGateways": {"NatGateways": [{"NatGatewayId": "nat-1", "VpcId": "vpc-1", "State": "available"}]},
        "DescribeTransitGateways": {"TransitGateways": [{"TransitGatewayId": "tgw-1", "State": "available"}]},
        "DescribeTransitGatewayVpcAttachments": {"TransitGatewayVpcAttachments": [
            {"TransitGatewayId": "tgw-1", "TransitGatewayAttachmentId": "a-1", "VpcId": "vpc-1"}]},
        "DescribeDirectConnectGateways": {"directConnectGateways": [{"directConnectGatewayId": "dx-1"}]},
        "DescribeDirectConnectGatewayAssociations": {"directConnectGatewayAssociations": [
            {"associatedGateway": {"id": "tgw-1"}, "associationState": "associated"}]},
        "DescribeRouteTables": {"RouteTables": [{"RouteTableId": "rtb-1", "VpcId": "vpc-1", "Routes": [
            {"DestinationCidrBlock": "0.0.0.0/0", "NatGatewayId": "nat-1", "State": "active"}]}]},
        "GetPublicAccessBlock": {"PublicAccessBlockConfiguration": block},
        "ListBuckets": {"Buckets": [{"Name": "logs"}]},
        "GetBucketVersioning": {"Status": "Enabled"},
        "DescribeVolumes": {"Volumes": [{"VolumeId": "vol-1", "Encrypted": True}]},
        "GetAccountSummary": {"SummaryMap": {"AccountAccessKeysPresent": 0, "AccountMFAEnabled": 1}},
        "ListUsers": {"Users": [{"UserName": "ci"}]},
        "ListAccessKeys": {"AccessKeyMetadata": [{"Status": "Active", "CreateDate": old, "AccessKeyId": "AKIASECRET"}]},
        "ListRoles": {"Roles": [role("peer", {"Federated": OIDC}, {"StringEquals": {
            "issuer.example/id/1:sub": "system:serviceaccount:a:b", "issuer.example/id/1:aud": "sts.amazonaws.com"}})]},
        "DescribeTrails": {"trailList": [{"Name": "org", "TrailARN": "arn", "IsMultiRegionTrail": True}]},
        "GetTrailStatus": {"IsLogging": True},
        "ListDetectors": {"DetectorIds": ["d-1"]},
        "GetDetector": {"Status": "ENABLED"},
        "DescribeConfigurationRecorderStatus": {"ConfigurationRecordersStatus": [{"name": "r", "recording": True}]},
        "ListFunctions": {"Functions": [{"FunctionName": "probe", "FunctionArn": "arn:probe"}]},
        "ListTags": {"Tags": {"nit-fabric:type": "probe"}},
        "GetFunctionUrlConfig": {"FunctionUrl": "https://probe.example/"},
        "ListClusters": {"clusters": ["eks-1"]},
        "DescribeCluster": {"cluster": {
            "version": "1.36", "encryptionConfig": [{"resources": ["secrets"]}],
            "resourcesVpcConfig": {"endpointPublicAccess": True, "publicAccessCidrs": ["203.0.113.7/32"]},
            "logging": {"clusterLogging": [{"enabled": True, "types": ["audit"]}]}}},
    }


def error(code):
    return ClientError({"Error": {"Code": code, "Message": code}}, "Operation")


def scan(**changes):
    """Only the network call is replaced: real boto3 clients still reject a wrong operation or parameter."""
    responses = {**healthy(), **changes}

    def reply(client, operation, params):
        answer = responses[operation]
        if callable(answer) and not isinstance(answer, Exception):
            answer = answer(client.meta.region_name, params)
        if isinstance(answer, Exception):
            raise answer
        return answer

    with patch.dict(os.environ, FAKE_ENV), patch("botocore.client.BaseClient._make_api_call", reply):
        return AWSDiscoverer().discover_all()


def verdict(**changes):
    return SovereigntyGovernor().calculate_score(scan(**changes))


class TestAWSDiscovery(unittest.TestCase):
    def test_healthy_account_is_read_completely_and_compliant(self):
        found = scan()
        self.assertEqual(found["unverified_sources"], [])
        self.assertEqual([k for k, v in found.items() if not v], ["unverified_sources"])
        result = SovereigntyGovernor().calculate_score(found)
        self.assertEqual((result["compliance_status"], result["sovereignty_score"]), ("COMPLIANT", 100.0))

    def test_untagged_vpcs_are_audited_too(self):
        vpcs = {v["id"]: v for v in scan()["vpcs"]}
        self.assertEqual((vpcs["vpc-1"]["managed"], vpcs["vpc-2"]["managed"]), (True, False))
        self.assertEqual((vpcs["vpc-1"]["flow_logs_enabled"], vpcs["vpc-2"]["flow_logs_enabled"]), (True, False))

    def test_policies_do_not_judge_vpc_facts_nobody_collected(self):
        vpc = {"vpcs": scan()["vpcs"][:1]}
        policy = ResourceAttributePolicy("TGW", "d", params={
            "resource_type": "vpcs", "attribute": "tgw_attached", "expected_value": True})
        self.assertTrue(policy.evaluate(vpc)[0].metadata["unverified"])
        vpc["vpcs"][0]["tgw_attached"] = False
        self.assertNotIn("unverified", policy.evaluate(vpc)[0].metadata)

    def test_gateways_keep_their_links(self):
        found = scan()
        self.assertEqual(found["transit_gateways"][0]["attachments"][0]["vpc_id"], "vpc-1")
        self.assertEqual(found["direct_connect_gateways"][0]["associations"][0]["associated_gateway_id"], "tgw-1")
        self.assertEqual(found["route_tables"][0]["routes"][0]["target"], "nat-1")

    def test_only_tagged_functions_with_a_url_are_probes(self):
        self.assertEqual(scan()["aws_probes"], [
            {"name": "probe", "url": "https://probe.example/", "cloud": "aws", "region": "us-east-2"}])
        self.assertEqual(scan(ListTags={"Tags": {}})["aws_probes"], [])
        self.assertEqual(scan(GetFunctionUrlConfig=error("ResourceNotFoundException"))["aws_probes"], [])
        refused = scan(ListFunctions=error("AccessDeniedException"))
        self.assertNotIn("aws_probes", refused)
        self.assertEqual([u["source"] for u in refused["unverified_sources"]], ["aws_probes"])

    def test_access_key_ids_never_reach_the_report(self):
        self.assertNotIn("AKIASECRET", str(scan()))

    def test_refused_query_is_unverified_not_empty(self):
        for operation, source in (
            ("DescribeSecurityGroups", "aws_security_groups"), ("ListUsers", "aws_access_keys"),
            ("ListRoles", "aws_external_trust"), ("DescribeTrails", "aws_cloudtrails"),
            ("GetPublicAccessBlock", "aws_s3_account_block"), ("ListClusters", "aws_eks_clusters"),
            ("DescribeVpcs", "vpcs"),
        ):
            found = scan(**{operation: error("AccessDenied")})
            self.assertNotIn(source, found)
            self.assertIn(source, [u["source"] for u in found["unverified_sources"]])
            self.assertEqual(SovereigntyGovernor().calculate_score(found)["compliance_status"], "UNVERIFIED", source)

    def test_no_credentials_is_one_clear_reason(self):
        found = scan(GetCallerIdentity=NoCredentialsError())
        self.assertEqual([u["source"] for u in found["unverified_sources"]], ["aws_account"])
        self.assertEqual(SovereigntyGovernor().calculate_score(found)["compliance_status"], "UNVERIFIED")

    def test_each_weakness_is_non_compliant_and_named(self):
        ancient = datetime.now(timezone.utc) - timedelta(days=91)
        cluster = healthy()["DescribeCluster"]["cluster"]
        open_api = {**cluster, "resourcesVpcConfig": {"endpointPublicAccess": True, "publicAccessCidrs": ["0.0.0.0/0"]}}
        world = [{"FromPort": 22, "ToPort": 22, "Ipv6Ranges": [{"CidrIpv6": "::/0"}]}]
        cases = {
            "nodes": {"DescribeSecurityGroups": {"SecurityGroups": [
                {"GroupId": "sg-1", "GroupName": "nodes", "IpPermissions": world}]}},
            "S3": {"GetPublicAccessBlock": error("NoSuchPublicAccessBlockConfiguration")},
            "older than 90 days": {"ListAccessKeys": {"AccessKeyMetadata": [
                {"Status": "Active", "CreateDate": ancient}]}},
            "signed in as root": {"GetCallerIdentity": {"Account": ACCOUNT, "Arn": f"arn:aws:iam::{ACCOUNT}:root"}},
            "root": {"GetAccountSummary": {"SummaryMap": {"AccountAccessKeysPresent": 1, "AccountMFAEnabled": 1}}},
            "MFA": {"GetAccountSummary": {"SummaryMap": {"AccountAccessKeysPresent": 0, "AccountMFAEnabled": 0}}},
            "CloudTrail": {"GetTrailStatus": {"IsLogging": False}},
            "GuardDuty": {"GetDetector": {"Status": "DISABLED"}},
            "whole internet": {"DescribeCluster": {"cluster": open_api}},
            "Secrets": {"DescribeCluster": {"cluster": {**cluster, "encryptionConfig": []}}},
        }
        for text, change in cases.items():
            result = verdict(**change)
            self.assertEqual(result["compliance_status"], "NON_COMPLIANT", text)
            self.assertTrue(any(text in tip for tip in result["remediation_tips"]), (text, result["remediation_tips"]))

    def test_disabled_key_does_not_count_against_the_account(self):
        ancient = datetime.now(timezone.utc) - timedelta(days=4000)
        keys = {"AccessKeyMetadata": [{"Status": "Inactive", "CreateDate": ancient}]}
        self.assertEqual(verdict(ListAccessKeys=keys)["compliance_status"], "COMPLIANT")

    def test_trust_from_outside_must_pin_who_gets_in(self):
        sub, aud = "issuer.example/id/1:sub", "issuer.example/id/1:aud"
        other = "arn:aws:iam::999988887777:root"
        cases = [
            (role("r", {"Federated": OIDC}, {"StringEquals": {aud: "a"}}), "does not pin sub"),
            (role("r", {"Federated": OIDC}, {"StringEquals": {sub: "s"}}), "does not pin aud"),
            (role("r", {"Federated": OIDC}, {"StringLike": {sub: "*"}, "StringEquals": {aud: "a"}}),
             "does not pin sub"),
            (role("r", "*"), "any AWS account"),
            (role("r", {"AWS": other}), "without an external ID"),
            (role("r", "*", {"Bool": {"aws:SecureTransport": "true"}}), "any AWS account"),
            (role("r", "*", {"StringLike": {"aws:PrincipalOrgID": "*"}}), "any AWS account"),
            (role("r", "*", {"ArnEquals": {"aws:PrincipalArn": "arn:aws:iam::*:role/x"}}), "any AWS account"),
            (role("r", {"AWS": other}, {"StringLike": {"sts:ExternalId": "*"}}), "without an external ID"),
            (role("r", {"AWS": other}, {"Null": {"sts:ExternalId": "true"}}), "without an external ID"),
            (role("r", {"Federated": "cognito-identity.amazonaws.com"}), "does not pin aud"),
            (role("r", {"Federated": "accounts.google.com"}, {"StringLike": {"accounts.google.com:aud": "*"}}),
             "does not pin aud"),
            (role("r", "*", {"StringEquals": {"aws:PrincipalOrgID": "o-1"}}), None),
            (role("r", {"Federated": "accounts.google.com"}, {"StringEquals": {"accounts.google.com:aud": "a"}}), None),
            (role("r", {"Federated": f"arn:aws:iam::{ACCOUNT}:saml-provider/idp"}), "does not pin SAML:aud"),
            (role("r", {"AWS": other}, {"StringEquals": {"sts:ExternalId": ""}}), "without an external ID"),
            (role("r", {"Federated": f"arn:aws:iam::{ACCOUNT}:saml-provider/idp"},
                  {"StringEquals": {"SAML:aud": "https://signin.aws.amazon.com/saml"}}), None),
            (role("r", {"AWS": other}, {"StringEquals": {"sts:ExternalId": "e"}}), None),
            (role("r", {"AWS": other}, {"StringEquals": {"sts:externalid": "e"}}), None),
            (role("r", {"Federated": OIDC}, {"StringEquals": {sub: "s", aud: "a"}}), None),
        ]
        for subject, problem in cases:
            result = verdict(ListRoles={"Roles": [subject]})
            if problem:
                self.assertEqual(result["compliance_status"], "NON_COMPLIANT", problem)
                self.assertIn(problem, " ".join(result["remediation_tips"]))
            else:
                self.assertEqual(result["compliance_status"], "COMPLIANT")
        inside = [role("r", {"Service": "ec2.amazonaws.com"}), role("r", {"AWS": f"arn:aws:iam::{ACCOUNT}:root"})]
        self.assertEqual(scan(ListRoles={"Roles": inside})["aws_external_trust"], [])


TWO_REGIONS = {"Regions": [{"RegionName": "us-east-2"}, {"RegionName": "eu-west-1"}]}


class TestEveryRegion(unittest.TestCase):
    def other_region(self, operation, answer):
        """The healthy account, except for one answer in the second region."""
        return {"DescribeRegions": TWO_REGIONS,
                operation: lambda region, _: answer if region == "eu-west-1" else healthy()[operation]}

    def test_a_problem_in_another_region_is_found_and_located(self):
        open_group = {"SecurityGroups": [{"GroupId": "sg-9", "GroupName": "old", "IpPermissions": [
            {"IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]}
        for operation, answer, text in (
            ("DescribeSecurityGroups", open_group, "sg-9"),
            ("ListDetectors", {"DetectorIds": []}, "GuardDuty is off in eu-west-1"),
        ):
            result = verdict(**self.other_region(operation, answer))
            self.assertEqual(result["compliance_status"], "NON_COMPLIANT", operation)
            self.assertIn(text, " ".join(result["remediation_tips"]))
        groups = scan(**self.other_region("DescribeSecurityGroups", open_group))["aws_security_groups"]
        self.assertEqual([(g["id"], g["region"]) for g in groups], [("sg-1", "us-east-2"), ("sg-9", "eu-west-1")])

    def test_an_unused_region_does_not_need_guardduty(self):
        empty = {"DescribeVpcs": {"Vpcs": [{"VpcId": "d", "CidrBlock": "172.31.0.0/16", "IsDefault": True}]},
                 "ListClusters": {"clusters": []}, "DescribeVolumes": {"Volumes": []},
                 "DescribeNatGateways": {"NatGateways": []}, "ListFunctions": {"Functions": []},
                 "ListDetectors": {"DetectorIds": []}}
        changes = {"DescribeRegions": TWO_REGIONS}
        for operation, answer in empty.items():
            changes.update(self.other_region(operation, answer))
        self.assertEqual(verdict(**changes)["compliance_status"], "COMPLIANT")

    def blocked(self, **home):
        """An organization policy refuses every regional call outside the home region."""
        def reply(operation):
            def answer(region, _):
                if region != "us-east-2":
                    raise error("AccessDenied")
                return home.get(operation, healthy()[operation])
            return answer

        return {"DescribeRegions": TWO_REGIONS, **{operation: reply(operation) for operation in (
            "DescribeVpcs", "DescribeSecurityGroups", "DescribeNatGateways", "DescribeTransitGateways",
            "DescribeRouteTables", "DescribeVolumes", "ListDetectors", "DescribeConfigurationRecorderStatus",
            "ListClusters", "ListFunctions")}}

    def test_a_region_that_cannot_be_read_is_unverified(self):
        found = scan(**self.blocked())
        self.assertIn("eu-west-1", found["unverified_sources"][0]["reason"])
        result = SovereigntyGovernor().calculate_score(found)
        self.assertEqual(result["compliance_status"], "UNVERIFIED")
        self.assertNotIn("GuardDuty is off", " ".join(result["remediation_tips"]))
        self.assertEqual(verdict(DescribeRegions=error("AccessDenied"))["compliance_status"], "UNVERIFIED")

    def test_one_unread_source_is_enough_to_be_unverified(self):
        for operation in ("DescribeVpcs", "DescribeSecurityGroups", "ListDetectors", "ListClusters", "DescribeVolumes"):
            changes = {"DescribeRegions": TWO_REGIONS, operation: self.blocked()[operation]}
            self.assertEqual(verdict(**changes)["compliance_status"], "UNVERIFIED", operation)

    def test_a_blocked_region_does_not_hide_problems_in_the_others(self):
        for operation, answer, text in (
            ("DescribeSecurityGroups", {"SecurityGroups": [{"GroupId": "sg-9", "GroupName": "old", "IpPermissions": [
                {"FromPort": 22, "ToPort": 22, "IpRanges": [{"CidrIp": "0.0.0.0/0"}]}]}]}, "sg-9"),
            ("DescribeVolumes", {"Volumes": [{"VolumeId": "vol-9", "Encrypted": False}]}, "vol-9"),
            ("ListDetectors", {"DetectorIds": []}, "GuardDuty is off in us-east-2."),
        ):
            result = verdict(**self.blocked(**{operation: answer}))
            self.assertEqual(result["compliance_status"], "NON_COMPLIANT", operation)
            self.assertIn(text, " ".join(result["remediation_tips"]))
            self.assertIn("eu-west-1", str(result["unverified_sources"]))

    def test_nothing_found_in_a_partial_scan_is_not_reported_as_none(self):
        found = scan(**self.blocked(DescribeConfigurationRecorderStatus={"ConfigurationRecordersStatus": []}))
        self.assertNotIn("aws_config_recorders", found)


class TestMoreFalsePasses(unittest.TestCase):
    def test_each_is_caught(self):
        trail = {"trailList": [{"Name": "one", "TrailARN": "arn", "IsMultiRegionTrail": False}]}

        def halves(*cidrs):
            return {"SecurityGroups": [{"GroupId": "sg-1", "GroupName": "n", "IpPermissions": [
                {"IpRanges": [{"CidrIp": c}]} for c in cidrs]}]}

        for changes, text in (
            ({"DescribeTrails": trail}, "every region"),
            ({"DescribeFlowLogs": {"FlowLogs": []}}, "vpc-1"),
            ({"DescribeVolumes": {"Volumes": [{"VolumeId": "vol-9", "Encrypted": False}]}}, "vol-9"),
            ({"DescribeSecurityGroups": halves("0.0.0.0/1", "128.0.0.0/1")}, "sg-1"),
        ):
            result = verdict(**changes)
            self.assertEqual(result["compliance_status"], "NON_COMPLIANT", text)
            self.assertIn(text, " ".join(result["remediation_tips"]))

    def test_unreadable_encryption_is_unverified(self):
        self.assertEqual(verdict(DescribeVolumes=error("AccessDenied"))["compliance_status"], "UNVERIFIED")

    def test_buckets_on_later_pages_are_read(self):
        def buckets(_, params):
            if params.get("ContinuationToken"):
                return {"Buckets": [{"Name": "second"}]}
            return {"Buckets": [{"Name": "first"}], "ContinuationToken": "more"}

        self.assertEqual([b["name"] for b in scan(ListBuckets=buckets)["aws_s3_buckets"]], ["first", "second"])


class TestBothClouds(unittest.TestCase):
    def combined(self, aws, gcp):
        discoverer = CloudDiscoverer(mode="cli")
        with patch.object(discoverer.aws_disc, "discover_all", return_value=aws), \
                patch.object(discoverer.gcp_disc, "discover_all", return_value=gcp), \
                patch.object(discoverer, "_run_cli", side_effect=lambda cmd: "p" if "get-value" in cmd else "{}"):
            return discoverer.discover_all()

    def gcp(self, **changes):
        return {"gcp_firewall_rules": [], "gcp_iam_policies": [], "gcp_instances": [], "gke_clusters": [],
                "gcp_subnets": [{"name": "s", "region": "us-central1", "cidrs": ["10.0.8.0/24"]}],
                "nat_gateways": [{"name": "gcp-nat"}], "unverified_sources": [], **changes}

    def test_neither_cloud_hides_the_other(self):
        aws = scan(DescribeTrails=error("AccessDenied"))
        result = self.combined(aws, self.gcp(unverified_sources=[{"source": "gcp_vpc_sc", "reason": "r"}]))
        self.assertEqual({n["name"] for n in result["nat_gateways"]}, {"nat-1", "gcp-nat"})
        self.assertEqual({u["source"] for u in result["unverified_sources"]}, {"aws_cloudtrails", "gcp_vpc_sc"})
        self.assertEqual(result["compliance_status"], "UNVERIFIED")

    def test_a_cloud_that_was_not_scanned_blocks_compliant(self):
        self.assertEqual(self.combined(scan(), self.gcp())["compliance_status"], "COMPLIANT")
        result = self.combined(scan(GetCallerIdentity=NoCredentialsError()), self.gcp())
        self.assertEqual(result["compliance_status"], "UNVERIFIED")
        self.assertIn("aws_account", " ".join(result["remediation_tips"]))

    def test_address_ranges_of_both_clouds_can_be_compared(self):
        result = self.combined(scan(), self.gcp())
        self.assertEqual(result["aws_cidrs"], ["10.0.0.0/16", "172.31.0.0/16"])
        self.assertEqual(result["gcp_cidrs"], ["10.0.8.0/24"])

    def test_unknown_nat_stays_unknown(self):
        aws = {k: v for k, v in scan().items() if k != "nat_gateways"}
        self.assertIsNone(self.combined(aws, self.gcp(nat_gateways=None))["nat_gateways"])


if __name__ == "__main__":
    unittest.main()
