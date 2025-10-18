"""
Service-specific collectors that normalize AWS state into ResourceRow records.
"""

from __future__ import annotations

import json
from collections.abc import Iterable
from dataclasses import dataclass
from typing import Any

import botocore

from aws_live.evidence import write
from aws_live.session import DEFAULT_REGION, call_with_retries, get_client
from aws_live.state import ResourceRow, StateStore


@dataclass(slots=True)
class EvidenceEntry:
    service: str
    api: str
    identifier: str
    payload: Any
    resource_id: str | None = None


def run(state: StateStore, region: str | None = None) -> set[str]:
    """
    Execute each collector, persist the normalized rows, and store raw evidence.
    """
    target_region = region or DEFAULT_REGION
    account_id = _get_account_id()
    changed: set[str] = set()

    iam_rows, iam_evidence = collect_iam(account_id)
    changed |= state.upsert_resources(iam_rows)
    _write_evidence(iam_evidence)

    s3_rows, s3_evidence = collect_s3(account_id)
    changed |= state.upsert_resources(s3_rows)
    _write_evidence(s3_evidence)

    config_rows, config_evidence = collect_config(account_id, target_region)
    changed |= state.upsert_resources(config_rows)
    _write_evidence(config_evidence)

    kms_rows, kms_evidence = collect_kms(account_id, target_region)
    changed |= state.upsert_resources(kms_rows)
    _write_evidence(kms_evidence)

    return changed


def collect_iam(account_id: str) -> tuple[list[ResourceRow], list[EvidenceEntry]]:
    iam_client = get_client("iam")
    rows: list[ResourceRow] = []
    evidence: list[EvidenceEntry] = []

    account_resource_id = f"arn:aws:iam::{account_id}:account"
    root_resource_id = f"arn:aws:iam::{account_id}:root"
    password_policy_resource_id = f"arn:aws:iam::{account_id}:password-policy"

    summary_response = call_with_retries(iam_client.get_account_summary)
    evidence.append(
        EvidenceEntry(
            "iam",
            "get_account_summary",
            account_resource_id,
            summary_response,
            account_resource_id,
        )
    )
    summary_map = summary_response.get("SummaryMap", {})

    alias_response = call_with_retries(iam_client.list_account_aliases)
    evidence.append(
        EvidenceEntry(
            "iam",
            "list_account_aliases",
            account_resource_id,
            alias_response,
            account_resource_id,
        )
    )

    password_policy_exists = False
    password_policy: dict[str, Any] = {}
    try:
        password_policy_response = call_with_retries(
            iam_client.get_account_password_policy
        )
        password_policy = password_policy_response.get("PasswordPolicy", {})
        password_policy_exists = True
        evidence.append(
            EvidenceEntry(
                "iam",
                "get_account_password_policy",
                password_policy_resource_id,
                password_policy_response,
                password_policy_resource_id,
            )
        )
    except botocore.exceptions.ClientError as error:
        if error.response.get("Error", {}).get("Code") != "NoSuchEntity":
            raise

    rows.append(
        ResourceRow(
            arn=root_resource_id,
            type="aws:iam:root_account",
            account_id=account_id,
            region=None,
            props={
                "arn": root_resource_id,
                "mfa_enabled": bool(summary_map.get("AccountMFAEnabled")),
                "access_keys_present": bool(
                    summary_map.get("AccountAccessKeysPresent")
                ),
            },
            tags={},
        )
    )

    rows.append(
        ResourceRow(
            arn=account_resource_id,
            type="aws:iam:account",
            account_id=account_id,
            region=None,
            props={
                "arn": account_resource_id,
                "summary": summary_map,
                "aliases": alias_response.get("AccountAliases", []),
            },
            tags={},
        )
    )

    rows.append(
        ResourceRow(
            arn=password_policy_resource_id,
            type="aws:iam:password_policy",
            account_id=account_id,
            region=None,
            props={
                "arn": password_policy_resource_id,
                "exists": password_policy_exists,
                "policy": password_policy,
            },
            tags={},
        )
    )

    return rows, evidence


def collect_s3(account_id: str) -> tuple[list[ResourceRow], list[EvidenceEntry]]:
    s3_client = get_client("s3")
    rows: list[ResourceRow] = []
    evidence: list[EvidenceEntry] = []

    buckets_response = call_with_retries(s3_client.list_buckets)
    evidence.append(EvidenceEntry("s3", "list_buckets", account_id, buckets_response))

    owner_id = buckets_response.get("Owner", {}).get("ID")
    for bucket in buckets_response.get("Buckets", []):
        bucket_name = bucket["Name"]
        bucket_arn = f"arn:aws:s3:::{bucket_name}"
        bucket_region = _resolve_bucket_region(s3_client, bucket_name)

        encryption_enabled = False
        encryption_rules: dict[str, Any] = {}
        try:
            encryption_response = call_with_retries(
                s3_client.get_bucket_encryption, Bucket=bucket_name
            )
            evidence.append(
                EvidenceEntry(
                    "s3",
                    "get_bucket_encryption",
                    bucket_name,
                    encryption_response,
                    bucket_arn,
                )
            )
            encryption_rules = encryption_response.get(
                "ServerSideEncryptionConfiguration", {}
            )
            encryption_enabled = bool(encryption_rules.get("Rules"))
        except botocore.exceptions.ClientError as error:
            if (
                error.response.get("Error", {}).get("Code")
                != "ServerSideEncryptionConfigurationNotFoundError"
            ):
                raise

        public_access_block: dict[str, Any] = {}
        try:
            pab_response = call_with_retries(
                s3_client.get_public_access_block, Bucket=bucket_name
            )
            evidence.append(
                EvidenceEntry(
                    "s3",
                    "get_public_access_block",
                    bucket_name,
                    pab_response,
                    bucket_arn,
                )
            )
            public_access_block = (
                pab_response.get("PublicAccessBlockConfiguration", {}) or {}
            )
        except botocore.exceptions.ClientError as error:
            if error.response.get("Error", {}).get("Code") not in {
                "NoSuchPublicAccessBlockConfiguration",
                "NoSuchBucket",
            }:
                raise

        acl_response = call_with_retries(s3_client.get_bucket_acl, Bucket=bucket_name)
        evidence.append(
            EvidenceEntry("s3", "get_bucket_acl", bucket_name, acl_response, bucket_arn)
        )
        acl_public = _acl_is_public(acl_response.get("Grants", []))

        bucket_policy: dict[str, Any] = {}
        policy_public = False
        try:
            policy_response = call_with_retries(
                s3_client.get_bucket_policy, Bucket=bucket_name
            )
            evidence.append(
                EvidenceEntry(
                    "s3", "get_bucket_policy", bucket_name, policy_response, bucket_arn
                )
            )
            policy_str = policy_response.get("Policy", "{}")
            try:
                policy_doc = json.loads(policy_str or "{}")
            except json.JSONDecodeError:
                policy_doc = {}
            bucket_policy = policy_doc
            policy_public = _policy_is_public(policy_doc)
        except botocore.exceptions.ClientError as error:
            if error.response.get("Error", {}).get("Code") not in {
                "NoSuchBucketPolicy",
                "NoSuchBucket",
            }:
                raise

        tags = _get_bucket_tags(s3_client, bucket_name, bucket_arn, evidence)
        is_public = acl_public or policy_public

        rows.append(
            ResourceRow(
                arn=bucket_arn,
                type="aws:s3:bucket",
                account_id=account_id,
                region=bucket_region,
                props={
                    "arn": bucket_arn,
                    "name": bucket_name,
                    "owner_id": owner_id,
                    "creation_date": bucket.get("CreationDate"),
                    "default_encryption": encryption_enabled,
                    "encryption_rules": encryption_rules,
                    "public_access_block": public_access_block,
                    "acl_public": acl_public,
                    "policy_public": policy_public,
                    "is_public": is_public,
                    "acl_owner": acl_response.get("Owner", {}),
                    "policy": bucket_policy,
                },
                tags=tags,
            )
        )

    return rows, evidence


def collect_config(
    account_id: str, region: str
) -> tuple[list[ResourceRow], list[EvidenceEntry]]:
    config_client = get_client("config", region)
    rows: list[ResourceRow] = []
    evidence: list[EvidenceEntry] = []

    recorders_response = call_with_retries(
        config_client.describe_configuration_recorders
    )
    evidence.append(
        EvidenceEntry(
            "config", "describe_configuration_recorders", region, recorders_response
        )
    )

    status_response = call_with_retries(
        config_client.describe_configuration_recorder_status
    )
    evidence.append(
        EvidenceEntry(
            "config", "describe_configuration_recorder_status", region, status_response
        )
    )
    status_map = {
        entry["name"]: entry
        for entry in status_response.get("ConfigurationRecordersStatus", [])
    }

    for recorder in recorders_response.get("ConfigurationRecorders", []):
        name = recorder.get("name")
        status = status_map.get(name, {})
        recorder_arn = f"arn:aws:config:{region}:{account_id}:config-recorder/{name}"
        rows.append(
            ResourceRow(
                arn=recorder_arn,
                type="aws:config:recorder",
                account_id=account_id,
                region=region,
                props={
                    "arn": recorder_arn,
                    "name": name,
                    "recording_group": recorder.get("recordingGroup", {}),
                    "role_arn": recorder.get("roleARN"),
                    "recording": bool(status.get("recording")),
                    "last_status": status.get("lastStatus"),
                    "last_start_time": status.get("lastStartTime"),
                    "last_stop_time": status.get("lastStopTime"),
                },
                tags={},
            )
        )

    return rows, evidence


def collect_kms(
    account_id: str, region: str
) -> tuple[list[ResourceRow], list[EvidenceEntry]]:
    kms_client = get_client("kms", region)
    rows: list[ResourceRow] = []
    evidence: list[EvidenceEntry] = []

    paginator = kms_client.get_paginator("list_keys")
    for index, page in enumerate(paginator.paginate(PaginationConfig={"PageSize": 50})):
        evidence.append(
            EvidenceEntry("kms", "list_keys", f"{region}:page-{index}", page)
        )
        for key_entry in page.get("Keys", []):
            key_arn = key_entry["KeyArn"]
            describe_response = call_with_retries(
                kms_client.describe_key, KeyId=key_arn
            )
            evidence.append(
                EvidenceEntry(
                    "kms", "describe_key", key_arn, describe_response, key_arn
                )
            )
            metadata = describe_response.get("KeyMetadata", {})
            rotation_enabled = False
            try:
                rotation_response = call_with_retries(
                    kms_client.get_key_rotation_status, KeyId=key_arn
                )
                evidence.append(
                    EvidenceEntry(
                        "kms",
                        "get_key_rotation_status",
                        key_arn,
                        rotation_response,
                        key_arn,
                    )
                )
                rotation_enabled = rotation_response.get("KeyRotationEnabled", False)
            except botocore.exceptions.ClientError as error:
                if (
                    error.response.get("Error", {}).get("Code")
                    != "AccessDeniedException"
                ):
                    raise

            tags: dict[str, Any] = {}
            try:
                tags_response = call_with_retries(
                    kms_client.list_resource_tags, KeyId=key_arn
                )
                evidence.append(
                    EvidenceEntry(
                        "kms", "list_resource_tags", key_arn, tags_response, key_arn
                    )
                )
                tags = {
                    tag["TagKey"]: tag["TagValue"]
                    for tag in tags_response.get("Tags", [])
                }
            except botocore.exceptions.ClientError as error:
                if error.response.get("Error", {}).get("Code") not in {
                    "AccessDeniedException",
                    "NotFoundException",
                }:
                    raise

            rows.append(
                ResourceRow(
                    arn=key_arn,
                    type="aws:kms:key",
                    account_id=metadata.get("AWSAccountId", account_id),
                    region=(
                        metadata.get("Arn", "").split(":")[3]
                        if metadata.get("Arn")
                        else region
                    ),
                    props={
                        "arn": key_arn,
                        "id": metadata.get("KeyId"),
                        "description": metadata.get("Description"),
                        "enabled": metadata.get("Enabled"),
                        "key_usage": metadata.get("KeyUsage"),
                        "key_state": metadata.get("KeyState"),
                        "origin": metadata.get("Origin"),
                        "key_manager": metadata.get("KeyManager"),
                        "customer_managed": metadata.get("KeyManager") == "CUSTOMER",
                        "rotation_enabled": rotation_enabled,
                    },
                    tags=tags,
                )
            )

    return rows, evidence


def _write_evidence(entries: Iterable[EvidenceEntry]) -> None:
    for entry in entries:
        segments = [entry.service, entry.api, entry.identifier]
        if entry.resource_id:
            segments.append(entry.resource_id)
        source = ".".join(filter(None, segments))
        write(source, entry.payload)


def _get_account_id() -> str:
    sts_client = get_client("sts")
    identity = call_with_retries(sts_client.get_caller_identity)
    return identity["Account"]


def _resolve_bucket_region(s3_client, bucket_name: str) -> str | None:
    try:
        location_response = call_with_retries(
            s3_client.get_bucket_location, Bucket=bucket_name
        )
        location = location_response.get("LocationConstraint")
        if location is None:
            return "us-east-1"
        if location == "EU":
            return "eu-west-1"
        return location
    except botocore.exceptions.ClientError as error:
        if error.response.get("Error", {}).get("Code") == "NoSuchBucket":
            return None
        raise


def _acl_is_public(grants: Iterable[dict[str, Any]]) -> bool:
    for grant in grants:
        grantee = grant.get("Grantee", {})
        uri = grantee.get("URI") or ""
        if uri.endswith("AllUsers") or uri.endswith("AuthenticatedUsers"):
            permission = grant.get("Permission")
            if permission in {"READ", "WRITE", "FULL_CONTROL"}:
                return True
    return False


def _policy_is_public(policy: dict[str, Any]) -> bool:
    statements = policy.get("Statement", [])
    if isinstance(statements, dict):
        statements = [statements]
    for statement in statements:
        if statement.get("Effect") != "Allow":
            continue
        principal = statement.get("Principal")
        if principal == "*" or principal == {"AWS": "*"}:
            return True
        if isinstance(principal, dict):
            if principal.get("AWS") == "*" or principal.get("CanonicalUser") == "*":
                return True
    return False


def _get_bucket_tags(
    s3_client, bucket_name: str, bucket_arn: str, evidence: list[EvidenceEntry]
) -> dict[str, str]:
    try:
        tagging_response = call_with_retries(
            s3_client.get_bucket_tagging, Bucket=bucket_name
        )
        evidence.append(
            EvidenceEntry(
                "s3", "get_bucket_tagging", bucket_name, tagging_response, bucket_arn
            )
        )
        return {tag["Key"]: tag["Value"] for tag in tagging_response.get("TagSet", [])}
    except botocore.exceptions.ClientError as error:
        if error.response.get("Error", {}).get("Code") in {
            "NoSuchTagSet",
            "NoSuchBucket",
        }:
            return {}
        raise
