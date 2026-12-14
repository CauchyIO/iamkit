"""AudienceSpec: repository-backed compartments whose entitled groups and rungs
are derived from explicit GitHub repository grants."""

import json

import pytest
from pydantic import ValidationError

from iamkit.export import export_audience_registry
from iamkit.models import (
    AccessPolicy,
    AudienceRung,
    AudienceSpec,
    GitHubAccessSpec,
    IAMConfig,
    MemberReference,
    PermissionLevel,
    PrincipalType,
    SecurityGroup,
    User,
)
from iamkit.models.access import GitHubOrgSettings
from iamkit.models.groups import M365Group
from iamkit.models.principals import GitHubUserConfig, PlatformConfig

TENANT = "11111111-1111-4111-8111-111111111111"
GROUP = "22222222-2222-4222-8222-222222222222"


def user(name, org_role="member"):
    return User(
        name=name,
        display_name=name.title(),
        email=f"{name}@acme.example",
        platform_config=PlatformConfig(github=GitHubUserConfig(handle=f"{name}-acme", org_role=org_role)),
    )


def ref(name, kind=PrincipalType.USER):
    return MemberReference(name=name, principal_type=kind)


def vault_audience(**overrides):
    return AudienceSpec(**{
        "name": "vault", "compartment": "VAULT", "repository": "acme-vault", "allowed_ref": "main",
        **overrides,
    })


def config(*, policies=None, groups=None, users=None, audiences=None, org=True):
    """ACME fixture: alice and carol belong to sg-vault; bob belongs to sg-engineering."""
    return IAMConfig(
        users=users or {
            "alice": user("alice", "admin"),
            "bob": user("bob"),
            "carol": user("carol"),
        },
        groups=groups or {
            "sg-vault": SecurityGroup(
                name="sg-vault", members=[ref("alice"), ref("carol")], owners=[ref("alice")],
            ),
            "sg-engineering": SecurityGroup(
                name="sg-engineering", members=[ref("alice"), ref("bob"), ref("carol")], owners=[ref("alice")],
            ),
        },
        access_policies=policies or {
            "vault-access": AccessPolicy(name="vault-access", group="sg-vault", github=GitHubAccessSpec(
                team_name="vault", repositories={"acme-vault": PermissionLevel.PUSH},
            )),
            "engineering-access": AccessPolicy(name="engineering-access", group="sg-engineering", github=GitHubAccessSpec(
                team_name="engineering", all_repositories=PermissionLevel.PUSH,
                exclude_repositories=["acme-vault"],
            )),
        },
        audiences=audiences if audiences is not None else {"vault": vault_audience()},
        github_org_settings=GitHubOrgSettings(name="Acme", login="acme-corp", id=42, billing_email="b@acme.example")
        if org else None,
    )


@pytest.mark.parametrize("field,value", [
    ("name", "Vault"), ("name", ""),
    ("compartment", "vault"), ("compartment", "V"), ("compartment", "1VAULT"),
    ("repository", "acme/vault"), ("repository", ""),
    ("repository_id", 0),
    ("allowed_ref", "refs/heads/main"), ("allowed_ref", "a..b"), ("allowed_ref", "-main"), ("allowed_ref", "main/"),
    ("docs_prefix", "/specs/"), ("docs_prefix", "specs"), ("docs_prefix", "../specs/"), ("docs_prefix", "a//b/"),
])
def test_audience_fields_refuse_malformed_values(field, value):
    with pytest.raises(ValidationError):
        vault_audience(**{field: value})


def test_the_explicit_grant_entitles_its_group_at_the_rung_it_confers():
    cfg = config()
    assert [key for key, _ in cfg.audience_grants("vault")] == ["vault-access"]
    document = export_audience_registry(cfg, entra_tenant_id=TENANT)
    assert document == {
        "version": 1,
        "entra_tenant_id": TENANT,
        "github_org": {"login": "acme-corp", "id": 42},
        "audiences": {"vault": {
            "compartment": "VAULT",
            "description": None,
            "repository": {"name": "acme-vault", "id": None, "allowed_ref": "main", "docs_prefix": ""},
            "entitled_groups": [{
                "group": "sg-vault", "object_id": None, "rung": "write",
                "github_permission": "push", "policy": "vault-access",
            }],
        }},
    }
    # Names groups, never people.
    assert "alice" not in json.dumps(document)
    assert "carol" not in json.dumps(document)
    restored = IAMConfig.model_validate_json(cfg.model_dump_json())
    assert export_audience_registry(restored, entra_tenant_id=TENANT) == document


@pytest.mark.parametrize("level,rung", [
    (PermissionLevel.PULL, AudienceRung.READ),
    (PermissionLevel.TRIAGE, AudienceRung.TRIAGE),
    (PermissionLevel.PUSH, AudienceRung.WRITE),
    (PermissionLevel.WRITE, AudienceRung.WRITE),
    (PermissionLevel.MAINTAIN, AudienceRung.MAINTAIN),
    (PermissionLevel.ADMIN, AudienceRung.ADMIN),
])
def test_each_github_permission_confers_its_rung(level, rung):
    cfg = config(policies={"vault-access": AccessPolicy(name="vault-access", group="sg-vault", github=GitHubAccessSpec(
        team_name="vault", repositories={"acme-vault": level},
    ))})
    [group] = export_audience_registry(cfg, entra_tenant_id=TENANT)["audiences"]["vault"]["entitled_groups"]
    assert group["rung"] == rung.value


def test_a_blanket_grant_must_exclude_the_audience_repository():
    policies = {
        "vault-access": AccessPolicy(name="vault-access", group="sg-vault", github=GitHubAccessSpec(
            team_name="vault", repositories={"acme-vault": PermissionLevel.PUSH},
        )),
        "engineering-access": AccessPolicy(name="engineering-access", group="sg-engineering", github=GitHubAccessSpec(
            team_name="engineering", all_repositories=PermissionLevel.PUSH, exclude_repositories=["Acme-Vault"],
        )),
    }
    # The github module matches exclusions by exact name, so a case variant excludes nothing.
    with pytest.raises(ValidationError, match="'engineering-access' grants all_repositories .* without excluding audience repository 'acme-vault'"):
        config(policies=policies)


def test_an_entitled_blanket_grant_is_overridden_by_its_explicit_grant():
    # The module skips all_repositories for a repository the team names explicitly.
    cfg = config(policies={"vault-access": AccessPolicy(name="vault-access", group="sg-vault", github=GitHubAccessSpec(
        team_name="vault", all_repositories=PermissionLevel.PULL, repositories={"acme-vault": PermissionLevel.ADMIN},
    ))})
    [group] = export_audience_registry(cfg, entra_tenant_id=TENANT)["audiences"]["vault"]["entitled_groups"]
    assert group["rung"] == "admin"


def _grant(**spec):
    return AccessPolicy(name="vault-access", github=GitHubAccessSpec(
        team_name="vault", repositories={"acme-vault": spec.pop("level", PermissionLevel.PUSH)},
        external_members=spec.pop("external_members", []),
    ), **spec)


@pytest.mark.parametrize("policy,groups,message", [
    (_grant(), None, "but names no group"),
    (_grant(group="sg-vault", external_members=["partner-acme"]), None, "to external GitHub members"),
    (_grant(group="team"), {"team": M365Group(name="team", owners=[ref("alice")])}, "which is not a security group"),
    (_grant(group="sg-vault", level=PermissionLevel.READ), None, "at 'read', which is not a GitHub repository permission"),
    (_grant(group="sg-vault"), {"sg-vault": SecurityGroup(name="sg-vault", members=[ref("alice")])},
     "which has no enabled human owner"),
])
def test_every_github_path_to_the_repository_runs_through_an_entitled_security_group(policy, groups, message):
    with pytest.raises(ValidationError, match=message):
        config(policies={"vault-access": policy}, groups=groups)


def test_an_org_owner_outside_the_entitled_groups_is_refused():
    # Org owners read every repository, so one outside the groups widens the audience on GitHub.
    users = {"alice": user("alice", "admin"), "bob": user("bob", "admin"), "carol": user("carol")}
    with pytest.raises(ValidationError, match="org owner 'bob' reads audience repository 'acme-vault'"):
        config(users=users)


def test_an_org_owner_entitled_through_a_nested_group_passes():
    users = {"alice": user("alice", "admin"), "bob": user("bob", "admin"), "carol": user("carol")}
    groups = {
        "sg-vault": SecurityGroup(name="sg-vault", members=[ref("alice"), ref("carol"), ref("sg-leads", PrincipalType.GROUP)],
                                  owners=[ref("alice")]),
        "sg-leads": SecurityGroup(name="sg-leads", members=[ref("bob")], owners=[ref("alice")]),
        "sg-engineering": SecurityGroup(name="sg-engineering", members=[ref("alice"), ref("bob"), ref("carol")],
                                        owners=[ref("alice")]),
    }
    assert config(users=users, groups=groups).audience_grants("vault")


@pytest.mark.parametrize("audiences,org,message", [
    ({"vault": vault_audience(), "zulu": vault_audience(name="zulu", repository="acme-zulu")}, True,
     "reuses compartment 'VAULT' of audience 'vault'"),
    ({"vault": vault_audience(), "zulu": vault_audience(name="zulu", compartment="ZULU", repository="ACME-VAULT")}, True,
     "reuses repository 'acme-vault' of audience 'vault'"),
    ({"vault": vault_audience(repository_id=7), "zulu": vault_audience(name="zulu", compartment="ZULU",
                                                                       repository="acme-zulu", repository_id=7)}, True,
     "reuses repository_id '7'"),
    ({"vaults": vault_audience()}, True, "Audience key 'vaults' does not match its name 'vault'"),
    ({"vault": vault_audience(repository="acme-archive")}, True, "is entitled to no group"),
    ({"vault": vault_audience()}, False, "github_org_settings is not"),
])
def test_audiences_are_distinct_granted_and_in_a_declared_org(audiences, org, message):
    with pytest.raises(ValidationError, match=message):
        config(audiences=audiences, org=org)


def test_export_binds_object_ids_only_from_a_complete_mapping():
    cfg = config()
    bound = export_audience_registry(cfg, entra_tenant_id=TENANT, group_ids={"sg-vault": GROUP})
    assert bound["audiences"]["vault"]["entitled_groups"][0]["object_id"] == GROUP
    with pytest.raises(KeyError):
        export_audience_registry(cfg, entra_tenant_id=TENANT, group_ids={})
    with pytest.raises(ValueError):
        export_audience_registry(cfg, entra_tenant_id="")


def test_no_audience_exports_an_empty_registry_and_validates_nothing():
    cfg = config(audiences={}, org=False)
    assert export_audience_registry(cfg, entra_tenant_id=TENANT) == {
        "version": 1, "entra_tenant_id": TENANT, "github_org": None, "audiences": {},
    }
