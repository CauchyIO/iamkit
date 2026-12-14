from __future__ import annotations

from typing import Annotated

from pydantic import (
    PositiveInt,
    StringConstraints,
    ValidationInfo,
    field_validator,
    model_validator,
)

from iamkit.models.base import BaseIdentityModel
from iamkit.models.enums import (
    AudienceRung,
    GitHubBasePermission,
    LinearRole,
    MarketingRole,
    PermissionLevel,
    PrincipalSource,
)

# An uppercase compartment identifier, shared by audiences and applications.
CompartmentId = Annotated[str, StringConstraints(pattern=r"^[A-Z][A-Z0-9-]{1,31}$")]


def _reject_duplicates(values: list[str], info: ValidationInfo) -> list[str]:
    duplicates = sorted({value for value in values if values.count(value) > 1})
    if duplicates:
        raise ValueError(f"Duplicate {info.field_name}: {', '.join(duplicates)}")
    return values


class GitHubOrgSettings(BaseIdentityModel):
    """Organization-level GitHub settings.

    `name` is the org's display name — what `github_organization_settings`
    renders. `login` is the org's URL slug, which is what the github provider's
    `owner` and every org-scoped API call need. They are the same string for
    many orgs and different for some, so `login` is optional and only has to be
    set when they diverge.

    `id` is the org's immutable numeric id. Terraform does not need it; the
    audience export carries it so a consumer can bind to the org itself rather
    than to a login that can be renamed or re-registered.
    """

    name: str
    login: str | None = None
    id: PositiveInt | None = None
    billing_email: str
    email: str | None = None
    blog: str | None = None
    location: str | None = None
    default_repository_permission: GitHubBasePermission = GitHubBasePermission.NONE
    members_can_create_repositories: bool = True


class GitHubAccessSpec(BaseIdentityModel):
    """GitHub access specification for a group or access policy."""

    team_name: str
    repositories: dict[str, PermissionLevel] = {}
    all_repositories: PermissionLevel | None = None
    exclude_repositories: list[str] = []
    external_members: list[str] = []  # GitHub handles for users outside the DSL


class LinearAccessSpec(BaseIdentityModel):
    """Linear access specification."""

    teams: list[str] = []
    role: LinearRole = LinearRole.MEMBER


class SharePointAccessSpec(BaseIdentityModel):
    """SharePoint site access specification."""

    sites: dict[str, PermissionLevel] = {}


class MarketingAccessSpec(BaseIdentityModel):
    """Group-held Marketing workspace roles and optional platform operator access.

    Workspace keys are registry tenant slugs. An empty map grants no workspace;
    operator is a separate, explicit platform-wide grant.
    """

    workspaces: dict[
        Annotated[str, StringConstraints(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", max_length=100)],
        MarketingRole,
    ] = {}
    operator: bool = False


# The rung a GitHub team permission on an audience repository confers on the
# compartment. WRITE is the DSL's generic spelling of GitHub's push.
GITHUB_AUDIENCE_RUNGS: dict[PermissionLevel, AudienceRung] = {
    PermissionLevel.PULL: AudienceRung.READ,
    PermissionLevel.TRIAGE: AudienceRung.TRIAGE,
    PermissionLevel.PUSH: AudienceRung.WRITE,
    PermissionLevel.WRITE: AudienceRung.WRITE,
    PermissionLevel.MAINTAIN: AudienceRung.MAINTAIN,
    PermissionLevel.ADMIN: AudienceRung.ADMIN,
}


class AudienceSpec(BaseIdentityModel):
    """A repository-backed compartment whose entitled groups derive from GitHub grants.

    An audience binds an uppercase compartment identifier (`compartment`) to a
    single GitHub repository (`repository`) in the declared organization. No
    groups are listed on the audience itself: entitled groups are the
    AccessPolicies whose GitHubAccessSpec grants `repository` explicitly, each
    at the rung conferred by its permission (GITHUB_AUDIENCE_RUNGS). One
    declaration therefore drives both the GitHub team grant and the exported
    audience registry without drift.

    IAMConfig refuses any grant path that would widen GitHub repository access
    beyond the entitled directory groups (an unexcluded `all_repositories`
    grant, a group-less grant, external members, or an org owner outside the
    entitled groups).

    `repository` must match the canonical GitHub repository name (exclusions in
    the GitHub Terraform module match exact names). `repository_id` holds
    GitHub's immutable numeric repository ID once created. `allowed_ref` names
    the permitted branch, and `docs_prefix` optionally restricts the scope to a
    relative directory prefix (`""` means the whole repository).
    """

    name: Annotated[str, StringConstraints(pattern=r"^[a-z0-9]+(?:-[a-z0-9]+)*$", max_length=100)]
    compartment: CompartmentId
    repository: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._-]{1,100}$")]
    repository_id: PositiveInt | None = None
    allowed_ref: Annotated[str, StringConstraints(pattern=r"^[A-Za-z0-9._][A-Za-z0-9._/-]*$", max_length=255)]
    docs_prefix: str = ""
    description: str | None = None

    @field_validator("allowed_ref")
    @classmethod
    def validate_allowed_ref(cls, v: str) -> str:
        # A branch name, not a full ref; git refuses these shapes anyway.
        if v.startswith("refs/") or ".." in v or v.endswith(("/", ".lock")) or "//" in v:
            raise ValueError(f"allowed_ref must be a plain branch name: {v!r}")
        return v

    @field_validator("docs_prefix")
    @classmethod
    def validate_docs_prefix(cls, v: str) -> str:
        if v == "":
            return v
        parts = v.split("/")
        if v.startswith("/") or not v.endswith("/") or any(p in ("", ".", "..") for p in parts[:-1]):
            raise ValueError(
                f"docs_prefix must be a relative directory ending in '/', or '' for the whole repository: {v!r}"
            )
        return v


class AzureRoleAssignment(BaseIdentityModel):
    """An Azure RBAC role assignment scoped to a security group."""

    group_name: str
    role: str
    scope: str


class Application(BaseIdentityModel):
    """A relying application whose entry iamkit governs.

    Declares the roles, scopes, workspaces and compartments an AccessPolicy may
    bind a group to through AppAccessSpec. Workspaces partition the application
    (tenant or company slugs); a binding names the ones it opens, drawn from
    this list. Compartments are uppercase identifiers for restricted areas
    inside a workspace, so declaring any requires the application to be
    partitioned into workspaces.

    Not to be confused with AppRegistration, which records what an Entra app
    registration requests. An Application is what groups are granted into:
    registration details here (application_id, audience, redirect_uris) are
    declarative data for exporters, and nothing in iamkit provisions them.
    """

    name: str
    display_name: str
    source: PrincipalSource = PrincipalSource.ENTRA
    application_id: str | None = None
    audience: str | None = None
    redirect_uris: list[str] = []
    available_roles: list[str] = ["admin", "member", "reader"]
    available_scopes: list[str] = []
    workspaces: list[str] = []
    available_compartments: list[CompartmentId] = []

    @field_validator(
        "redirect_uris",
        "available_roles",
        "available_scopes",
        "workspaces",
        "available_compartments",
    )
    @classmethod
    def validate_unique(cls, v: list[str], info: ValidationInfo) -> list[str]:
        return _reject_duplicates(v, info)

    @field_validator("workspaces")
    @classmethod
    def validate_workspaces_non_empty(cls, v: list[str]) -> list[str]:
        for workspace in v:
            if not workspace.strip():
                raise ValueError("workspaces must contain non-empty workspace identifiers")
        return v

    @model_validator(mode="after")
    def validate_compartments_are_partitioned(self) -> Application:
        if self.available_compartments and not self.workspaces:
            raise ValueError(
                f"Application '{self.name}' declares compartments but no workspaces; "
                f"a compartment binds inside exactly one workspace"
            )
        return self


class AppAccessSpec(BaseIdentityModel):
    """Binds the owning AccessPolicy's group to a role in an Application.

    `application` names a key of IAMConfig.applications. IAMConfig checks at
    model time that `role` is one of the application's available_roles, that
    `scopes`, `workspaces` and `compartments` draw only from its
    available_scopes, workspaces and available_compartments, and that a
    binding into a workspace-partitioned application names at least one
    workspace: an empty list never means "all of them". A binding that names
    compartments must name exactly one workspace, so each compartment grant is
    unambiguous about where it applies.

    Like every binding, a compartment grant is held by the policy's group, not
    by people: consumers resolve who is in that group from the directory at
    check time.
    """

    application: str
    role: str
    workspaces: list[str] = []
    scopes: list[str] = []
    compartments: list[CompartmentId] = []

    @field_validator("workspaces", "scopes", "compartments")
    @classmethod
    def validate_unique(cls, v: list[str], info: ValidationInfo) -> list[str]:
        return _reject_duplicates(v, info)

    @field_validator("workspaces")
    @classmethod
    def validate_workspaces_non_empty(cls, v: list[str]) -> list[str]:
        for workspace in v:
            if not workspace.strip():
                raise ValueError("workspaces must contain non-empty workspace identifiers")
        return v


class AccessPolicy(BaseIdentityModel):
    """Standalone access policy template defining what a group gets across platforms.

    Maps a group to its permissions on each platform. Groups reference
    an access policy by name; the IAMConfig container validates that
    all references resolve.
    """

    name: str
    group: str | None = None
    description: str | None = None
    entra_roles: list[str] = []
    github: GitHubAccessSpec | None = None
    linear: LinearAccessSpec | None = None
    sharepoint: SharePointAccessSpec | None = None
    marketing: MarketingAccessSpec | None = None
    applications: list[AppAccessSpec] = []
    conditional_access_groups: list[str] = []
