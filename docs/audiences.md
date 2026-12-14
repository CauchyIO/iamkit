# Compartmented audiences

An audience binds an uppercase compartment identifier to a single GitHub
repository so that GitHub team grants and downstream authorization consumers
derive entitlement from one declaration. Declare an audience with `AudienceSpec`
in `IAMConfig.audiences`, keyed by its name:

```python
AudienceSpec(
    name="vault",              # slug the audience is addressed by
    compartment="VAULT",       # compartment identifier, ^[A-Z][A-Z0-9-]{1,31}$
    repository="acme-vault",   # canonical GitHub name, in the org of github_org_settings
    repository_id=None,        # GitHub's immutable numeric id, once the repository exists
    allowed_ref="main",        # branch scoped to this compartment
    docs_prefix="",            # relative directory ending in '/', or '' for the whole repository
)
```

`AudienceSpec` names no group directly. Its entitled groups are the access
policies whose `GitHubAccessSpec.repositories` explicitly grants its repository,
each at the rung conferred by its GitHub permission:

| GitHub permission | Rung |
|---|---|
| `pull` | `read` |
| `triage` | `triage` |
| `push` (`write`) | `write` |
| `maintain` | `maintain` |
| `admin` | `admin` |

Because the GitHub team grant and the exported audience registry share one
source of truth, they cannot drift apart. Downstream services evaluate live
directory group membership at runtime and use the repository coordinates
(`name`, `id`, `allowed_ref`, `docs_prefix`) to scope repository-backed content.

## What IAMConfig refuses

An audience is only as narrow as the widest path onto its repository, so every
path must run through an entitled security group:

- a policy with `all_repositories` that neither excludes the repository nor
  grants it explicitly (exclusions match by exact name, matching the GitHub
  Terraform module);
- an explicit grant with no group, through a group that is not a security
  group, through a group with no enabled human owner, or with
  `external_members`;
- a grant at a level that is not a GitHub repository permission;
- an enabled GitHub org owner who is not a member of an entitled group, directly
  or through nested groups (org owners can read every repository in the org);
- an audience no policy grants, two audiences sharing a compartment, repository
  (case-insensitively) or repository id, and audiences declared without
  `github_org_settings`.

## Export

`iamkit.export.export_audience_registry(config, entra_tenant_id="<directory
UUID>", group_ids={"sg-vault": "<group object UUID>"})` returns a versioned,
deterministic document containing the GitHub org's login and id, and per
audience its compartment, repository coordinates, and entitled groups with
their rung, GitHub permission, and declaring policy. It names groups, never
individual members. Without `group_ids` every `object_id` is null and a
consumer must resolve the group by name or refuse; a partial mapping raises
`KeyError`.
