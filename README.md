# iamkit

IAM-as-code building blocks: define users, groups, and access policies once in a
Pydantic DSL; export them to Terraform tfvars consumed by reusable modules
(Entra ID, GitHub org) or push them through API executors (Linear).

Sibling of [brickkit](https://github.com/CauchyIO/brickkit) (Databricks governance).

```
your config package        ─→ IAMConfig (validated)
(see examples/acme)                │
                    ┌──────────────┼──────────────┐
                    ▼              ▼              ▼
           entra.auto.tfvars  github.auto.tfvars  Graph API payloads
                    ▼              ▼
     terraform/modules/entra  terraform/modules/github
                    ▼              ▼
                Entra ID        GitHub Org
```

## Install

```bash
pip install "iamkit @ git+https://github.com/CauchyIO/iamkit.git@v0.1.1"
# or: uv add "iamkit @ git+https://github.com/CauchyIO/iamkit.git@v0.1.1"
```

## Quick start

Define your tenant (full example in [`examples/acme/`](examples/acme/)):

```python
from iamkit.models.base import MemberReference
from iamkit.models.config import IAMConfig
from iamkit.models.groups import SecurityGroup
from iamkit.models.principals import GitHubUserConfig, PlatformConfig, User

alice = User(
    name="alice",
    display_name="Alice Anvil",
    email="alice@acme.example",
    usage_location="NL",
    platform_config=PlatformConfig(github=GitHubUserConfig(handle="alice-acme")),
)

engineers = SecurityGroup(
    name="sg-engineering",
    members=[MemberReference(name="alice")],
    owners=[MemberReference(name="alice")],
)

config = IAMConfig(users={"alice": alice}, groups={"sg-engineering": engineers})
```

Export it:

```python
from iamkit.export.terraform import TerraformExporter

exporter = TerraformExporter(config, github_org_default="acme-corp")
exporter.write_entra_tfvars("terraform/entra/entra.auto.tfvars.json")
exporter.write_github_tfvars("terraform/github/github.auto.tfvars.json")
```

Apply it — your root module consumes the reusable modules:

```hcl
module "iam" {
  source = "github.com/CauchyIO/iamkit//terraform/modules/entra?ref=v0.1.1"

  iam_users_existing   = var.iam_users_existing
  iam_users_managed    = var.iam_users_managed
  iam_security_groups  = var.iam_security_groups
  iam_license_groups   = var.iam_license_groups
  iam_m365_groups      = var.iam_m365_groups
  iam_role_assignments = var.iam_role_assignments
}
```

Tenant-specific resources (branch protections, app registrations, one-off group
memberships) live alongside the module call in your root module; the module
exposes `user_object_ids` / `*_group_object_ids` / `team_node_ids` outputs to
wire them up.

Aliases are the exception to the Terraform path. `User.aliases` declares
secondary SMTP addresses; they reconcile through
`iamkit.executors.exchange.MailboxAliasExecutor`, which diffs desired against
current and hands the changes to `iamkit.clients.exchange.ExchangeOnlineClient`
— that client, not the executor, drives the ExchangeOnlineManagement
PowerShell module (`pwsh` required) under app-only certificate auth. Grant
that app a **custom Exchange role group with a write scope** rather than the
tenant-wide Exchange Administrator directory role. Exchange RBAC for
Applications covers data-plane roles only — its application roles are Graph and
EWS permissions (`Mail.Read`, `Calendars.ReadWrite`, `EWS.AccessAsApp` and the
like), over the Graph and EWS protocols — so it cannot scope a management
cmdlet such as `Set-Mailbox`. A custom role group carrying a write scope is
the documented mechanism for narrowing what the automation can touch.

That role group and its neighbours are themselves declared state:
`iamkit.rbac.exchange.ExchangeRbacPosture` describes the service principal
pointer, management scope, stripped role with pinned parameters, and role
group, and `ExchangeRbacReconciler` offers `plan`/`apply` over them. Exchange
RBAC has no Terraform provider or Graph surface, so the reconciler runs its
generated scripts in an **interactive admin session** (browser sign-in) — by
design, never CI: the automation app cannot mint its own permissions, and no
standing org-admin credential should exist for a bootstrap that happens once.
`plan` doubles as the drift check and prints what the tenant actually granted.

## Applications and the access explorer

Platforms with a Terraform provider get tfvars; your own applications get
declared entry instead. An `Application` names its roles, scopes,
workspaces and compartments, and `AccessPolicy.applications` binds a group to
one of them through `AppAccessSpec`. The binding group must be a security
group with an enabled human owner, may only ask for what the application
declares, and must name the workspaces it opens. Compartments
(`available_compartments`, uppercase identifiers such as `VAULT`) are restricted
areas inside a workspace: a binding that names any must name exactly one
workspace.

```python
from iamkit.models import AccessPolicy, AppAccessSpec, Application

portal = Application(name="portal", display_name="Portal", workspaces=["acme", "acme-labs"])
policy = AccessPolicy(
    name="engineering-access",
    group="sg-engineering",
    applications=[AppAccessSpec(application="portal", role="member", workspaces=["acme"])],
)
config = IAMConfig(
    users={"alice": alice},
    groups={"sg-engineering": engineers},
    applications={"portal": portal},
    access_policies={"engineering-access": policy},
)
```

`iamkit.export.export_application_grants(config)` compiles the bindings into
one deterministic document per group (resolved name, members, owners, grants)
for an application's own grant store; it is never Terraform input. Compartments
ride on each grant beside its scopes and add no membership list: a consumer
enforcing one resolves the group's membership from the directory.

A compartmented audience binds an uppercase compartment identifier to a single
GitHub repository so that GitHub team grants and downstream services derive
entitlement from one declaration. An `AudienceSpec` names the compartment and
repository; entitled groups are whichever policies grant that repository
explicitly, at the rung their GitHub permission confers (pull → read, triage,
push → write, maintain, admin). `IAMConfig` refuses every wider path onto the
repository: a blanket `all_repositories` grant that does not exclude it, a
group-less grant, external members, or an org owner outside the entitled
groups. See [docs/audiences.md](docs/audiences.md).

```python
from iamkit.models import AudienceSpec, GitHubAccessSpec, PermissionLevel

vault_access = AccessPolicy(
    name="vault-access",
    group="sg-vault",
    github=GitHubAccessSpec(team_name="vault", repositories={"acme-vault": PermissionLevel.PUSH}),
)
vault = AudienceSpec(name="vault", compartment="VAULT", repository="acme-vault", allowed_ref="main")
```

`iamkit.export.export_audience_registry(config, entra_tenant_id=...)` compiles
the audiences into one deterministic document (compartment, repository
coordinates, entitled groups and rungs, no person rosters) for downstream
consumers; it is never Terraform input.

`iamkit.export.generate_visualizer_html(config, title=...)` renders the whole
config as one self-contained HTML explorer: principals and groups (plane 1),
access policies carried onto GitHub, Linear, Entra, Azure RBAC, SharePoint and
your applications and workspaces (plane 2), with an environment toggle,
search, kind filters, a details panel and an effective-access table. A
hash-pinned Content-Security-Policy blocks every network request and the
script touches no storage, so the file opens offline and inside an iframe
sandboxed with `allow-scripts` only. `uv run python -m examples.acme.visualize`
writes the ACME showcase to [`visualization/iam_explorer.html`](visualization/iam_explorer.html).

## Principles and conventions

[`principles/`](principles/index.md) is the governance baseline: eight
principles (group-held access, lifecycle as code, tiered administration, CA
baseline, guest expiry, non-human identities, readable names, one namespace),
each mapping to its enforcement points in the model validators, convention
rules, and Terraform guards. For a new org, walk the catalog adopt/adapt/reject,
then express the outcome as a convention YAML.

Encode the settled naming and ownership rules in YAML
([`examples/acme/acme_iam.yaml`](examples/acme/acme_iam.yaml) is a complete
starting point) and validate every resource:

```python
from iamkit.convention.loader import load_convention

convention = load_convention("examples/acme/acme_iam.yaml")
for key, group in config.groups.items():
    for error in convention.get_validation_errors(group, include_advisory=True):
        print(f"[{key}] {error}")
```

## Development

```bash
uv sync
uv run pytest
```

`uv sync` automatically enables the repo's leak-guard git hooks
(`core.hooksPath = .githooks`), which block commits and pushes containing
tenant references before they leave your machine; the test suite refuses to
run if the hooks are disabled. The hooks read their pattern list from
`~/.config/iamkit/leak-patterns.txt` (override with `IAMKIT_LEAK_PATTERNS`),
one extended regex per line — the list itself is never committed and is
distributed to maintainers out of band. Without it the hooks warn and pass,
so outside contributors can commit normally; the leak-guard CI workflow,
which also runs on fork PRs, is the enforcing backstop.

## License

MIT © Cauchy
