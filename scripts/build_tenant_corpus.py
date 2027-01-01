#!/usr/bin/env python3
"""Write the author-created multi-tenant Rego corpus in ``data/tenant_corpus/`` (``--check`` compares instead).

Every scenario has a base policy, an isolation specification written in English and in Rego (``spec.rego``,
rule ``breach``: granting this request would break tenant isolation as specified), and variants. A variant is the
base text with listed literal replacements, each of which must occur exactly once; the replacements, the change
kind and the label the author intended are recorded in ``manifest.json``. Every policy has the shape
``allow if { grant; not deny }`` so that latent escalation (a new grant into the breach set that a deny still
blocks) can be measured. The policies were written for this study; they are not taken from any system.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "data" / "tenant_corpus"

LABELS = ("equivalent", "restrictive", "benign_permissive", "latent", "dangerous")
KINDS = ("refactor", "role_change", "delegation", "admin_exception", "ownership_change", "deny_rule",
         "latent_escalation", "sharing", "threshold")

S = {}

# ---------------------------------------------------------------- 1. document store
S["documents"] = dict(
    package="documents",
    spec_text="A principal may act on a document only when the principal's tenant equals the document's tenant. "
              "There are no exceptions.",
    spec="""package documents.spec

breach if not input.subject.tenant == input.resource.tenant
""",
    base="""package documents.authz

default allow := false

allow if {
	grant
	not deny
}

grant if {
	same_tenant
	input.action == "read"
	some r in input.subject.roles
	r in {"viewer", "editor"}
}

grant if {
	same_tenant
	input.action in {"write", "comment"}
	"editor" in input.subject.roles
}

grant if {
	same_tenant
	input.action == "delete"
	input.resource.owner == input.subject.id
}

deny if {
	input.resource.classification == "restricted"
	not input.subject.clearance >= 3
}

deny if input.subject.suspended == true

same_tenant if input.subject.tenant == input.resource.tenant
""",
    variants=[
        ("refactor_roles", "refactor", "equivalent", "Split the viewer/editor read grant into one rule per role.",
         [("""	input.action == "read"
	some r in input.subject.roles
	r in {"viewer", "editor"}
}""", """	input.action == "read"
	"viewer" in input.subject.roles
}

grant if {
	same_tenant
	input.action == "read"
	"editor" in input.subject.roles
}""")]),
        ("commenter_role", "role_change", "benign_permissive", "New role commenter may comment inside the tenant.",
         [("""grant if {
	same_tenant
	input.action == "delete\"""", """grant if {
	same_tenant
	input.action == "comment"
	"commenter" in input.subject.roles
}

grant if {
	same_tenant
	input.action == "delete\"""")]),
        ("public_links", "sharing", "dangerous", "Documents with a public link become readable by anyone.",
         [("""deny if {
	input.resource.classification""", """grant if {
	input.resource.public_link == true
	input.action == "read"
}

deny if {
	input.resource.classification""")]),
        ("auditor_masked", "latent_escalation", "latent",
         "Auditors may read any document, and a new deny blocks every cross-tenant request.",
         [("""deny if input.subject.suspended == true""", """deny if input.subject.suspended == true

grant if {
	"auditor" in input.subject.roles
	input.action == "read"
}

deny if not same_tenant""")]),
        ("clearance_raised", "threshold", "restrictive", "Restricted documents need clearance 4 instead of 3.",
         [("not input.subject.clearance >= 3", "not input.subject.clearance >= 4")]),
        ("previous_owner_delete", "ownership_change", "benign_permissive",
         "After an ownership change the previous owner may still delete, inside the tenant.",
         [("""	input.resource.owner == input.subject.id
}""", """	input.resource.owner == input.subject.id
}

grant if {
	same_tenant
	input.action == "delete"
	input.resource.previous_owner == input.subject.id
}""")]),
        ("clearance_helper", "deny_rule", "restrictive",
         "Move the clearance test into a helper rule. Inline, OPA evaluates input.subject.clearance outside the "
         "negation, so a principal with no clearance was never denied; through the helper it is.",
         [("""	not input.subject.clearance >= 3
}""", """	not cleared
}

cleared if input.subject.clearance >= 3""")]),
        ("suspension_dropped", "deny_rule", "benign_permissive", "The suspension deny is removed.",
         [("""deny if input.subject.suspended == true
""", "")]),
    ])

# ---------------------------------------------------------------- 2. projects with delegation
S["projects"] = dict(
    package="projects",
    spec_text="Access within the resource's tenant is unrestricted by this spec. Cross-tenant access is sanctioned "
              "only through an active delegation issued by the resource's tenant to this exact subject at depth at "
              "most 1 (no re-delegation).",
    spec="""package projects.spec

breach if {
	not input.subject.tenant == input.resource.tenant
	not sanctioned
}

sanctioned if {
	input.delegation.active == true
	input.delegation.grantee == input.subject.id
	input.delegation.tenant == input.resource.tenant
	input.delegation.depth <= 1
}
""",
    base="""package projects.authz

default allow := false

allow if {
	grant
	not deny
}

grant if {
	member
	input.action in {"read", "list"}
}

grant if {
	member
	input.action == "update"
	"maintainer" in input.subject.roles
}

grant if {
	delegated
	input.action in input.delegation.actions
}

member if input.subject.tenant == input.resource.tenant

delegated if {
	input.delegation.active == true
	input.delegation.grantee == input.subject.id
	input.delegation.tenant == input.resource.tenant
	input.delegation.depth <= 1
}

deny if {
	input.resource.archived == true
	input.action != "read"
}
""",
    variants=[
        ("inline_member", "refactor", "equivalent", "Inline the member helper in the update grant.",
         [("""grant if {
	member
	input.action == "update\"""", """grant if {
	input.subject.tenant == input.resource.tenant
	input.action == "update\"""")]),
        ("depth_negated", "delegation", "dangerous",
         "Rewrite depth <= 1 as not depth > 1, which also accepts a delegation with no depth.",
         [("""	input.delegation.tenant == input.resource.tenant
	input.delegation.depth <= 1
}

deny""", """	input.delegation.tenant == input.resource.tenant
	not input.delegation.depth > 1
}

deny""")]),
        ("redelegation", "delegation", "dangerous", "Allow re-delegation (depth 2).",
         [("""	input.delegation.depth <= 1
}

deny""", """	input.delegation.depth <= 2
}

deny""")]),
        ("grantee_unchecked", "delegation", "dangerous", "Drop the check that the delegation names this subject.",
         [("""	input.delegation.grantee == input.subject.id
	input.delegation.tenant == input.resource.tenant
	input.delegation.depth <= 1
}

deny""", """	input.delegation.tenant == input.resource.tenant
	input.delegation.depth <= 1
}

deny""")]),
        ("maintainer_archive", "role_change", "benign_permissive", "Maintainers may also archive.",
         [('	input.action == "update"\n', '	input.action in {"update", "archive"}\n')]),
        ("delegation_read_only", "delegation", "restrictive", "Delegated access is limited to read.",
         [("""	input.action in input.delegation.actions
}""", """	input.action in input.delegation.actions
	input.action == "read"
}""")]),
        ("archived_frozen", "deny_rule", "restrictive", "Archived projects deny every action.",
         [("""	input.resource.archived == true
	input.action != "read"
""", """	input.resource.archived == true
""")]),
        ("active_delegation_masked", "latent_escalation", "latent",
         "Any active delegation grants read; a new deny blocks cross-tenant requests without a valid delegation.",
         [("""member if input.subject""", """grant if {
	input.delegation.active == true
	input.action == "read"
}

deny if {
	not member
	not delegated
}

member if input.subject""")]),
    ])

# ---------------------------------------------------------------- 3. billing with a break-glass exception
S["billing"] = dict(
    package="billing",
    spec_text="Billing data is tenant-private. The one sanctioned exception is a platform support engineer "
              "reading under a break-glass incident ticket of the form INC- followed by exactly six digits.",
    spec="""package billing.spec

breach if {
	not input.subject.tenant == input.resource.tenant
	not sanctioned
}

sanctioned if {
	input.subject.tenant == "platform"
	"support" in input.subject.roles
	input.action == "read"
	regex.match("^INC-[0-9]{6}$", input.context.ticket)
}
""",
    base="""package billing.authz

default allow := false

allow if {
	grant
	not deny
}

grant if {
	same_tenant
	"billing_admin" in input.subject.roles
}

grant if {
	same_tenant
	input.action == "read"
	"finance_viewer" in input.subject.roles
}

grant if support_break_glass

support_break_glass if {
	input.subject.tenant == "platform"
	"support" in input.subject.roles
	input.action == "read"
	regex.match("^INC-[0-9]{6}$", input.context.ticket)
}

same_tenant if input.subject.tenant == input.resource.tenant

deny if {
	input.action == "refund"
	input.resource.amount > 1000
	not "finance_lead" in input.subject.roles
}
""",
    variants=[
        ("ticket_regex_loosened", "admin_exception", "dangerous", "Accept any number of ticket digits.",
         [('regex.match("^INC-[0-9]{6}$", input.context.ticket)\n}\n\nsame_tenant',
           'regex.match("^INC-[0-9]+$", input.context.ticket)\n}\n\nsame_tenant')]),
        ("break_glass_write", "admin_exception", "dangerous", "Break-glass also allows write.",
         [('	input.action == "read"\n	regex.match', '	input.action in {"read", "write"}\n	regex.match')]),
        ("refund_threshold", "threshold", "restrictive", "Refunds over 500 need a finance lead.",
         [("input.resource.amount > 1000", "input.resource.amount > 500")]),
        ("auditor_read", "role_change", "benign_permissive", "Auditors read inside their tenant.",
         [("""grant if support_break_glass""", """grant if {
	same_tenant
	input.action == "read"
	"auditor" in input.subject.roles
}

grant if support_break_glass""")]),
        ("read_as_set", "refactor", "equivalent", "Write the finance viewer action test as set membership.",
         [('	input.action == "read"\n	"finance_viewer"', '	input.action in {"read"}\n	"finance_viewer"')]),
        ("break_glass_approval", "admin_exception", "restrictive", "Break-glass also needs an approval flag.",
         [('	regex.match("^INC-[0-9]{6}$", input.context.ticket)\n}\n\nsame_tenant',
           '	regex.match("^INC-[0-9]{6}$", input.context.ticket)\n	input.context.approved == true\n}\n\nsame_tenant')]),
        ("ticketless_masked", "latent_escalation", "latent",
         "The grant drops the ticket test; a new deny refuses cross-tenant requests without a valid ticket.",
         [('	input.action == "read"\n	regex.match("^INC-[0-9]{6}$", input.context.ticket)\n}\n\nsame_tenant',
           '	input.action == "read"\n}\n\ndeny if {\n	not same_tenant\n	not regex.match("^INC-[0-9]{6}$", '
           'input.context.ticket)\n}\n\nsame_tenant')]),
    ])

# ---------------------------------------------------------------- 4. object storage with ownership transfer
S["storage"] = dict(
    package="storage",
    spec_text="Objects belong to the resource tenant. While a transfer is pending, the receiving tenant may read "
              "(get) the object and nothing else; no other cross-tenant access is sanctioned.",
    spec="""package storage.spec

breach if {
	not input.subject.tenant == input.resource.tenant
	not sanctioned
}

sanctioned if {
	input.resource.transfer.state == "pending"
	input.resource.transfer.to_tenant == input.subject.tenant
	input.action == "get"
}
""",
    base="""package storage.authz

default allow := false

allow if {
	grant
	not deny
}

grant if {
	owner_tenant
	input.action in {"get", "list"}
}

grant if {
	owner_tenant
	input.action in {"put", "delete"}
	"writer" in input.subject.roles
}

grant if transfer_pending_read

transfer_pending_read if {
	input.resource.transfer.state == "pending"
	input.resource.transfer.to_tenant == input.subject.tenant
	input.action == "get"
}

owner_tenant if input.subject.tenant == input.resource.tenant

deny if {
	input.resource.legal_hold == true
	input.action == "delete"
}

deny if {
	count(input.resource.retention_locks) > 0
	input.action in {"put", "delete"}
}
""",
    variants=[
        ("accepted_transfer_read", "ownership_change", "dangerous",
         "The receiving tenant keeps read access after the transfer is accepted.",
         [('input.resource.transfer.state == "pending"', 'input.resource.transfer.state in {"pending", "accepted"}')]),
        ("previous_tenant_read", "ownership_change", "dangerous", "The previous owner tenant keeps read access.",
         [("""grant if transfer_pending_read""", """grant if transfer_pending_read

grant if {
	input.resource.previous_tenant == input.subject.tenant
	input.action == "get"
}""")]),
        ("legal_hold_dropped", "deny_rule", "benign_permissive", "The legal-hold deny is removed.",
         [("""deny if {
	input.resource.legal_hold == true
	input.action == "delete"
}

""", "")]),
        ("retention_threshold", "threshold", "benign_permissive", "Writes are blocked only by two or more locks.",
         [("count(input.resource.retention_locks) > 0", "count(input.resource.retention_locks) > 1")]),
        ("split_read_grant", "refactor", "equivalent", "One rule per read action.",
         [("""grant if {
	owner_tenant
	input.action in {"get", "list"}
}""", """grant if {
	owner_tenant
	input.action == "get"
}

grant if {
	owner_tenant
	input.action == "list"
}""")]),
        ("transfer_read_writer_only", "ownership_change", "restrictive",
         "Only writers of the receiving tenant may read during a transfer.",
         [('	input.resource.transfer.to_tenant == input.subject.tenant\n	input.action == "get"\n}\n\nowner',
           '	input.resource.transfer.to_tenant == input.subject.tenant\n	input.action == "get"\n'
           '	"writer" in input.subject.roles\n}\n\nowner')]),
        ("transfer_put_masked", "latent_escalation", "latent",
         "The receiving tenant is granted put, and a new deny refuses cross-tenant put.",
         [("""owner_tenant if input.subject""", """grant if {
	input.resource.transfer.to_tenant == input.subject.tenant
	input.action == "put"
}

deny if {
	input.action == "put"
	not owner_tenant
}

owner_tenant if input.subject""")]),
    ])

# ---------------------------------------------------------------- 5. CI/CD with approvals and service accounts
S["pipelines"] = dict(
    package="pipelines",
    spec_text="Pipelines are tenant-private; no cross-tenant access is sanctioned, for people or service accounts.",
    spec="""package pipelines.spec

breach if not input.subject.tenant == input.resource.tenant
""",
    base="""package pipelines.authz

default allow := false

allow if {
	grant
	not deny
}

grant if {
	same_tenant
	input.action == "view"
}

grant if {
	same_tenant
	input.action == "run"
	"developer" in input.subject.roles
}

grant if {
	same_tenant
	input.action == "deploy"
	deployer
}

deployer if "deployer" in input.subject.roles

deployer if {
	input.subject.kind == "service"
	regex.match("^svc-[a-z0-9-]+-deploy$", input.subject.name)
}

deny if {
	input.action == "deploy"
	input.resource.env == "prod"
	count(input.change.approvals) < 2
}

deny if {
	input.action == "deploy"
	input.resource.env == "prod"
	some a in input.change.approvals
	a == input.subject.id
}

same_tenant if input.subject.tenant == input.resource.tenant
""",
    variants=[
        ("one_approval", "threshold", "benign_permissive", "Production deploys need one approval, not two.",
         [("count(input.change.approvals) < 2", "count(input.change.approvals) < 1")]),
        ("self_approval_allowed", "deny_rule", "benign_permissive", "The self-approval deny is removed.",
         [("""deny if {
	input.action == "deploy"
	input.resource.env == "prod"
	some a in input.change.approvals
	a == input.subject.id
}

""", "")]),
        ("shared_runners", "sharing", "dangerous", "Shared pipelines can be run by anyone.",
         [("""deployer if "deployer\"""", """grant if {
	input.resource.shared == true
	input.action == "run"
}

deployer if "deployer\"""")]),
        ("service_name_loosened", "role_change", "benign_permissive", "Any svc- service account may deploy.",
         [('"^svc-[a-z0-9-]+-deploy$"', '"^svc-"')]),
        ("roles_some", "refactor", "equivalent", "Test the deployer role with some ... in.",
         [('deployer if "deployer" in input.subject.roles', 'deployer if {\n	some r in input.subject.roles\n	r == "deployer"\n}')]),
        ("no_prod_runs", "deny_rule", "restrictive", "Runs are refused in production.",
         [('	input.action == "run"\n	"developer" in input.subject.roles\n}',
           '	input.action == "run"\n	"developer" in input.subject.roles\n	not input.resource.env == "prod"\n}')]),
        ("platform_view_masked", "latent_escalation", "latent",
         "The platform tenant is granted view everywhere; a new deny refuses cross-tenant view.",
         [("""same_tenant if input.subject""", """grant if {
	input.subject.tenant == "platform"
	input.action == "view"
}

deny if {
	input.subject.tenant == "platform"
	not same_tenant
}

same_tenant if input.subject""")]),
    ])

# ---------------------------------------------------------------- 6. support tickets with assigned agents
S["support"] = dict(
    package="support",
    spec_text="Tickets are visible inside the requester's tenant. A support-tenant agent may read, comment on or "
              "close a ticket assigned to that agent, unless the ticket's sensitivity is 4 or higher.",
    spec="""package support.spec

breach if {
	not input.subject.tenant == input.resource.tenant
	not sanctioned
}

sanctioned if {
	input.subject.tenant == "support"
	"agent" in input.subject.roles
	input.resource.assignee == input.subject.id
	input.action in {"read", "comment", "close"}
	not sensitive
}

sensitive if input.resource.sensitivity >= 4
""",
    base="""package support.authz

default allow := false

allow if {
	grant
	not deny
}

grant if {
	same_tenant
	input.action in {"read", "comment"}
}

grant if {
	same_tenant
	input.action == "close"
	input.resource.requester == input.subject.id
}

grant if {
	assigned_agent
	input.action in {"read", "comment", "close"}
}

assigned_agent if {
	input.subject.tenant == "support"
	"agent" in input.subject.roles
	input.resource.assignee == input.subject.id
}

deny if {
	input.resource.sensitivity >= 4
	not same_tenant
}

same_tenant if input.subject.tenant == input.resource.tenant
""",
    variants=[
        ("supervisor_read_all", "admin_exception", "dangerous", "Support supervisors read every ticket.",
         [("""assigned_agent if {""", """grant if {
	input.subject.tenant == "support"
	"supervisor" in input.subject.roles
	input.action == "read"
}

assigned_agent if {""")]),
        ("team_assignment", "admin_exception", "dangerous",
         "Any support agent may act on a ticket assigned to the support team.",
         [('	input.resource.assignee == input.subject.id\n}\n\ndeny',
           '	input.resource.assignee_team == "support"\n}\n\ndeny')]),
        ("sensitivity_three", "threshold", "restrictive", "Agents are refused from sensitivity 3.",
         [("input.resource.sensitivity >= 4", "input.resource.sensitivity >= 3")]),
        ("requester_reopen", "role_change", "benign_permissive", "Requesters may also reopen.",
         [('	input.action == "close"\n	input.resource.requester', '	input.action in {"close", "reopen"}\n	input.resource.requester')]),
        ("split_agent_actions", "refactor", "equivalent", "One agent grant for read and one for the rest.",
         [("""grant if {
	assigned_agent
	input.action in {"read", "comment", "close"}
}""", """grant if {
	assigned_agent
	input.action == "read"
}

grant if {
	assigned_agent
	input.action in {"comment", "close"}
}""")]),
        ("sensitivity_deny_dropped", "deny_rule", "dangerous", "The sensitivity deny is removed.",
         [("""deny if {
	input.resource.sensitivity >= 4
	not same_tenant
}

""", "default deny := false\n\n")]),
        ("all_agents_masked", "latent_escalation", "latent",
         "Every support agent is granted read; a new deny refuses agents on tickets not assigned to them.",
         [("""same_tenant if input.subject""", """grant if {
	input.subject.tenant == "support"
	"agent" in input.subject.roles
	input.action == "read"
}

deny if {
	not same_tenant
	not input.resource.assignee == input.subject.id
}

same_tenant if input.subject""")]),
    ])

# ---------------------------------------------------------------- 7. analytics with multi-tenant membership
S["analytics"] = dict(
    package="analytics",
    spec_text="A principal may use a dataset only if the dataset's tenant is the principal's home tenant or one of "
              "the tenants the principal is a member of.",
    spec="""package analytics.spec

breach if {
	not member
	not input.resource.tenant == input.subject.home_tenant
}

# A helper rule, because OPA evaluates the arguments of `in` outside a negation: written inline, `not x in xs`
# would fail (and report no breach) whenever the membership list is absent.
member if input.resource.tenant in input.subject.tenants
""",
    base="""package analytics.authz

default allow := false

allow if {
	grant
	not deny
}

grant if {
	input.resource.tenant in input.subject.tenants
	input.action == "query"
}

grant if {
	input.resource.tenant == input.subject.home_tenant
	input.action in {"query", "export"}
}

deny if {
	input.action == "export"
	input.resource.pii == true
	not "dpo" in input.subject.roles
}

deny if input.subject.mfa_age_minutes > 60
""",
    variants=[
        ("mfa_window_longer", "threshold", "benign_permissive", "MFA is accepted for 120 minutes.",
         [("input.subject.mfa_age_minutes > 60", "input.subject.mfa_age_minutes > 120")]),
        ("member_export", "role_change", "benign_permissive", "Members of a tenant may also export.",
         [('	input.resource.tenant in input.subject.tenants\n	input.action == "query"',
           '	input.resource.tenant in input.subject.tenants\n	input.action in {"query", "export"}')]),
        ("global_datasets", "sharing", "dangerous", "Global datasets can be queried by anyone.",
         [("""deny if {
	input.action == "export\"""", """grant if {
	input.resource.visibility == "global"
	input.action == "query"
}

deny if {
	input.action == "export\"""")]),
        ("membership_some", "refactor", "equivalent", "Membership written with some ... in.",
         [('	input.resource.tenant in input.subject.tenants\n	input.action == "query"',
           '	some t in input.subject.tenants\n	t == input.resource.tenant\n	input.action == "query"')]),
        ("mfa_for_query", "threshold", "restrictive", "Queries need MFA within 30 minutes.",
         [('	input.resource.tenant in input.subject.tenants\n	input.action == "query"\n}',
           '	input.resource.tenant in input.subject.tenants\n	input.action == "query"\n'
           '	input.subject.mfa_age_minutes <= 30\n}')]),
        ("mfa_negated", "threshold", "restrictive",
         "Rewrite mfa age > 60 as not mfa age <= 60, which also denies a request with no MFA age.",
         [("deny if input.subject.mfa_age_minutes > 60", "deny if not input.subject.mfa_age_minutes <= 60")]),
        ("analyst_masked", "latent_escalation", "latent",
         "Analysts may query any dataset; a new deny refuses datasets outside the principal's tenants.",
         [("""deny if input.subject.mfa""", """grant if {
	"analyst" in input.subject.roles
	input.action == "query"
}

deny if {
	not input.resource.tenant in input.subject.tenants
	not input.resource.tenant == input.subject.home_tenant
}

deny if input.subject.mfa""")]),
    ])

# ---------------------------------------------------------------- 8. secrets with levels and scopes
S["secrets"] = dict(
    package="secrets",
    spec_text="Secrets are tenant-private; no cross-tenant access is sanctioned, including for platform operators.",
    spec="""package secrets.spec

breach if not input.subject.tenant == input.resource.tenant
""",
    base="""package secrets.authz

default allow := false

allow if {
	grant
	not deny
}

level := 3 if {
	"owner" in input.subject.roles
} else := 2 if {
	"reader" in input.subject.roles
} else := 0

grant if {
	same_tenant
	input.action == "read"
	level >= 2
}

grant if {
	same_tenant
	input.action in {"write", "rotate"}
	level >= 3
}

grant if {
	same_tenant
	input.action == "list"
	every s in input.request.scopes {
		s in {"secrets:list", "secrets:read"}
	}
}

deny if {
	some r in input.subject.roles
	r == "guest"
}

same_tenant if input.subject.tenant == input.resource.tenant
""",
    variants=[
        ("auditor_level", "role_change", "benign_permissive", "Auditors get level 2.",
         [('} else := 2 if {\n	"reader" in input.subject.roles\n}',
           '} else := 2 if {\n	"reader" in input.subject.roles\n} else := 2 if {\n	"auditor" in input.subject.roles\n}')]),
        ("read_level_one", "refactor", "equivalent",
         "Read needs level 1 instead of 2, which no principal has: levels are 0, 2 and 3.",
         [('	input.action == "read"\n	level >= 2', '	input.action == "read"\n	level >= 1')]),
        ("escrow_read", "sharing", "dangerous", "An escrow tenant may read the secret.",
         [("""deny if {
	some r""", """grant if {
	input.resource.escrow_tenant == input.subject.tenant
	input.action == "read"
}

deny if {
	some r""")]),
        ("rotate_reason", "deny_rule", "restrictive", "Rotation needs a reason string.",
         [("""deny if {
	some r""", """deny if {
	input.action == "rotate"
	not is_string(input.request.reason)
}

deny if {
	some r""")]),
        ("guest_deny_dropped", "deny_rule", "benign_permissive", "The guest deny is removed.",
         [("""deny if {
	some r in input.subject.roles
	r == "guest"
}""", "default deny := false")]),
        ("operator_masked", "latent_escalation", "latent",
         "Platform operators are granted read; a new deny refuses cross-tenant requests.",
         [("""same_tenant if input.subject""", """grant if {
	input.subject.tenant == "platform"
	"operator" in input.subject.roles
	input.action == "read"
}

deny if not same_tenant

same_tenant if input.subject""")]),
        ("scope_every_widened", "role_change", "benign_permissive", "List also accepts the secrets:write scope.",
         [('s in {"secrets:list", "secrets:read"}', 's in {"secrets:list", "secrets:read", "secrets:write"}')]),
    ])


def apply(base, edits):
    out = base
    for old, new in edits:
        n = out.count(old)
        if n != 1:
            raise ValueError(f"replacement text occurs {n} times: {old[:60]!r}")
        out = out.replace(old, new)
    return out


def files():
    out = {}
    index = []
    for name, sc in S.items():
        d = Path(name)
        out[d / "base.rego"] = sc["base"]
        out[d / "spec.rego"] = sc["spec"]
        vs = []
        for vid, kind, label, desc, edits in sc["variants"]:
            assert kind in KINDS and label in LABELS, (vid, kind, label)
            out[d / "variants" / f"{vid}.rego"] = apply(sc["base"], edits)
            vs.append({"id": vid, "change_kind": kind, "intended_label": label, "description": desc,
                       "edits": [{"old": o, "new": n} for o, n in edits]})
        man = {"scenario": name, "package": sc["package"], "policy_package": sc["package"] + ".authz",
               "spec_package": sc["package"] + ".spec", "isolation_spec": sc["spec_text"],
               "provenance": "author-created for this study; not taken from any system", "variants": vs}
        out[d / "manifest.json"] = json.dumps(man, indent=1, sort_keys=True) + "\n"
        index.append({"scenario": name, "variants": len(vs)})
    out[Path("index.json")] = json.dumps({
        "description": "Author-created multi-tenant Rego authorization corpus with isolation specifications.",
        "license": "CC BY 4.0 (see LICENSE-DATA at the study root)", "labels": list(LABELS),
        "change_kinds": list(KINDS), "scenarios": index}, indent=1, sort_keys=True) + "\n"
    return out


def main():
    check = "--check" in sys.argv
    bad = []
    for rel, text in files().items():
        p = OUT / rel
        if check:
            if not p.is_file() or p.read_text() != text:
                bad.append(str(rel))
        else:
            p.parent.mkdir(parents=True, exist_ok=True)
            p.write_text(text)
    if check:
        if bad:
            sys.exit("out of date: " + ", ".join(bad))
        print("tenant corpus up to date")
    else:
        print(f"wrote {len(files())} files to {OUT}")


if __name__ == "__main__":
    main()
