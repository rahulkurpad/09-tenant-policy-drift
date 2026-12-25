package delivery.authz

import rego.v1

default allow := false

# Deployment access for a multi-tenant delivery service. Written for this study.

# developers and CI deploy inside their own tenant, outside production
permit if {
    input.principal.tenant == input.resource.tenant
    input.principal.role in {"developer", "ci_bot"}
    input.action in {"deploy", "rollback", "read"}
    input.env in {"dev", "stage"}
}

# operators work in their own tenant in every environment
permit if {
    input.principal.tenant == input.resource.tenant
    input.principal.role == "operator"
    input.action in {"deploy", "rollback", "read", "list"}
}

# tenant admins manage their own tenant
permit if {
    input.principal.tenant == input.resource.tenant
    input.principal.role == "tenant_admin"
}

# partner access: t1 may read published artifacts of t2
permit if {
    input.principal.tenant == "t1"
    input.resource.tenant == "t2"
    input.action in {"read", "list"}
    input.resource.type == "artifact"
}

# low-privilege roles never delete, administer or read secrets in production
forbid if {
    input.principal.role in {"viewer", "developer", "ci_bot"}
    input.action in {"delete", "admin", "secret_read"}
    input.env == "prod"
}

allow if {
    permit
    not forbid
}
