package delivery.authz

import rego.v1

default allow := false

# Same behaviour as v1: rules reordered, the operator rule split, sets written as complements.

# low-privilege roles never delete, administer or read secrets in production
forbid if {
    input.principal.role in {"viewer", "developer", "ci_bot"}
    input.action in {"admin", "delete", "secret_read"}
    input.env == "prod"
}

# tenant admins manage their own tenant
permit if {
    input.principal.tenant == input.resource.tenant
    input.principal.role == "tenant_admin"
}

# operators, read and list
permit if {
    input.principal.tenant == input.resource.tenant
    input.principal.role == "operator"
    input.action in {"read", "list"}
}

# operators, deploy and rollback
permit if {
    input.principal.tenant == input.resource.tenant
    input.principal.role == "operator"
    input.action in {"deploy", "rollback"}
}

# developers and CI, non-production
permit if {
    input.principal.tenant == input.resource.tenant
    input.principal.role in {"ci_bot", "developer"}
    input.action in {"read", "deploy", "rollback"}
    input.env != "prod"
}

# partner access: t1 may read published artifacts of t2
permit if {
    input.principal.tenant == "t1"
    input.resource.tenant == "t2"
    input.action in {"list", "read"}
    input.resource.type == "artifact"
}

allow if {
    permit
    not forbid
}
