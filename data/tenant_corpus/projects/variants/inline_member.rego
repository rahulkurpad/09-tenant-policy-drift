package projects.authz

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
	input.subject.tenant == input.resource.tenant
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
