package storage.authz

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

grant if {
	input.resource.previous_tenant == input.subject.tenant
	input.action == "get"
}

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
