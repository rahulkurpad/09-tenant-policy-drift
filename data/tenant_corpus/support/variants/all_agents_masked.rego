package support.authz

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

grant if {
	input.subject.tenant == "support"
	"agent" in input.subject.roles
	input.action == "read"
}

deny if {
	not same_tenant
	not input.resource.assignee == input.subject.id
}

same_tenant if input.subject.tenant == input.resource.tenant
