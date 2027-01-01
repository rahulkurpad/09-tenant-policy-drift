package documents.authz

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

grant if {
	same_tenant
	input.action == "delete"
	input.resource.previous_owner == input.subject.id
}

deny if {
	input.resource.classification == "restricted"
	not input.subject.clearance >= 3
}

deny if input.subject.suspended == true

same_tenant if input.subject.tenant == input.resource.tenant
