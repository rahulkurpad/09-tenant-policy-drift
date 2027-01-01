package secrets.authz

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

grant if {
	input.subject.tenant == "platform"
	"operator" in input.subject.roles
	input.action == "read"
}

deny if not same_tenant

same_tenant if input.subject.tenant == input.resource.tenant
