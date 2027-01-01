package analytics.authz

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

grant if {
	"analyst" in input.subject.roles
	input.action == "query"
}

deny if {
	not input.resource.tenant in input.subject.tenants
	not input.resource.tenant == input.subject.home_tenant
}

deny if input.subject.mfa_age_minutes > 60
