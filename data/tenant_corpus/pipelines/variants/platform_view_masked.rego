package pipelines.authz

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

grant if {
	input.subject.tenant == "platform"
	input.action == "view"
}

deny if {
	input.subject.tenant == "platform"
	not same_tenant
}

same_tenant if input.subject.tenant == input.resource.tenant
