package billing.authz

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

grant if {
	same_tenant
	input.action == "read"
	"auditor" in input.subject.roles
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
