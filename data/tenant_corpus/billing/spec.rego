package billing.spec

breach if {
	not input.subject.tenant == input.resource.tenant
	not sanctioned
}

sanctioned if {
	input.subject.tenant == "platform"
	"support" in input.subject.roles
	input.action == "read"
	regex.match("^INC-[0-9]{6}$", input.context.ticket)
}
