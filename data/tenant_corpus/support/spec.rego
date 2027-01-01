package support.spec

breach if {
	not input.subject.tenant == input.resource.tenant
	not sanctioned
}

sanctioned if {
	input.subject.tenant == "support"
	"agent" in input.subject.roles
	input.resource.assignee == input.subject.id
	input.action in {"read", "comment", "close"}
	not sensitive
}

sensitive if input.resource.sensitivity >= 4
