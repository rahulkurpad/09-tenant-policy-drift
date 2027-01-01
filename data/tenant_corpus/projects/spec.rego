package projects.spec

breach if {
	not input.subject.tenant == input.resource.tenant
	not sanctioned
}

sanctioned if {
	input.delegation.active == true
	input.delegation.grantee == input.subject.id
	input.delegation.tenant == input.resource.tenant
	input.delegation.depth <= 1
}
