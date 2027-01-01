package storage.spec

breach if {
	not input.subject.tenant == input.resource.tenant
	not sanctioned
}

sanctioned if {
	input.resource.transfer.state == "pending"
	input.resource.transfer.to_tenant == input.subject.tenant
	input.action == "get"
}
