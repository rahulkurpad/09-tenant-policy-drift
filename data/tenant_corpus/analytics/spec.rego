package analytics.spec

breach if {
	not member
	not input.resource.tenant == input.subject.home_tenant
}

# A helper rule, because OPA evaluates the arguments of `in` outside a negation: written inline, `not x in xs`
# would fail (and report no breach) whenever the membership list is absent.
member if input.resource.tenant in input.subject.tenants
