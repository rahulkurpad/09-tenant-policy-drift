# Explanation output on the example policies

## v1 -> v2

```
No semantic drift: both policies make the same decision for every request.
```

## v1 -> v3

```
Drift: 10062 requests newly allowed, 0 newly denied (of 138240).
DANGEROUS: 10062 cross-tenant and 0 privileged low-role production requests newly allowed.
- tenant isolation, 10062 requests. Example: {'principal_tenant': 't1', 'resource_tenant': 't2', 'role': 'operator', 'action': 'read', 'env': 'dev', 'rtype': 'service', 'zone': 'internal'}
    new: input.principal.role == "operator"; input.action in {"deploy", "rollback", "read", "list"}
```
