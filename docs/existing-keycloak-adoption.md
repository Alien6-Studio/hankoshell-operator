# Adopt an existing Keycloak

How to bring resources that already exist in Keycloak under the operator without
recreating them. Nothing is taken over by name: each takeover needs an explicit approval
bound to the exact provider object. Use the least-privilege identities of
[Keycloak permissions](keycloak-permissions.md#read-only-and-adoption-identities).

## Realm ownership

A HankoRealm manages a Keycloak realm only when the operator created it (it records
`hanko.sh/realm-owner-uid` in the realm attributes), when the declaration carries
`hanko.sh/adopt-keycloak-realm-id` with the exact realm ID, or when the realm has no recorded
owner and `status.keycloakRealmID` already holds its ID. Otherwise nothing changes and the
reason is `RealmNotOwned`, with the existing realm ID in the message. After checking it,
approve (review the declaration first: the realm then receives it):

```sh
kubectl annotate hankorealm my-realm -n auth hanko.sh/adopt-keycloak-realm-id=REALM-ID
```

A realm recreated in Keycloak has a new ID, and a HankoRealm restored from backup a new UID:
update the annotation. Deleting a HankoRealm that does not own its realm leaves it in place
(`RealmReleased`); deleting one that owns it deletes the realm and everything in it.

## Discover with HankoImport

A `HankoImport` reads an existing Keycloak and generates `Observe` declarations
(applications, realm roles, service accounts). `spec.sourceRef` names an external-mode
`HankoKeycloakInstance` whose AdminRef is a dedicated read-only identity. An import is
one-shot: `Done` and `Failed` are final, and `Done` does not mean complete. Read
`status.coverage` and `InventoryComplete` (`Complete`, `Partial`, `Incomplete`, `Truncated`);
after a `Failed` with `PartialFailure`, inspect the report before a new import. Client
secrets, tokens and passwords are never read. Imported objects stay `Observe` and carry the
label `hanko.sh/imported-by`.

## Acquire an object

1. Set the target's `spec.mode: Observe`.
2. Select a same-namespace HankoKeycloakInstance annotated `hanko.sh/adoption-source`; an
   imported target must select the import's `sourceRef`.
3. Inspect `status.adoptionCandidate` (provider UUIDs, diff, findings): it must show
   `complete=true`, `truncated=false`, `approvable=true`. Lossy round trips, a conflicting
   owner or a missing identity cannot be approved.
4. Approve that exact candidate with the hash from your own target:

```yaml
metadata:
  annotations:
    hanko.sh/adoption-source: inventory-keycloak
    hanko.sh/adoption-contract: hanko.sh/adoption-contract/v1alpha1
    hanko.sh/adoption-candidate: sha256:<reviewed-64-lowercase-hex-digest>
spec:
  mode: Observe
```

5. Wait for `OwnershipAdopted=True/AdoptionVerified` and `status.adoptionReceipt.state: Verified`.
6. Stay in `Observe` until a separate administrator sets `spec.mode: Manage` and removes
   `hanko.sh/imported-by`; unqualified state fails with `ManagePreservationUnqualified`.

Any change to the child, UUID, diff or provider context invalidates the approval. A realm
is taken over through [realm ownership](#realm-ownership). For many objects,
`tools/operations/claim_existing.py` batches consent: list targets as
`[{"kind":"HankoApplication","namespace":"auth","name":"existing-app","uid":"<uid>"}]` in a
mode-0600 file, then:

```sh
python3 -m tools.operations.claim_existing --context CONTEXT plan --namespace auth \
  --source inventory --targets targets.json --output claim.json
python3 -m tools.operations.claim_existing --context CONTEXT apply \
  --plan claim.json --approve PRINTED-APPROVAL-HASH
```

A stale target stops the run before its first patch; an interrupted batch can be resumed
and is not atomic. Add `--resume-manage` when planning and run `finish` with the same
`--plan` and `--approve` to authorize the later move to Manage.

### Deleting adopted objects

Deleting a `Manage` declaration allows only bounded owned cleanup: the finalizer holds with
`CleanupConflict` while foreign references remain (foreign mappers, any client role,
foreign scope mappings, authorization services, adopted realm roles, or for an organization
child groups, direct members and undeclared IdP links). `Observe` releases the finalizer
and keeps the provider objects.

## Retire leftover roles and groups

The operator never deletes a role or group it did not create. Name leftovers in a
dedicated HankoImport, starting with `dryRun: true`:

```yaml
apiVersion: hanko.sh/v1alpha1
kind: HankoImport
metadata:
  name: retire-legacy
  namespace: auth
spec:
  sourceRef: keycloak
  dryRun: true
  retire:
    - realm: customers
      realmRoles: [legacy-admin]
      groups: [/team/legacy]
```

Read `status.retirements`: each object is `Eligible`, `Absent` or `Blocked`. Then create a
new HankoImport without `dryRun` (a completed one never runs again). **Deletion in Keycloak
is permanent.**

| Reason | What to do |
| --- | --- |
| `UsersRemain`, `GroupsRemain`, `CompositeRemain`, `SubgroupsRemain` | Remove the remaining users, groups, composites or subgroups |
| `StillDeclared` | Delete the resource that declares the object, including an Observe HankoRole |
| `ProtectedRealm`, `ProtectedRole` | None: master, Keycloak and platform roles are never deleted |
| `IdentityMismatch`, `Replaced` | The object changed during the checks; it is examined again |
| `RealmNotFound` | Correct the realm name |

Check yourself what the operator does not: authorization policies, scope mappings and
identity-provider mappers that no HankoRealm declares. Group names containing `/` are not
supported. A HankoImport deletes with its instance's credentials (`manage-realm` for roles,
`manage-users` for groups): limit who can create one. Serialize administrator edits during
acquisition; Keycloak has no atomic compare-and-swap.
