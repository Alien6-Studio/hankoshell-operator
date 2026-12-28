# Helm chart changelog

## 1.3.1

hankoShell Helm chart 1.3.1 ships operator 1.3.1 and its updated CRDs. Install the
CRDs before upgrading. Values and rights are unchanged.

## 1.3.0

hankoShell Helm chart 1.3.0 ships operator 1.3.0 and its updated CRDs. Install the
CRDs before upgrading.

- `sensitiveWrites.applicationBindings` reserves a credential Secret for one
  application UID.
- `helm upgrade` is refused when the values drop a Secret still used by an
  application or a service account. `sensitiveWrites.revoked` accepts the removal.

## 1.2.5

hankoShell Helm chart 1.2.5 includes operator 1.2.5 and the HankoRealm and
HankoApplication schemas for realm-approved OAuth consent. Existing installations
must update those CRDs before declaring an optional permission. The operator
also accepts the bounded-delegation extension 0.1.2.

## 1.2.4

hankoShell Helm chart 1.2.4 ships operator 1.2.4, which qualifies Keycloak
26.8.2 and accepts the bounded-delegation extension 0.1.1. Templates, values
and CRDs are unchanged. Review the Keycloak 26.8.2 prerequisites in the
[operator release notes](CHANGELOG.md) before upgrading the provider.

## 1.2.3

hankoShell Helm chart 1.2.3 ships operator 1.2.3 and its updated CRDs, including
`serviceAccountRealmRoles` on `HankoApplication`.

- The Keycloak credentials Secret is referenced as optional so the pod can be
  created before the Secret exists; a started operator still refuses to run
  without the credentials. The OLM bundle generated from this chart waits for
  the administrator approval instead of exiting.

## 1.2.2

hankoShell Helm chart 1.2.2 updates the installation and catalogue guidance for
operator 1.2.1. It uses the same published operator image.

- Install the chart version shown in the catalogue using up-to-date examples.
- Find guidance for service-account access rights, upgrades and sign-in branding.

Operator 1.2.1 makes the declared OAuth rights effective for service accounts.
Removing a right prevents new tokens from requesting it; tokens already issued
retain their rights until expiry.
