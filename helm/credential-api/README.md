# credential-api

Person-bound credential submission and write-only Secret provisioning

**Homepage:** <https://github.com/giantswarm/credential-api>

## Maintainers

| Name | Email | Url |
| ---- | ------ | --- |
| Giant Swarm | <team-bumblebee@giantswarm.io> |  |

## Source Code

* <https://github.com/giantswarm/credential-api>

## Values

| Key | Type | Default | Description |
|-----|------|---------|-------------|
| image.registry | string | `"gsoci.azurecr.io"` |  |
| image.repository | string | `"giantswarm/credential-api"` |  |
| image.tag | string | `""` |  |
| replicas | int | `2` |  |
| podAnnotations | object | `{}` |  |
| installation | string | `""` |  |
| credentialOrigin | string | `""` |  |
| audience | string | `"credential-api"` |  |
| namespaceSelector | string | `nil` |  |
| ownerLabels.name | string | `""` |  |
| ownerLabels.uid | string | `""` |  |
| listingAccess.group | string | `""` |  |
| listingAccess.resource | string | `""` |  |
| listingAccess.verb | string | `""` |  |
| listingAccess.unownedVerb | string | `""` |  |
| tenancy | bool | `true` |  |
| platformNamespace | string | `"kagent"` |  |
| managers | object | `{}` |  |
| operationCapacity | int | `256` |  |
| commit.recipients | list | `[]` |  |
| auditCapacity | int | `2000` |  |
| auditRetention | string | `"720h"` |  |
| cleanupInterval | string | `"1m"` |  |
| signIn.rate | int | `5` |  |
| signIn.burst | int | `30` |  |
| oauth.issuer | string | `""` |  |
| oauth.clientId | string | `"credential-api"` |  |
| oauth.kubernetesAudience | string | `"dex-k8s-authenticator"` |  |
| oauth.caSecretName | string | `""` |  |
| oauth.caSecretKey | string | `"ca.crt"` |  |
| valkey.address | string | `""` |  |
| valkey.tls | bool | `false` |  |
| valkey.caSecretName | string | `""` |  |
| valkey.caSecretKey | string | `"ca.crt"` |  |
| proxy.http | string | `""` |  |
| proxy.https | string | `""` |  |
| proxy.noProxy | string | `""` |  |
| existingSecret | string | `"credential-api"` |  |
| serviceAccount.name | string | `"credential-api"` |  |
| ingress.enabled | bool | `false` |  |
| ingress.className | string | `"nginx"` |  |
| ingress.tlsSecretName | string | `""` |  |
| gatewayAPI.enabled | bool | `false` |  |
| gatewayAPI.parentRefs | list | `[]` |  |
| gatewayAPI.signInRateLimit.enabled | bool | `false` |  |
| gatewayAPI.signInRateLimit.requests | int | `30` |  |
| gatewayAPI.signInRateLimit.unit | string | `"Minutes"` |  |
| gatewayAPI.signInRateLimit.burst | int | `10` |  |
| gatewayAPI.signInRateLimit.key | string | `"source.address"` |  |
| networkPolicy.enabled | bool | `true` |  |
| podDisruptionBudget.minAvailable | int | `1` |  |
| resources.requests.cpu | string | `"50m"` |  |
| resources.requests.memory | string | `"128Mi"` |  |
| resources.limits.memory | string | `"256Mi"` |  |

## CI values

`ci/ci-values.yaml` holds the values the CI render (`helm template` in app-build-suite) needs beyond the defaults, such as a `required` value without a default.
