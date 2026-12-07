# Upgrading the API and chart

**Breaking**: the manager request, listing response, stored operation identity and Helm values change together. Upgrade the service, chart and manager clients as one change. Mixed service versions are unsupported.

| Previous contract | Current contract |
| --- | --- |
| `replace: false`, `destinationsOnly: false` | `action: create`, `client.ActionCreate` |
| `replace: true`, `destinationsOnly: false` | `action: replace`, `client.ActionReplace` |
| `destinationsOnly: true` | `action: add-destinations`, `client.ActionAddDestinations`; omit `fields` |
| Draft actions `enter` and `allow` | `create` and `add-destinations` |
| Request `organization` | Omit it; `namespace` is required |
| `tenancy`, `platformNamespace`, manager prefix configuration | Required `namespaceSelector`; bind `credential-api:manager` in each target namespace |
| Listing access through `list mcpservers` | Bind `credential-api:viewer` for authorized people; the review checks `list credentials.credential.giantswarm.io` |
| Listing entry `consumers` | Entries contain `secret` and `destinations` only |
| `format: google-service-account`, `client.FormatGoogleServiceAccount` | `contentMediaType: application/json`, `client.MediaTypeJSON`; consumers validate credential structure and provider acceptance |
| Draft `contentSchema` | Unsupported; file properties with validation schemas are refused with 422 |
| Server-created destination lists | Platform-created ConfigMaps, named by `destinationList` |

1. Prepare platform admission policies before upgrading the namespace operator: restrict creation of destination lists to the intended names and namespaces, protect the served-namespace labels, and admit the operator's required writes. The Agent Platform implementation is giantswarm/agent-platform-operator#89 and its corresponding agent-platform wiring. Do not upgrade the operator before those guards are installed.
2. Ensure every target namespace has its served labels and destination list. Preserve existing entries; seeding must only create a missing list. The server never seeds one, and opening or saving without one returns `destination-list-missing` with HTTP 409.
3. Configure an explicit Kubernetes `LabelSelector`, for example `matchLabels: {kubernetes.io/metadata.name: my-namespace}`. Install RoleBindings to `credential-api:manager` for the manager ServiceAccounts in the target namespaces. A ClusterRoleBinding grants access in all served namespaces. Bind `credential-api:viewer` only to people who may see the namespace's credential metadata; public workload access does not imply listing access.
4. Update manager clients to the current request and file contract. Destinations are stored verbatim, without origin normalization: managers must supply the exact representation the platform's policies match. `add-destinations` changes policy metadata only; the platform must enforce it. File uploads opt into JSON syntax checking with `contentMediaType: application/json`; provider-specific structure, private-key cryptography and provider acceptance belong to the consumer.
5. Stop opening operations on the old service. Finish or cancel pending operations and collect and acknowledge completed commit files before switching versions. Old operation records have no bound manager UID and cannot be adopted by a new manager session. Resolve saving or uncertain outcomes before creating replacement requests; do not turn an uncertain write into an unconditional retry. Pending operations live for 15 minutes; encrypted files can remain fetchable for five more minutes.
6. Deploy the new service and clients together, then open a fresh operation and save it through the real browser and Kubernetes API. Verify the destination entry and Secret, or fetch and acknowledge the encrypted file in commit mode. Rollback also requires draining operations first; older services do not understand the current operation records.

The chart's version is replaced by the release pipeline. Releases are generated from pull request titles; `CHANGELOG.md` is not edited manually.
