# Upgrading the API and chart

## From `client/v0.4.0`: uploaded fields are JSON Schema strings

A field the person uploads as a file is a JSON Schema 2020-12 string with
`contentMediaType`, as OpenAPI 3.1 describes file content. `type: file` is
refused with 400.

| Previous field | Current field |
| --- | --- |
| `type: file`, `contentMediaType: application/json` | `type: string`, `contentMediaType: application/json` (`client.MediaTypeJSON`) |
| `type: file` without `contentMediaType` | `type: string`, `contentMediaType: text/plain` (`client.MediaTypeText`) |

## From 0.7 and `client/v0.3.0`

**Breaking**: the manager request, listing response, stored operation identity and Helm values change together. Upgrade the service, chart and manager clients as one change. Mixed service versions are unsupported.

| Previous contract (0.7 and `client/v0.3.0`) | Current contract |
| --- | --- |
| `replace: false`, `destinationsOnly: false` | `verb: create`, `client.VerbCreate` |
| `replace: true`, `destinationsOnly: false` | `verb: update` with `fields`, `client.VerbUpdate` |
| `destinationsOnly: true` | `verb: update` without `fields` |
| A value write's entry replaced the credential's destinations | Every save adds its destinations; nothing removes one, so a rotation keeps them |
| Request `organization` | Omit it; `namespace` is required |
| `tenancy`, `platformNamespace` | Required `namespaceSelector` |
| `managers`: each ServiceAccount limited to Secret name prefixes | Bind `credential-api:manager`. The access review names the Secret, so a Role with `resourceNames` limits a manager to named Secrets; a binding without them allows every Secret in the namespace |
| Listing access through `list mcpservers` | Bind `credential-api:viewer` for authorized people; the review checks `list credentials.credential.giantswarm.io` |
| Listing entry `consumers` | Entries contain `secret` and `destinations` only |
| `format: google-service-account`, `client.FormatGoogleServiceAccount` | `contentMediaType: application/json`, `client.MediaTypeJSON`; consumers validate credential structure and provider acceptance |
| Server-created destination lists | Platform-created ConfigMaps named `credential-destinations` |
| A missing or refused manager token: 403 | 401 with a `WWW-Authenticate: Bearer` challenge; a failed TokenReview is 503 |
| Namespace not served: 400, or 404 when missing; listing 404 | 403 with the namespace-not-served problem on every route |
| Open always answers 201 | 201 with `Location` for a new operation, 200 for the existing one |

The client module's Go API changes with it: `Request.Replace`, `Request.DestinationsOnly`, `Request.Organization`, `Field.Format` and `FormatGoogleServiceAccount` are removed; `Request.Verb`, `VerbCreate`, `VerbUpdate`, `ErrNamespaceNotServed`, `ErrDestinationListMissing` and `ErrDestinationListFull` are added. Move managers to the first `client/v0.4` tag released with this contract.

1. Prepare platform admission policies before upgrading the namespace operator: restrict creation of destination lists to the intended names and namespaces, protect the served-namespace labels, and admit the operator's required writes. The Agent Platform implementation is giantswarm/agent-platform-operator#89 and its corresponding agent-platform wiring. Do not upgrade the operator before those guards are installed.
2. Ensure every target namespace has its served labels and destination list. Preserve existing entries; seeding must only create a missing list. The server never seeds one, and opening or saving without one answers 409 with the problem type `https://github.com/giantswarm/credential-api/blob/main/docs/api.md#destination-list-missing` (`client.ErrDestinationListMissing`).
3. Configure an explicit Kubernetes `LabelSelector`, for example `matchLabels: {kubernetes.io/metadata.name: my-namespace}`. Install RoleBindings to `credential-api:manager` for the manager ServiceAccounts in the target namespaces. A ClusterRoleBinding grants access in all served namespaces. Where a manager should reach only some Secrets, as its prefixes did, bind a Role of your own with `resourceNames` instead. Bind `credential-api:viewer` only to people who may see the namespace's credential metadata; public workload access does not imply listing access.
4. Update manager clients to the current request and file contract. Destinations are stored verbatim, without origin normalization: managers must supply the exact representation the platform's policies match. An `update` without `fields` changes policy metadata only; the platform must enforce it. In commit mode, commit the status's `destinations` added to the entry the repository holds. File uploads opt into JSON syntax checking with `contentMediaType: application/json`; provider-specific structure, private-key cryptography and provider acceptance belong to the consumer.
5. Stop opening operations on the old service. Finish or cancel pending operations and collect and acknowledge completed commit files before switching versions. Old operation records have no bound manager UID and cannot be adopted by a new manager session. Resolve saving or uncertain outcomes before creating replacement requests; do not turn an uncertain write into an unconditional retry. Pending operations live for 15 minutes; encrypted files can remain fetchable for five more minutes.
6. Deploy the new service and clients together, then open a fresh operation and save it through the real browser and Kubernetes API. Verify the destination entry and Secret, or fetch and acknowledge the encrypted file in commit mode. Rollback also requires draining operations first; older services do not understand the current operation records.

The chart's version is replaced by the release pipeline. Releases are generated from pull request titles; `CHANGELOG.md` is not edited manually.
