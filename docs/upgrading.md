# Upgrading the API and chart

## From 0.10: the manager API on its own port

**Breaking** for deployers: the manager API (`/v1/operations`) moves from port 8080 to a listener of its own on port 8081, the Service port `manager`. Port 8080 keeps the page, `/credentials` and the probes, and answers 404 to the manager API; port 8081 answers 404 to everything else. The request, the status and the client module do not change.

The chart's NetworkPolicy admits the manager port only from the namespaces in `networkPolicy.managerNamespaces`, empty by default, so no manager reaches credential-api until the deployer lists them.

1. Set `networkPolicy.managerNamespaces` to the namespaces of the managers bound with `credential-api:manager`, and let those managers' egress policies reach port 8081.
2. Point each manager's credential-api URL at the manager port, for example `http://credential-api.<namespace>.svc:8081`, in the same change as the upgrade: an old manager calling port 8080 gets 404.

## From `client/v0.5.0`: value entry only

**Breaking**: the manager request and status, the client module and the Helm values change together. credential-api carries no destinations: where a key may be sent is decided by Kubernetes RBAC on the objects that name it, so the `credential-destinations` lists and their policies go too. Upgrade the service, chart and manager clients as one change.

What managers send now:

| Previous contract (`client/v0.5.0`) | Current contract (`client/v0.6.0`) |
| --- | --- |
| `consumers[].destinations` | Removed; `consumers` carry `kind` and `name` only, shown as text |
| `update` without `fields` adds destinations | Every request carries `fields` |
| `secret`: a stem for `create` (credential-api added a dash), the name for `update` | Kubernetes `metadata` words: `generateName` for `create`, with its own trailing separator and cut to 58 characters like the API server's, and `name` for `update` |
| Status `state` (`pending`, `saving`, `complete`, `cancelled`, `uncertain`) and `secret` | Status `conditions` shaped like `metav1.Condition` (`Approved` and `Denied` as on a CertificateSigningRequest, `Complete` as on a Job): none while pending, `Approved`, `Complete` (`True`, or `Unknown` with reason `OutcomeUncertain`) and `Denied` (reason `CancelledByPerson` or `CancelledByManager`); the Secret's name in `name` |
| Status `destinations`: the list entry to commit | Removed |
| `GET` and `DELETE /v1/operations/{id}/file`, `fileState` | The complete commit operation's status carries the encrypted file in `file`, for the opening manager, until the record expires an hour after `expiresAt`; nothing to acknowledge |
| The manager's access review named the Secret, so a Role with `resourceNames` on `operations` scoped a manager to named Secrets | The review names no resource, as for any Kubernetes create: a Role with `resourceNames` on `operations` grants nothing, bind `credential-api:manager` per namespace |
| Problem types namespace not served, destination list missing and destination list full | Removed; every problem is `about:blank` |

What credential-api writes and keeps now:

| Previous | Current |
| --- | --- |
| Value-less list `credential-destinations` per namespace, updated on every save | Nothing; the Secret carries only the annotation `credential.giantswarm.io/operation` |
| Annotation `credential.giantswarm.io/namespace-uid` and the chart's `credential-target` admission policy | Removed; the binding and the person's RBAC scope the write |
| `namespaceSelector` | Removed; bind `credential-api:manager` with a RoleBinding in each namespace a manager may write credentials in, never cluster-wide |
| Listing page and `GET /credentials/api/v1/namespaces/{namespace}/credentials`, ClusterRole `credential-api:viewer` | Removed |
| Encrypted file in the Secret `credential-file-<id>` | Encrypted file in the operation's record ConfigMap, data key `file` |
| Audit ConfigMaps, `auditCapacity`, `auditRetention` | The service log only, one structured event per outcome |

The client module's Go API changes with it: `FetchFile`, `AcknowledgeFile`, `File`, `FileWaiting`, `FileAcknowledged`, `FileExpired`, `Status.FileState`, `Status.Destinations`, `Consumer.Destinations`, `Error.Type`, `ErrNamespaceNotServed`, `ErrDestinationListMissing` and `ErrDestinationListFull` are removed; `Status.File` is added. `Request.Secret`, `Status.State`, `Status.Secret` and the `State*` constants are removed; `Request.Name`, `Request.GenerateName`, `Status.Name`, `Status.Conditions`, `Condition`, `Status.Condition` and the `Condition*` and `Reason*` constants are added. The `github.com/giantswarm/credential-api/destinations` module is removed.

1. Drop the `credential-destinations` lists, their policies and their seeding from the platform.
2. Replace any ClusterRoleBinding of `credential-api:manager` with RoleBindings in the namespaces each manager serves, and remove `namespaceSelector`, `auditCapacity` and `auditRetention` from the values and any binding of `credential-api:viewer`.
3. Update managers: stop sending consumer destinations, send `fields` on every request, send `generateName` (with its trailing separator) or `name` instead of `secret`, read the outcome from `conditions` and the name from `name`, and in commit mode read `file` from `Status` and check its plaintext name and namespace against the request before committing it.
4. Stop opening operations on the old service; finish or cancel pending ones and collect completed commit files with the old client before switching. Old operation records keep their file in a separate Secret the new service neither reads nor deletes: remove the `credential-file-*` Secrets and `credential.giantswarm.io/audit` ConfigMaps from credential-api's namespace after the switch.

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
