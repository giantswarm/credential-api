# Credential entry

The terms below describe this application's credential workflow.

## Language

**Credential entry**: A registered Secret name and the destinations allowed for its credential. An entry does not establish that the credential exists or is currently in use.

**Consumer**: An object that references a credential, with the destinations it declares for that credential.
_Avoid_: User, which denotes a person in authorization protocols.

**Credential reference**: A consumer's namespace-local Secret name and a declared destination for that credential.

**Destination**: A recipient allowed by platform credential policy, expressed as an HTTPS origin, a provider identifier or an organization endpoint identifier. It is distinct from an OAuth resource indicator, token audience or issuer identifier.

**Credential listing**: The registered credential entries and the current objects referencing each one. It contains no values or runtime usage history.

**Operation**: One person's request to supply credential values for named consumers.

**Confirmation**: The step that shows the intended Secret, consumers and destinations for the person's approval. The confirmation response supplies those details; fetching it does not approve or save the operation.

**Encrypted file**: The encrypted Secret that a manager includes in a pull request in commit mode.

**Acknowledgement**: The manager's statement that it has opened the pull request carrying the encrypted file and no longer needs to fetch it.
_Avoid_: Confirmation, authorization code redemption.

**ETag**: The HTTP strong validator returned with the encrypted file. The manager sends it in `If-Match` when acknowledging that file, so an old acknowledgement cannot delete a new file under a reused operation ID.

**Waiting**: The file state while the encrypted file awaits acknowledgement or expiry.

**Acknowledged**: The file state after the manager acknowledges receipt.

**Complete**: The operation state after values have been saved in apply mode or the encrypted file has been saved in commit mode. It does not mean a pull request has merged or a workload has started using the credential.
