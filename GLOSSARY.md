# Credential entry

The terms below describe this application's credential workflow.

## Language

**Operation**: One person's request to supply credential values for named consumers.

**Confirmation**: The step that shows the intended Secret, consumers and destinations for the person's approval. The confirmation response supplies those details; fetching it does not approve or save the operation.

**Encrypted file**: The encrypted Secret that a manager includes in a pull request in commit mode.

**Acknowledgement**: The manager's statement that it has opened the pull request carrying the encrypted file and no longer needs to fetch it.
_Avoid_: Confirmation, authorization code redemption.

**ETag**: The HTTP strong validator returned with the encrypted file. The manager sends it in `If-Match` when acknowledging that file, so an old acknowledgement cannot delete a new file under a reused operation ID.

**Waiting**: The file state while the encrypted file awaits acknowledgement or expiry.

**Acknowledged**: The file state after the manager acknowledges receipt.

**Complete**: The operation state after values have been saved in apply mode or the encrypted file has been saved in commit mode. It does not mean a pull request has merged or a workload has started using the credential.
