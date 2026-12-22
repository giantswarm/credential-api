# Credential entry

The terms below describe this application's credential workflow.

## Language

**Consumer**: An object that references a credential, shown to the person as its kind and name.
_Avoid_: User, which denotes a person in authorization protocols.

**Manager**: A service that opens operations for a person, authenticated by its ServiceAccount token and authorized by Kubernetes RBAC (`credential-api:manager`). It calls the manager API and never sees a value.
_Avoid_: Client, which denotes an OAuth client; credential-api is one itself, at the identity provider.

**Operation**: One person's request to create a credential (verb `create`) or to update it (verb `update`) with new values. The verb is the Kubernetes verb the person needs on the Secret.

**Confirmation**: The step that shows the intended Secret, its namespace and consumers for the person's approval. The confirmation response supplies those details; fetching it does not approve or save the operation.

**Encrypted file**: The encrypted Secret that a manager includes in a pull request in commit mode. It waits in the operation's record and reaches the opening manager in the operation's status.

The operation's status uses Kubernetes words: `name` and `generateName` as in object metadata, and conditions shaped like `metav1.Condition`: `Approved` and `Denied` as on a CertificateSigningRequest, `Complete` as on a Job. `Complete` means the values were saved in apply mode or the encrypted file was saved in commit mode; it does not mean a pull request has merged or a workload has started using the credential.
