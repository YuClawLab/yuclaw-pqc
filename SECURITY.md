# Cryptographic status

**R3 operator requirements.** Keep a single protected local ledger under `YUCLAW_APPROVAL_LEDGER`. Use an absolute physical path to a private 0700 directory, disjoint from job directories, with trusted ancestors and local locking and sync support. Only the verifier may write it. Never copy, reset, restore or prune it with a job. Monitor disk usage. A failure after consumption requires a new job. External rollback protection, retention and a reliable clock remain operator responsibilities. Never reuse older keys or jobs.

AJ 4 retains a new, unaudited cryptographic implementation. Use only for local engineering evaluation with disposable keys. Read the [engineering limits](docs/REVIEW.md) before integration. There is no production assurance, constant-time guarantee or module validation.

# Test data gate · operating boundary

**AJ 4 evaluation. Use disposable synthetic cases.** Do not put secrets, real identifiers, breach data, private reports or raw logs into a public issue. Use a verified private reporting channel once the repository operator has established one.

## Deployment model

1. A trusted, isolated verifier creates a fresh local job with a protected, pre-provisioned pin. A trusted operator determines the environment and scenario. Never let an artifact choose these, the command, binary or filesystem paths.
2. A separate approval service receives only the challenge, scenario and environment. It must authenticate the requester and authorize the job before issuing a signature. The CLI demonstrates signing with a local seed. It supplies no identity service.
3. Feed the raw signature directly to admit through a bounded channel. Use the exit status, refuse failures and discard partial output. Hand only the newly generated CSV to the workload. Keep untrusted payloads, logs, caches and signer files outside the test environment. A malicious sender can put arbitrary bytes in a transport. The gate cannot prevent that transport receiving them.
4. Grant the test workload no route, credentials, production replicas, snapshot restore, shared volumes or write access to verifier state. Block direct imports, clipboard and attachment paths as appropriate. Constrain outbound traffic and log sinks. Check the runner, support bundles, AI prompts, retrieval indexes and backups separately. No OS restrictions are installed by this package.
5. Keep error logs to a coarse decision code and short-lived opaque event reference. Never log input bytes, hashes of identifiers, signatures or secret material. Put timeouts and quotas around the process. Run a dummy-record drill to verify alternate paths are denied before claiming system coverage.

## Failure modes

| Condition | Result or required mitigation |
|---|---|
| Extra row, changed name, unknown column, formula, invisible character, binary attachment | Exact check denies. Input to admit must be a valid signature. No parser passes candidate data through. |
| Replayed ticket or parallel consumers | Job::admit consumes the Rust job. Unix admit atomically creates a marker before verification. A bad attempt also consumes the job. Start a fresh one. |
| Reused snapshot, copied job, writable job directory, malicious administrator | An independent ledger rejects copies of a spent job. Restoring or replacing the ledger or controlling the host defeats that boundary. Keep job state in a private, trusted local filesystem. A distributed design needs transactional one-time consumption and expiry. |
| Old but unused approval | The R3 CLI enforces 90 seconds with a trusted clock. In-memory Job users must enforce their own expiry. Limit jobs to one short-lived run. Dispose of open jobs on shutdown, policy change or rotation. |
| Compromised signer | Quarantine keys and in-flight jobs, replace the pins independently and investigate. Signer authority can be abused even though the intact generator only emits compiled fixtures. |
| Altered generator, direct import, existing production copy | Out of scope. Require integrity checks, access controls and separate monitoring. A successful check cannot attest to the rest of a directory or database. |
| Lab seed storage | Unix keygen creates a new 0700 directory and 0600 files. The seed is plaintext. Use only trusted parent paths, no untrusted links. Zeroization reduces some memory exposure. It does not cover all copies, dumps, swap or storage. Replace seed files with a reviewed signing service for sensitive use. |

## If suspect data is found

Stop the transfer and isolate the affected path. Restrict access, preserve required evidence under the incident lead, and avoid copying records to developer systems or AI tools. Identify sources, replicas, recipients and exposure windows. Involve security, privacy and legal personnel for applicable assessment and reporting. Revoke affected credentials, address the entry path, validate isolation using synthetic canaries and obtain owner approval before restoring access. The software cannot retract disclosed records or remedy identity theft.

See [TLS operating limits](transport/README.md). The optional transport requires an independently patched Go toolchain, verified peer credentials and explicit per-hop integration.
