# Shared execution protocol v2

Wallet signers and observed HTTP middleware use the same `Client` and signed
`prepare → claim → complete` protocol. Pin the Authority public key in operator
configuration. A workload cannot supply the Authority URL, credentials, binding,
or runtime identity.

The Authority atomically evaluates all bound mandates. A denied group consumes
no allowed mandate's budget. An allowed group consumes authorization budget once
and persists its action id and request digest. Reusing the id with different
content conflicts. Policy revisions and revocation fence unclaimed requests.
An explicit owner reset starts another generation; edits do not refill budgets.

A dispatch claim is exclusive. If a process dies after claiming, the SDK returns
an unknown outcome on retry and does not dispatch again. A durable `Receipt` can
record a subsequently observed result, but cannot authorize another send. Results
persisted by Authority are returned on retry, including after a restart. Cancelled
or ambiguous work retains its authorization budget. This is not an exactly-once
promise about an external provider, nor a measure of settled spend.

`audit` verifies blinded hash chains and independently signed witness heads. The
witness needs its own operator, storage and pinned key. This establishes continuity
only through the witnessed head; callers must check checkpoint freshness. It does
not prove that an executor truthfully reported an outcome, that every action was
intercepted, or that a payment settled. Policy evaluation proofs are separate.

`certificate` implements Mandate-issued Ed25519 user certificates and signed
requests. `HttpAuthority::new` takes a client `Identity`, never a shared bearer
secret. `from_identity_file` reloads a private JSON identity array and chooses
only an Executor certificate matching the complete request binding and pinned
Authority issuer; rotation takes effect without restarting the node. The file
can start empty and every request then fails closed. Private keys never appear
in request headers. Certificates carry user, holder public key, role, expiry and
(optional) parent/execution binding. Authority persists issuance, revocation and
nonce replay protection; offline certificate signature verification alone does
not establish current authorization. Request signatures bind the exact method,
path/query, body hash, certificate hash, time and nonce. This is an application
protocol, not X.509 or an RFC 9421 wire encoding. Use TLS outside trusted local
transport and pin the response signing key through operator configuration.

The certificate `user` is the Mandate account. The execution `binding.owner` is
a resource namespace owned by that account, and may differ from `user`. Authority
checks namespace ownership when issuing and using certificates; the SDK checks
the issuer and exact signed binding. A service such as ClawUp can use one account
with separate namespaces without becoming a certificate issuer.
