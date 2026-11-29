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
