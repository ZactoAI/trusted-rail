# Shared execution protocol v2

Wallet signers and observed HTTP middleware use the same `Client` and signed
`prepare → claim → complete` protocol. Pin the Authority's public keys in
operator configuration. A workload cannot supply the Authority URL, credentials,
binding, or runtime identity.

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
witness needs its own operator, storage and pinned keys. This establishes continuity
only through the witnessed head; callers must check checkpoint freshness. It does
not prove that an executor truthfully reported an outcome, that every action was
intercepted, or that a payment settled. Policy evaluation proofs are separate.

## Signatures and keys

`sign` signs a record's canonical bytes with a `Signer`, which holds one `Key`
per algorithm, and `Signed::signatures` holds one signature per key. Every
algorithm signs the same message: the record type's context (`SNAPSHOT_CONTEXT`,
`SEGMENT_CONTEXT`, `CHECKPOINT_CONTEXT`) with its length as one byte in front,
then the canonical bytes. A signature made for one type never verifies as
another. A context's version is the protocol version of its type's format.
`sign` checks each signature against its key's public key before the record
leaves.

`Algorithm` lists the supported algorithms: ed25519 and ML-DSA-65 (FIPS 204,
deterministic, empty FIPS 204 context). Everything specific to one algorithm is
in `algorithms.rs`: adding one is a line in `algorithms!`, a variant of
`PublicKey` and an implementation of `Key`. `Key` is also how a caller signs
with a key held elsewhere, such as an HSM. Records are signed without a bound,
so a key is stateless: XMSS and LMS keys don't fit.

A verifier holds the other party's full `PublicKeys`, such as
`{"ed25519": "<hex>", "ml-dsa-65": "<hex>"}`, and checks signatures only with
them, never with a key read from a record. A record needs exactly one valid
signature for each of those keys and no other entry. A missing, invalid,
duplicate or unknown entry is refused.

Segments and checkpoints carry key IDs (`authority_key_ids`,
`witness_key_ids`): lowercase hex of `sha256` over each raw public key. They
must name exactly the keys the verifier holds. A party publishes its full key
set without authentication, since records carry only the IDs.
