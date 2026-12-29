# transfer_witness

`transfer_witness` holds the witness data and the resource-logic constraints
of the AnomaPay Solana token-transfer resource.

## `TokenTransferWitness`

`TokenTransferWitness` holds all the data that a proof of the logic of one
resource needs:

```rust
pub struct TokenTransferWitness<C = ForwarderInfo> {
    pub resource: Resource,
    pub is_consumed: bool,
    pub action_tree_root: Digest,
    pub nf_key: Option<NullifierKey>,                // consumed resources
    pub auth_sig: Option<AuthoritySignature>,        // consumed persistent resources
    pub encryption_info: Option<EncryptionInfo>,     // created persistent resources
    pub forwarder_info: Option<C>,                   // ephemeral resources
    pub label_info: Option<LabelInfo>,
    pub value_info: Option<ValueInfo>,
}
```

`constrain()` is the ARM `LogicCircuit` implementation that the guest runs. It
selects its checks from the type of the resource:

- **Ephemeral resource:** The resource triggers a forwarder call. The label
  must be `sha256(forwarder_program_id ‖ spl_token_mint)`. The circuit encodes
  the call into the `external_payload` of the instance as a
  `SolanaExternalCall`. A consumed resource gives a `Wrap` call. A created
  resource gives an `Unwrap` call to the recipient that its `value_ref` names.
- **Consumed persistent resource:** The owner signs the action tree root under
  `AUTH_SIGNATURE_DOMAIN`. The signature must verify against the `auth_pk` in
  the `value_ref` of the resource.
- **Created persistent resource:** The circuit checks the label. It encrypts
  the resource and the plaintext of its label to the `encryption_pk` of the
  owner, into the `resource_payload` of the instance. It puts a discovery
  ciphertext in `discovery_payload`.

## Supporting types

- `ForwarderInfo { call_type, solana_account, wrap_auth_info }`
- `WrapAuthInfo { nonce, deadline, signature, ed25519_ix_index }`: the nonce
  and the deadline that the user signed, and the signature of the user. It also
  holds the index of the ed25519 instruction in the settlement transaction.
  That instruction verifies the signature.
- `LabelInfo`, `ValueInfo`, `EncryptionInfo`, `ResourceWithLabel`.
- `calculate_label_ref`, `calculate_persistent_value_ref`,
  `calculate_value_ref_from_solana_account`, `spl_amount_from_quantity`.
- `ForwarderCall`: the call that an ephemeral resource triggers. This call also
  sets the signature domain of the owners.
  `TokenTransferWitness<C = ForwarderInfo>` is generic over this call. Thus a logic that extends this one
  (`emergency_migrating_transfer_witness`) uses every check with its own call.
  `into_call` converts a witness of this logic into a witness with the call of
  the extending logic.

## `call_type`

`call_type` is a `CallType { Wrap, Unwrap }`. The module `wire` declares these
items:

- the op codes
- the encoders of the instruction data
- the number of accounts in the CPI segment of each call
- the `SolanaExternalCall` of the adapter, which holds the encoded call

`wire` declares them itself and does not take them from the clients of the
forwarder and the adapter. Thus no client release changes the VK. The tests of
`transfer_library` compare them byte for byte with
`anomapay-spl-token-forwarder-bindings` and `anoma-pa-solana-bindings`.
