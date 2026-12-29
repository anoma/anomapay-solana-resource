# emergency_migrating_transfer_witness

`emergency_migrating_transfer_witness` holds the witness data and the
resource-logic constraints of the **emergency-migrating logic** of the
AnomaPay Solana token-transfer resource. It is the port of
`anomapay_emergency_migrating_erc20_witness` from the EVM ERC20 resource. It is
the transfer logic of [`transfer_witness`](../transfer_witness) with two
changes:

- Owners sign under `EMERGENCY_MIGRATING_AUTH_SIGNATURE_DOMAIN`
  (`TokenTransferAuthorizationEmergencyMigrating`). Thus a signature for the
  transfer logic does not authorize this logic.
- An ephemeral resource can trigger a **migration** instead of a wrap or an
  unwrap.

## `EmergencyMigratingTokenTransferWitness`

`EmergencyMigratingTokenTransferWitness` is
`TokenTransferWitness<EmergencyMigratingCall>`. It is the witness of the
transfer logic, and its ephemeral resources trigger one of these calls:

```rust
pub enum EmergencyMigratingCall {
    Transfer(ForwarderInfo),   // a wrap or an unwrap, checked as the transfer logic checks it
    Migrate(MigrateInfo),      // a migration
}
```

The EVM resource has the same two calls in `EmergencyMigratingCallType`.

## Migration

`MigrateInfo { auth_sig, entries }` names the batch that a consumed ephemeral
trigger resource migrates. Each `MigrateEntry { resource, nf_key, path,
value_info, forwarder_program_id }` is one resource of a vulnerable logic.

The logic checks these conditions:

- The trigger is consumed. Its label has the forwarder and the mint.
- The batch is not empty.
- Each entry is persistent and has the keys that its `value_ref` commits to.
- All entries have the same `auth_pk`.
- The label of each entry has its `forwarder_program_id` and the mint of the
  trigger.
- The sum of the quantities of the entries is equal to the quantity of the
  trigger. The sum must fit in an SPL amount.
- `auth_sig` is the signature of the owner over the action tree root.

The logic commits the migrate call of the forwarder
(`wire::encode_migrate_forwarder_input`). The tests of
`emergency_migrating_transfer_library` compare this encoding with the encoding
of `anomapay-spl-token-forwarder-bindings`. The call contains these values:

- the mint
- the total
- for each entry: its nullifier, the root of the commitment tree that its
  `path` gives, its logic reference and its forwarder

The call uses a segment of `forwarder_migrate_num_accounts(n)` accounts. The
emergency-migrating forwarder checks each root and each logic reference, and it
records each nullifier. No tokens move.
