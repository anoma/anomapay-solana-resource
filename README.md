# Solana AnomaPay Transfer Resource

This repository holds the resource logic and the zero-knowledge circuits of
the **AnomaPay token-transfer resource** on Solana. The circuits run on the
[RISC Zero](https://dev.risczero.com) zkVM and target the
[Anoma Resource Machine (ARM)](https://anoma.net).

The repository has two circuits:

- The **transfer logic** proves token-transfer resources. Each resource
  represents SPL tokens that the SPL token forwarder holds in escrow. The logic
  covers wrap and unwrap through the forwarder, and transfers between shielded
  owners.
- The **emergency-migrating logic** is the transfer logic plus a migration. A
  migration moves resources of a vulnerable logic through the
  emergency-migrating SPL token forwarder. The EVM ERC20 resource's
  emergency-migrating crates do the same on EVM.

For each circuit, the repository has the witness types, the resource-logic
library and the RISC Zero guest program. This repository versions the proving
artifacts (the guest ELF, the `ImageID` and the Rust APIs around them). Their
versions do not depend on the services that use them.

## Workspace layout

All crates are at the repository root. The witness and library crates are in
one Cargo workspace. Each circuit is a separate Cargo workspace, and the root
workspace **excludes** it. The reason is that the build cross-compiles the RISC
Zero guest to the `riscv32im-risc0-zkvm-elf` target. Thus the guest must not
share the lockfile or the build profile of the host workspace.

```
.
├── transfer_witness/                       # witness data + resource-logic constraints
├── transfer_library/                       # host API: TransferLogic, embedded guest ELF + ImageID
├── transfer_circuit/                       # RISC Zero guest program (excluded package)
├── emergency_migrating_transfer_witness/   # the transfer logic plus migration
├── emergency_migrating_transfer_library/   # host API: EmergencyMigratingTransferLogic, migrate builder, ELF + ImageID
└── emergency_migrating_transfer_circuit/   # its RISC Zero guest program (excluded package)
```

### Dependency graph

```
transfer_witness ──► transfer_circuit ──(ELF)──► transfer_library
       │                                               │
       ▼                                               ▼
emergency_migrating_transfer_witness ──► emergency_migrating_transfer_circuit ──(ELF)──► emergency_migrating_transfer_library
```

- `transfer_witness` has no dependency on the other crates. The guest and the
  library both use it.
- `transfer_circuit` is the *source* of the guest. It takes the witness crate
  through a relative path. Cargo resolves the `{ workspace = true }`
  dependencies of the witness crate against the repository root. A build of
  `transfer_circuit` gives the guest ELF and its `ImageID`.
- `transfer_library` **embeds the prebuilt guest ELF** (`include_bytes!`) and
  exposes the matching `ImageID`. Thus a host can prove and verify without a
  rebuild of the guest.

## Crates

### `transfer_witness`

`transfer_witness` defines `TokenTransferWitness`. This type holds the inputs
that a proof of the resource logic of one consumed or created resource needs:

- the resource
- the nullifier key
- the authorization signature
- the encryption information
- the call data of the forwarder
- the label information and the value information

The crate implements the ARM `LogicCircuit` constraint function, which the
guest runs. This includes the encodings of the wrap and unwrap external calls
to the SPL token forwarder. An Ed25519 signature authorizes a wrap. The
settlement transaction carries this signature, and `WrapAuthInfo` names the
instruction that verifies it.

### `transfer_library`

`transfer_library` is the proving API for the host. `TransferLogic` holds a
`TokenTransferWitness` and implements ARM's `LogicProver`. It has a constructor
for each supported flow:

- consume a persistent resource
- create a persistent resource
- mint through a wrap
- burn through an unwrap

The `action` module builds a full wrap, unwrap or transfer from keys and
amounts. It gives these items:

- the resources that the action consumes and creates
- the message that the user signs
- the compliance witness and the logic witnesses of the action

The library can prove the action in the same process, or the caller can prove
it with its own prover. `action::Layout` puts the resources of several flows
into one action, in the order that the caller gives.

The library embeds the guest ELF and the matching `TOKEN_TRANSFER_ID` image ID.
[`transfer_library/VK_HISTORY.md`](transfer_library/VK_HISTORY.md) records the
history of the verifying key (VK) and the migration of each rotation.

### `transfer_circuit`

`transfer_circuit` is the RISC Zero guest program. It reads a
`TokenTransferWitness`, runs `constrain()` and commits the `LogicInstance` that
`constrain()` returns.

### `emergency_migrating_transfer_witness`, `emergency_migrating_transfer_library`, `emergency_migrating_transfer_circuit`

These crates contain the emergency-migrating logic. It is the transfer logic
with two changes:

- Owners sign under a signature domain of this logic.
- A migration is possible. A migration consumes an ephemeral trigger resource,
  which proves a batch of resources of a vulnerable logic. The migration commits
  the migrate call of the emergency-migrating forwarder.

The library builds a migration (`action::migrate`). It embeds the guest ELF and
`EMERGENCY_MIGRATING_TOKEN_TRANSFER_ID`. For the history of the key, see
[`emergency_migrating_transfer_library/VK_HISTORY.md`](emergency_migrating_transfer_library/VK_HISTORY.md).

## Building

Build the host workspace with the Rust toolchain that
[`rust-toolchain.toml`](rust-toolchain.toml) pins (Rust 1.95, a stable release):

```
cargo build
```

A rebuild of a guest needs the [RISC Zero toolchain](https://dev.risczero.com)
and the reproducible builder. For the procedure, see
[`transfer_library/BUILDING_THE_VK.md`](transfer_library/BUILDING_THE_VK.md).

## Testing

The circuit tests are in the libraries (`src/test.rs`). They prove against the
embedded guest ELFs. Thus they run the real resource logic without a rebuild of
the guest. Full STARK proving is slow. To run the tests with fast proofs that
are not cryptographic, set `RISC0_DEV_MODE=1`:

```
RISC0_DEV_MODE=1 cargo test --workspace
```

## Versioning

The witness crates share the version in `[workspace.package]`. The library
crates (`transfer_library`, `emergency_migrating_transfer_library`) each have
their own version. The reason is that the guests link the witness crates, and
a change to the version of a witness crate changes the image IDs. With separate
versions, a release that changes only the host does not change the witness
crates. Each circuit crate has its own version.

## License

GPL-3.0.
