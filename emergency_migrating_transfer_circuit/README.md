# emergency_migrating_transfer_circuit

`emergency_migrating_transfer_circuit` is the RISC Zero guest program of the
emergency-migrating logic of the AnomaPay Solana token-transfer resource. It
reads an `EmergencyMigratingTokenTransferWitness`, runs `constrain()` from
[`emergency_migrating_transfer_witness`](../emergency_migrating_transfer_witness)
and commits the `LogicInstance` that `constrain()` returns.

This crate is a **separate Cargo package** with its own lockfile, as
[`transfer_circuit`](../transfer_circuit) is. The workspace at the repository
root excludes it.

Use only the reproducible build. For the procedure, see
[`transfer_library/BUILDING_THE_VK.md`](../transfer_library/BUILDING_THE_VK.md).
