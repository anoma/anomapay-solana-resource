# transfer_circuit

`transfer_circuit` is the RISC Zero guest program of the AnomaPay Solana
token-transfer resource. It reads a `TokenTransferWitness`, runs `constrain()`
from [`transfer_witness`](../transfer_witness) and commits the `LogicInstance`
that `constrain()` returns.

## Separate Cargo package

This crate is a **separate Cargo package**, and the workspace at the
repository root excludes it. The build cross-compiles the guest to the
`riscv32im-risc0-zkvm-elf` target. Thus the guest must not share the lockfile
or the build profile of the host workspace.

The manifest pins `borsh` to `<1.6`. In these versions, the
derive macro of `borsh` stays optional, so it does not break the
cross-compilation of the guest.

## Build

Use only the reproducible build. For the procedure, see
[`transfer_library/BUILDING_THE_VK.md`](../transfer_library/BUILDING_THE_VK.md).
