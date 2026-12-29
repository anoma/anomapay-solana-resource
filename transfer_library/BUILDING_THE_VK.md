# Building the circuit VKs

Build each guest with the RISC0 Docker reproducible builder, and make every
input of the build deterministic. Only then can a third party reproduce the
VK. This document applies to both circuits of this repository. Each circuit is
a guest, and the RISC0 image ID of the guest is its VK:

| Circuit | Guest | Library | VK |
|---|---|---|---|
| `transfer_circuit` | `token-transfer-guest` | `transfer_library` | `TOKEN_TRANSFER_ID` |
| `emergency_migrating_transfer_circuit` | `emergency-migrating-token-transfer-guest` | `emergency_migrating_transfer_library` | `EMERGENCY_MIGRATING_TOKEN_TRANSFER_ID` |

## What the VK depends on

The image ID is a hash of the **loaded memory image** of the guest. This image
contains the code, the data, and the ELF header that the first loaded segment
of the guest maps. Thus the VK depends on much more than the circuit logic.
These inputs all change it:

- the names and versions of the crates
- the source ids of all git dependencies
- the guest toolchain
- the **full transitive dependency graph that the lockfile fixes**

A change to the version of a crate that the guest compiles also changes the
compiled code.

The guests have no symbol table (`strip = "symbols"` in the release profile of
each circuit). The size of the symbol table sets the section header offset in
the ELF header, and the guest loads the ELF header. Thus the symbol names would
change the VK. Their `.llvm.<hash>` suffixes change with
each edit to the source of a crate that the guest compiles. This includes edits
to its tests and its comments. A library test checks that neither embedded
guest has a symbol table.

## Canonical build

From the repository root, build each guest with the RISC0 Docker reproducible
builder:

```bash
cargo risczero build --manifest-path transfer_circuit/Cargo.toml
cargo risczero build --manifest-path emergency_migrating_transfer_circuit/Cargo.toml
```

The command compiles the guest inside the pinned `risczero/risc0-guest-builder`
image. This image fixes the toolchain and normalizes all source paths. The
image ID that the command prints is the VK. The library embeds the ELF that the
command writes.

The build uses `cargo-risczero` 3.1.0, which is the release of the
`risc0-zkvm` that the guests use. Its builder image is `r0.1.97.0`. arm-risc0
builds its guests in the same way.

Two checks keep the checked-in keys reproducible from the checked-in source:

- CI rebuilds each guest in the same way. CI fails if the ELF is different from
  the embedded ELF.
- A unit test in each library checks that its VK is the image ID of the
  embedded ELF.

## Required invariants

1. **Take arm-risc0 from the same source as the Solana adapter (at this time,
   crates.io). Let the committed lockfiles fix the version.**

   The version requirement is a caret requirement, as in the ERC20 resource. A
   consumer that links this crate with other circuit crates resolves one
   arm-risc0 for all of them. For example, the kind tables link every active
   circuit. An exact requirement would refuse every release except this one.
   The lockfiles fix the version that the guest builds with, not the
   requirement.

   Cargo treats `?branch=main` and `?rev=<sha>` of the same commit as two
   sources, and it links both copies of the crates. Thus a consumer that pins
   arm-risc0 in one way cannot share types with a crate that pins it in the
   other way. The integration tests of the SPL token forwarder depend on
   `transfer_library` and on the harness of the adapter. Thus these two must
   take arm-risc0 from the same source.

   The guests depend on their witness crates through a path. Cargo resolves the
   `{ workspace = true }` dependencies of those crates against the repository
   root. Thus the pin at the root also applies to the guests. When only the host
   needs a newer arm-risc0, put that requirement in `transfer_library`, which no
   guest links, and leave the root pin as it is. Do not regenerate
   a lockfile without a check (invariant 3). The committed lockfiles fix every
   version that the guest builds with.

2. **A change to the source id of a git dependency rotates the VK.** Cargo
   derives the metadata hash of each crate from its package id. The package id
   includes the git URL, the branch or tag, and the rev. These changes all
   change the metadata hashes of the crates from that source:

   - a pin that moves from a branch to a tag
   - a pin that moves from a rev to a branch
   - a pin that moves to a newer rev

   The changed hashes change the compiled code, also when the source of the
   crates is byte-identical. A change of version has the same effect. Plan
   each such pin change as a rotation with its own `VK_HISTORY.md` row.

3. **Commit every lockfile (the root lockfile and the lockfile of each guest).
   Each lockfile must have the sources that the manifest names, and transitive
   versions that compile with the guest toolchain.** The Solana clients come
   from crates.io. After you change a pin, lock that dependency again in each
   lockfile, and do not change the other versions. `cargo fetch` resolves only
   what the manifest changed:

   ```bash
   # root / host lock
   cargo fetch
   # guest locks
   (cd transfer_circuit && cargo fetch)
   (cd emergency_migrating_transfer_circuit && cargo fetch)
   ```

   The guests link no Solana client. Each witness crate declares the wire
   formats that its circuit commits (`src/wire.rs`). The tests of the libraries
   compare these formats with the clients of the adapter and the forwarder.
   Only the host uses these clients. Thus a change to a client pin never
   changes a VK. CI fails if a client is in a guest lockfile.

   Do **not** run `cargo update` without a check of what it changes. The host
   cargo can resolve transitive dependencies to versions that the pinned guest
   toolchain cannot build. The committed lockfile is part of the reproducible
   input, so it must be in the commit.

4. **Do not use `trim-paths`, a nightly toolchain or a custom native build.**
   The container already normalizes the paths. A native build gives a VK that
   the standard tool cannot reproduce.

## Verify a VK before you use it

1. Build twice. Make sure that the two image IDs are identical.
2. Build from a checkout at a different absolute path. Make sure that the image
   ID is identical.
3. Set the VK in `src/lib.rs` of the library.
4. Copy the ELF to `elf/<guest>.bin` of the library.
5. Add the row to `VK_HISTORY.md` of the library.
