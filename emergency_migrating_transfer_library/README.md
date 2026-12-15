# emergency_migrating_transfer_library

`emergency_migrating_transfer_library` is the proving API for the host of the
emergency-migrating logic of the AnomaPay Solana token-transfer resource. It is
the port of `anomapay_emergency_migrating_erc20_library` from the EVM ERC20
resource.

## `EmergencyMigratingTransferLogic`

`EmergencyMigratingTransferLogic` holds an
`EmergencyMigratingTokenTransferWitness`. It implements ARM's `LogicProver`
with the guest of this logic.

Each `TransferLogic` flow converts into it (`From<TransferLogic>`). Thus the
builders of `transfer_library` also build the wraps and unwraps of this logic,
for example `wrap::<EmergencyMigratingTransferLogic>(..)`. In this logic, the
owner of a consumed persistent resource signs under
`EMERGENCY_MIGRATING_AUTH_SIGNATURE_DOMAIN`.

`migrate_resource_logic` builds the trigger of a migration.

## Actions

`action::migrate` builds a migration from the entries and the new owner. The
migration consumes an ephemeral trigger resource. It creates a resource of this
logic for the owner, which holds the total of the batch. These two resources
are a `transfer_library` `Deposit`. `Migrate::action` gives a
`TransferAction<EmergencyMigratingTransferLogic>`.

## Guest artifacts

`EMERGENCY_MIGRATING_TOKEN_TRANSFER_ELF` is the prebuilt guest
(`elf/emergency-migrating-token-transfer-guest.bin`).
`EMERGENCY_MIGRATING_TOKEN_TRANSFER_ID` is its RISC0 image ID.
[`VK_HISTORY.md`](VK_HISTORY.md) records each change to the ID. Build the guest
as [`transfer_library/BUILDING_THE_VK.md`](../transfer_library/BUILDING_THE_VK.md)
tells you.
