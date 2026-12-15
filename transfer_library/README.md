# transfer_library

`transfer_library` is the proving API for the host of the AnomaPay Solana
token-transfer resource. It builds the witnesses of wraps, unwraps and
transfers, and it embeds the guest that proves them.

## `TransferLogic`

`TransferLogic` holds a `TokenTransferWitness` and implements ARM's
`LogicProver`. Thus `logic.prove(proof_type)` gives a `LogicVerifier` for the
resource. Each constructor builds the witness for one supported flow:

| Constructor | Resource | Flow |
|---|---|---|
| `consume_persistent_resource_logic` | consumed persistent | spend a shielded resource (owner signature) |
| `create_persistent_resource_logic` | created persistent | mint a shielded resource (encrypted payload) |
| `mint_resource_logic_with_wrap_auth` | consumed ephemeral | wrap SPL tokens (Ed25519 authorization) |
| `burn_resource_logic` | created ephemeral | unwrap SPL tokens to a recipient |

## Actions

`action::wrap`, `action::unwrap` and `action::transfer` build the resources of
a flow from its keys and terms. Each flow consumes one resource and creates one
resource:

| Flow | Consumed resource | Created resource |
|---|---|---|
| wrap | an ephemeral resource | a shielded resource of the owner |
| unwrap | a shielded resource | an ephemeral resource for the recipient |
| transfer | a shielded resource | a shielded resource for the recipient, with the label and the quantity of the transfer |

A transfer identifies its recipient by the public keys of the recipient
(`Recipient`). `Owner::recipient` gives this value.

Each flow is of a logic `L`. `L` is `TransferLogic` or a logic that extends it,
for example `wrap::<TransferLogic>(..)`. The resources of the flow carry the
verifying key of `L`, and the witnesses of the flow are of type `L`.

The resources of a wrap are a `Deposit`. A `Deposit` is the pair of resources
that each call has that brings a quantity into the shielded pool.

The created resource of a flow exists only in the layout of its action,
because the layout sets its nonce. Read the created resource from the layout.

### Build an action

1. Give the resources of one or more flows to `Layout::new`, in the order
   that you want. For each flow, `resources()` gives the consumed resource
   first and then the created resource. This order is the order of the
   resources in the compliance instance and the order of the forwarder calls.
   The layout gives the laid-out resources (`resources()`) and the action tree
   root over their tags (`root()`).

   `Layout::new` sets the nonce of each created resource. Two values give the
   nonce: the index of the resource among the created resources, and the
   nullifiers of the consumed resources.
2. Sign the action tree root. The owners and the users sign it, in the same
   process or in a different one. `Wrap::signed_message` gives the text that
   the wallet of the user signs for that root.
3. Make the logic witnesses. For each flow, call `logic_witnesses` with the
   laid-out created resource, the root and the signature over the root.
4. Give the logic witnesses to `Layout::action`, in the order of the layout.
   It returns a `TransferAction<L>`. This value holds the compliance witness
   and the logic witnesses.
5. Prove the `TransferAction<L>`. `TransferAction::prove` proves it in the same
   process and gives a balanced transaction. A caller with its own prover (for
   example a proving queue or a mock prover) can prove the witnesses instead.

`Wrap::action`, `Unwrap::action` and `Transfer::action` do steps 1, 3 and 4 for
an action that contains only that flow. Give them the signature over the root
of the flow's `layout()`.

## Guest artifacts

`TOKEN_TRANSFER_ELF` is the prebuilt guest (`elf/token-transfer-guest.bin`).
`TOKEN_TRANSFER_ID` is its RISC0 image ID, which is the logic reference of the
resource. [`VK_HISTORY.md`](VK_HISTORY.md) records each change to the ID. CI
refuses an ID that `VK_HISTORY.md` does not record.

## Tests

`src/test.rs` proves each flow against the embedded guest. For fast proofs
that are not cryptographic, set `RISC0_DEV_MODE=1`.
