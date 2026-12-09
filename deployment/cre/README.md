# CRE forwarder governance on Aptos

These changesets put the two Aptos CRE forwarders under a dedicated MCMS:
- `platform`, the **zone-a** primary forwarder;
- `platform_secondary`, the **zone-b** secondary forwarder.

They do this through `forwarder_mcms_adapter` (`contracts/forwarder_mcms_adapter`). Once MCMS governs the forwarders, the same changesets configure them through MCMS proposals.

## Datastore refs

| type | version | qualifier | written by |
|---|---|---|---|
| `AptosForwarder` | 1.0.0 | `zone-a` / `zone-b` | `DeployForwarders`, or imported for existing forwarders (`catalog_create_address` pipeline); read by every changeset |
| `AptosManyChainMultisig` | 1.0.0 | `CLLCRE` (default) | `DeployCREMCMS` |
| `AptosForwarderMcmsAdapter` | 1.0.0 | `CLLCRE` | `DeployForwarderAdapter` |
| `AptosForwarderMcmsAdapterOwner` | 1.0.0 | `CLLCRE` | `DeployForwarderAdapter`. This is the adapter's MCMS owner account, and the address both forwarders are handed to. |

## Lifecycle

| # | changeset | mode | notes |
|---|---|---|---|
| 0 | `DeployForwarders` | direct | Deploys `platform` (zone-a) and/or `platform_secondary` (zone-b) with the deployer key and records the `AptosForwarder` refs. Owner defaults to the deployer. Not needed for forwarders that already exist; import those with `catalog_create_address` instead. |
| 1 | `DeployCREMCMS` | direct deploy + proposal | Deploys and configures MCMS and transfers ownership to itself. The proposal accepts that ownership and sets the min delay. **Execute it before step 2.** |
| 2 | `DeployForwarderAdapter` | proposal | Publishes the adapter through `mcms_deployer`, compiled against the zone-a/zone-b forwarders. Requires MCMS to own itself. Logs and records the adapter owner account. |
| 3 | `TransferForwarderOwnership` | direct, or MCMS | **Direct:** the deployer, which owns the forwarders, proposes `To`. `To` defaults to the adapter owner, which is the staging handover. A native multisig owner (prod) proposes the adapter owner with its own tooling instead. **MCMS:** hands forwarders back out; `To` is required. |
| 4 | `AcceptForwarderOwnership` | MCMS, or direct | **MCMS:** the adapter owner accepts; the pending owner must be the adapter owner. **Direct:** the deployer accepts. |
| 5 | `SetForwarderConfig` / `ClearForwarderConfig` | direct, or MCMS | **Direct** while the deployer owns the forwarder. **MCMS** once the adapter owner does. |

The mode is chosen by `MCMS`: leave it unset to send directly with the deployer key, or set it to a `TimelockConfig` to build a proposal. Each changeset checks that the forwarder's on-chain owner matches the chosen mode, so a run in the wrong mode fails in preconditions, before anything is sent or proposed.

`SetForwarderConfig` takes the DON's node IDs and looks up each node in the job distributor:
- Node IDs can be CSA keys, `p2p_…` peer IDs, or `node_…` JD IDs; all entries must use the same form.
- Each node's Aptos OCR2 onchain signing key (ed25519) for that chain becomes an oracle.
- Bootstrap nodes are skipped.
- The forwarder's bounds are enforced: at least `3F+1` and at most 31 signers.

## Example inputs

```yaml
# 1. Deploy the CRE MCMS
chainSelector: 743186221051783445 # aptos-testnet
mcms:
  proposer:  { quorum: 1, signers: ["0x..."], groupSigners: [] }
  bypasser:  { quorum: 1, signers: ["0x..."], groupSigners: [] }
  canceller: { quorum: 1, signers: ["0x..."], groupSigners: [] }
  timelockMinDelay: 0
timelockConfig: { mcmsAction: schedule, minDelay: 0s }

# 3. Staging handover (deployer-owned forwarders) -> adapter owner
chainSelector: 743186221051783445

# 4. MCMS accepts both forwarders
chainSelector: 743186221051783445
mcms: { mcmsAction: schedule, minDelay: 0s }

# 5. Set a DON config on zone-a through MCMS
chainSelector: 743186221051783445
zone: zone-a
don: { id: 1, configVersion: 1, f: 1, nodeIDs: ["<csa key>", "..."] }
mcms: { mcmsAction: schedule, minDelay: 0s }
```

## Tests

- **Unit:** `go test ./cre/` in `deployment`, covering signer resolution, zones, and validation.
- **Lifecycle:** `integration-tests/deployment/cre`. It runs the whole flow on an Aptos localnet, which needs Docker and the Aptos CLI.

## Forwarder code objects (upgrade authority)

Each forwarder package is published to a code object. **Whoever owns that object can upgrade the forwarder, which bypasses every owner check.** Forwarder *state* ownership (config) and *code object* ownership (upgrades) are separate and are handed over separately:

| | State ownership (config) | Code object (upgrades) |
|---|---|---|
| Moved by | `forwarder::transfer_ownership` + `accept_ownership` | `0x1::object::transfer` |
| MCMS-side owner | `adapter::mcms_owner_address()` | `mcms_registry::get_preexisting_code_object_owner_address(F)`, a **different** address |
| Changesets | `TransferForwarderOwnership` / `AcceptForwarderOwnership` | not yet implemented (see TODO) |

On Aptos an object transfer is always **one step**: the current owner signs `object::transfer` and the object moves immediately. There is no accept on Aptos. The two directions still look different, because of who can sign and what `mcms_registry` checks.

### Into MCMS (deployer key or native multisig → MCMS)

1. An MCMS proposal runs `mcms_registry::create_owner_for_preexisting_code_object(F)` (`RegisterForwarderCodeObjects`). **This is a registration, not an accept:** it creates the owner `get_preexisting_code_object_owner_address(F)` as a resource account inside MCMS and records `F` → owner, so `mcms_deployer` can later sign upgrades of `F`. It does not need the object yet.
2. The current owner signs `0x1::object::transfer_call(F, get_preexisting_code_object_owner_address(F))`. The object moves immediately; nothing needs accepting.

Registering first means the object never sits at an address nobody can sign for. The reverse order also works, as long as the registration follows the transfer.

Upgrades then go through MCMS proposals: `mcms_deployer::stage_code_chunk*`, ending with `stage_code_chunk_and_upgrade_object_code(F)`. The package's `upgrade_policy` is `compatible`, so public function signatures and existing struct layouts must not change.

Check: `mcms_registry::is_owned_code_object(F)` returns true.

### Out of MCMS (MCMS → deployer key)

The object is held by an account whose signer only `mcms_registry` can produce. `mcms_registry` wraps the one-step transfer in a three-step flow, so that the new owner has to prove it controls the destination:

1. MCMS proposal: `mcms_registry::transfer_code_object(F, <new owner>)`.
2. **The new owner** signs `mcms_registry::accept_code_object(F)` directly.
3. MCMS proposal: `mcms_registry::execute_code_object_transfer(F, <new owner>)`. It must name the same new owner as step 1 (`E_NEW_OWNER_MISMATCH`), and it fails unless step 2 happened (`E_TRANSFER_NOT_ACCEPTED`).

This requires `F` to be registered and held by its registered owner, with ungated transfer allowed. The registration stays afterwards. To hand the object back to MCMS later, one `object::transfer_call(F, get_preexisting_code_object_owner_address(F))` is enough; registering again would abort with `E_OWNER_ALREADY_REGISTERED`.

### Pitfall: wrong destination

Sending the code object to `adapter::mcms_owner_address()` instead of `get_preexisting_code_object_owner_address(F)` leaves it **un-upgradable**:
- `F` is not registered;
- the registry can only register `F` to a fresh derived account, never to the adapter's owner;
- `transfer_code_object` and `execute_code_object_transfer` require the registered owner to hold the object.

Recovering needs an MCMS upgrade of the adapter that moves the object to the right address. This happened to the staging zone-b forwarder (`0xf1099f13…2fdd3`, held by `0xd5ad6579…e6f6`).

### Status

Built (changesets in this package, pipelines in chainlink-deployments `data-feeds-cre-staging`):
- [x] `RegisterForwarderCodeObjects` (pipeline `aptos_forwarder_register_code_objects`): an MCMS proposal running `create_owner_for_preexisting_code_object(F)` per zone.
  - **Preconditions:** MCMS owns itself; `F` hosts the zone's package; `F` is not yet registered.
  - **No transfer needed first.** Register first, then transfer, so the object never sits at an address MCMS cannot sign for.
  - **Log:** each zone's `codeObjectOwner`, the `transfer_call` target.
- [x] `UpgradeForwarder` (pipeline `aptos_forwarder_upgrade`): compiles the zone's package from this repository at the forwarder's address, then upgrades it in one of two modes:
  - **MCMS mode** (`mcms` set): proposes `CreateChunksAndStage(…, &F)`, with a staging-area cleanup if needed. Preconditions: MCMS owns itself; `is_owned_code_object(F)` is true.
  - **Direct mode** (`mcms` unset): the deployer upgrades directly (`bind.UpgradePackageToObject`, chunked through LargePackages when large). Precondition: the deployer owns the code object. A native-multisig owner upgrades with its own tooling.
  - **Upgrade policy is compatible:** keep public signatures and struct layouts.
  - **Testing the path:** re-publishing unchanged code is a valid upgrade (`upgrade_number` +1).
- [x] Integration test (`integration-tests/deployment/cre`): register → deployer `transfer_call` → `is_owned_code_object` → MCMS upgrade (`upgrade_number` 0 → 1, state kept, config still set through MCMS); direct upgrade of a deployer-owned forwarder. Refusals: registering twice, an MCMS upgrade of an unregistered forwarder, a direct upgrade of an MCMS-owned forwarder.

Not built: moving a code object back out of MCMS. Only needed to test or perform a hand-back; until then, the calls can be proposed manually.
- [ ] `TransferForwarderCodeObject`: an MCMS proposal running `mcms_registry::transfer_code_object(F, to)`. Preconditions: `F` is registered, held by its registered owner, and allows ungated transfer.
- [ ] `accept_code_object(F)`: the new owner's own transaction (gauntlet), so no changeset.
- [ ] `ExecuteForwarderCodeObjectTransfer`: an MCMS proposal running `mcms_registry::execute_code_object_transfer(F, to)`. Preconditions: a pending transfer to `to` exists and has been accepted; `to` must match the first step.
- [ ] Pipelines for both (resolver, `manager.Register`, `pipelines.go`, one input per PR), and an integration test: hand out (transfer → accept → execute), then hand back with one `transfer_call` (the registration remains, so no re-registration).

Staging run (zone-a `0x516e771e…f9c99`, staging MCMS `0x71a4f21e…6d34`):
- [ ] Run `aptos_forwarder_register_code_objects` (zone-a) and execute the proposal. The log's `codeObjectOwner` should be `0x31121c0cc7a8a3f332a3f33178fbbf5360a08a12bb44ec9c79ac40c26ff65d34`.
- [ ] The current owner signs `object::transfer_call(0x516e…, 0x31121c0c…5d34)`; then check `is_owned_code_object(0x516e…)` is true.
- [ ] Run `aptos_forwarder_upgrade` (zone-a) and execute. `upgrade_number` should go from 0 to 1, and reports should keep landing.
- [ ] Zone-b: decide whether to leave its code object frozen or recover it through an adapter upgrade.

Prod (`data-feeds-cre-prod`):
- [ ] Register the Aptos pipelines for aptos-testnet and aptos-mainnet, with a prod MCMS signer profile.
- [ ] Compute `get_preexisting_code_object_owner_address(F)` against the **prod** MCMS for each prod forwarder, after that MCMS is deployed.
- [ ] Handover order per forwarder:
  1. MCMS registers the code objects.
  2. The native multisig sends `transfer_ownership(adapter owner)` and `object::transfer_call(F, preexisting owner)`.
  3. MCMS accepts state ownership.
