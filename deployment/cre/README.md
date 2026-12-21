# CRE forwarder governance on Aptos

These changesets put the two Aptos CRE forwarders under a dedicated MCMS:
- `platform`, the **zone-a** primary forwarder;
- `platform_secondary`, the **zone-b** secondary forwarder.

Each forwarder package includes `mcms_migration`. Its `init_module` runs when the package is published, or when an upgrade first adds the module, and calls `forwarder::register_mcms_entrypoint`. MCMS then acts on the forwarder through `forwarder::mcms_entrypoint` as the forwarder's MCMS owner account, `mcms_registry::get_registered_owner_address(F)`. The entrypoint dispatches `set_config`, `clear_config`, `transfer_ownership` and `accept_ownership`.

**MCMS must be deployed at the package's `mcms` named address before the forwarder is published or upgraded**, because `init_module` calls into it.

## Datastore refs

| type | version | qualifier | written by |
|---|---|---|---|
| `AptosForwarder` | 1.0.0 | `zone-a` / `zone-b` | `DeployForwarders`, or imported for existing forwarders (`catalog_create_address` pipeline); read by every changeset |
| `AptosManyChainMultisig` | 1.0.0 | `CLLCRE` (default) | `DeployCREMCMS` |

## Lifecycle

| # | changeset | mode | notes |
|---|---|---|---|
| 1 | `DeployCREMCMS` | direct deploy + proposal | Deploys and configures MCMS and transfers ownership to itself. The proposal accepts that ownership and sets the min delay. **Execute it before step 2.** |
| 2a | `DeployForwarders` | direct | New forwarders. Publishes `platform` (zone-a) or `platform_secondary` (zone-b), one zone per run, with the deployer key, compiled against the MCMS from `Qualifier`, and records the `AptosForwarder` refs. Owner defaults to the deployer. |
| 2b | `UpgradeForwarder` | direct, or MCMS | Existing forwarders. Upgrading to code with `mcms_migration` registers the entrypoint. A code object already registered through `RegisterForwarderCodeObjects` keeps its registration and owner account. |
| 3 | `TransferForwarderOwnership` | direct, or MCMS | **Direct:** the deployer proposes `To`, which defaults to each forwarder's MCMS owner account. A native multisig owner (prod) proposes it with its own tooling. **MCMS:** hands a forwarder back out through the entrypoint; `To` is required. |
| 4 | `AcceptForwarderOwnership` | MCMS, or direct | **MCMS:** the forwarder's MCMS owner account accepts through the entrypoint; it must be the pending owner. **Direct:** the deployer accepts. |
| 5 | `SetForwarderConfig` / `ClearForwarderConfig` | direct, or MCMS | **Direct** while the deployer owns the forwarder. **MCMS** once its MCMS owner account does. |

The mode is chosen by `MCMS`: leave it unset to send directly with the deployer key, or set it to a `TimelockConfig` to build a proposal. Each changeset checks that the forwarder's on-chain owner matches the chosen mode, so a run in the wrong mode fails in preconditions, before anything is sent or proposed. MCMS mode also requires the forwarder to have `mcms_migration`.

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

# 3. Deployer-owned forwarders -> their MCMS owner accounts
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
- **Migration:** `integration-tests/forwarder`. It takes a forwarder from the open-registration code (`contracts/platform/legacy`) through the register freeze, MCMS code-object registration, the upgrade to the current code, `migrate_to_v3`, and the handover to MCMS.

## Forwarder code objects (upgrade authority)

Each forwarder package is published to a code object. **Whoever owns that object can upgrade the forwarder, which bypasses every owner check.** Forwarder *state* ownership (config) and *code object* ownership (upgrades) are separate and are handed over separately, but both end at the same MCMS owner account:

| | State ownership (config) | Code object (upgrades) |
|---|---|---|
| Moved by | `forwarder::transfer_ownership` + `accept_ownership` | `0x1::object::transfer` |
| MCMS-side owner | `get_registered_owner_address(F)` | `get_preexisting_code_object_owner_address(F)`, the same address |
| Changesets | `TransferForwarderOwnership` / `AcceptForwarderOwnership` | `RegisterForwarderCodeObjects`, `TransferForwarderCodeObject`, `ExecuteForwarderCodeObjectTransfer` |

On Aptos an object transfer is always **one step**: the current owner signs `object::transfer` and the object moves immediately. There is no accept on Aptos. The two directions still look different, because of who can sign and what `mcms_registry` checks.

### Into MCMS (deployer key or native multisig → MCMS)

1. The forwarder must be registered with MCMS: either by publishing or upgrading to code with `mcms_migration`, or through an MCMS proposal running `mcms_registry::create_owner_for_preexisting_code_object(F)` (`RegisterForwarderCodeObjects`, only for code without `mcms_migration`). Either way the registration creates the owner account inside MCMS and records `F` → owner. It does not need the object yet.
2. The current owner signs `0x1::object::transfer_call(F, get_preexisting_code_object_owner_address(F))`. The object moves immediately; nothing needs accepting.

Registering first means the object never sits at an address nobody can sign for.

Upgrades then go through MCMS proposals: `mcms_deployer::stage_code_chunk*`, ending with `stage_code_chunk_and_upgrade_object_code(F)`. The package's `upgrade_policy` is `compatible`, so public function signatures and existing struct layouts must not change.

Check: `mcms_registry::is_owned_code_object(F)` returns true.

### Out of MCMS (MCMS → deployer key)

The object is held by an account whose signer only `mcms_registry` can produce. `mcms_registry` wraps the one-step transfer in a three-step flow, so that the new owner has to prove it controls the destination:

1. MCMS proposal: `mcms_registry::transfer_code_object(F, <new owner>)` (`TransferForwarderCodeObject`).
2. **The new owner** signs `mcms_registry::accept_code_object(F)` directly.
3. MCMS proposal: `mcms_registry::execute_code_object_transfer(F, <new owner>)` (`ExecuteForwarderCodeObjectTransfer`). It must name the same new owner as step 1 (`E_NEW_OWNER_MISMATCH`), and it fails unless step 2 happened (`E_TRANSFER_NOT_ACCEPTED`).

This requires `F` to be registered and held by its registered owner, with ungated transfer allowed. The registration stays afterwards. To hand the object back to MCMS later, one `object::transfer_call(F, get_preexisting_code_object_owner_address(F))` is enough; registering again would abort with `E_OWNER_ALREADY_REGISTERED`.

### Pitfall: wrong destination

Sending the code object anywhere other than `get_preexisting_code_object_owner_address(F)` leaves it **un-upgradable** through MCMS:
- `transfer_code_object` and `execute_code_object_transfer` require the registered owner to hold the object;
- `mcms_deployer` signs upgrades only as the registered owner.

This happened to the staging zone-b forwarder (`0xf1099f13…2fdd3`, held by `0xd5ad6579…e6f6`); recovering it needs a redeploy.

## Status

Staging zone-a (`0x516e771e…f9c99`, staging MCMS `0x71a4f21e…6d34`, registered owner `0x31121c0c…5d34`): done.
- [x] State moved to the deployer (`transfer_ownership(deployer)`, then the deployer's `forwarder::accept_ownership`).
- [x] Code object moved to the deployer (`TransferForwarderCodeObject`, deployer `accept_code_object`, `ExecuteForwarderCodeObjectTransfer`).
- [x] Deployer upgraded to the new code; `init_module` reused the existing registration. It runs an earlier revision that also records transmission sequence numbers, so the current code (which drops them) is not a compatible upgrade for it.
- [x] `migrate_to_v3` for the staging receivers (data-feeds registry and canary); `DispatcherV2` is empty.
- [x] Deployer `transfer_ownership(0x31121c0c…)`, then `AcceptForwarderOwnership` through MCMS.
- [x] Deployer `object::transfer_call(0x516e…, 0x31121c0c…)`; `is_owned_code_object` is true and reports land.

Staging zone-b: code object frozen at `0xd5ad6579…e6f6`; redeploy.

Prod (`data-feeds-cre-prod`):
- [ ] Deploy a prod MCMS on aptos-testnet and aptos-mainnet, and register the pipelines with a prod signer profile.
- [ ] Per forwarder: the native multisig upgrades to the current code.
- [ ] Per forwarder: list its registered receivers by reading the `DispatcherV2.address_to_typeinfo` SmartTable buckets (`POST /tables/{handle}/item`), then call `migrate_to_v3` for them (one address per transaction if a bucket is large).
- [ ] Per forwarder: verify `is_migrated_to_v3` for every receiver and that `DispatcherV2` is empty, then confirm reports still land for each receiver.
- [ ] Per forwarder: the native multisig sends `transfer_ownership(get_registered_owner_address(F))` and `object::transfer_call(F, same address)`; MCMS accepts state ownership (`AcceptForwarderOwnership`).
