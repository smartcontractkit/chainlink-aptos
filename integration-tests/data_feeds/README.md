# Data Feeds MCMS migration test

Run from the repository root:

```sh
contracts/data-feeds/scripts/test_registry_mcms_migration_e2e.sh
```

The script needs Docker, the Aptos CLI, Go, curl, and Git. It starts an isolated
Aptos local node and faucet, then removes that container on exit. It keeps the
node log in the temporary directory printed at exit. It does not use an Aptos
account profile or connect to a public network.

The default ports are 18080 (node) and 18081 (faucet). Set
`APTOS_LOCAL_NODE_PORT` and `APTOS_LOCAL_FAUCET_PORT` to use other ports.
Set `APTOS_LOCAL_IMAGE` to test another Aptos node image.

The test builds the pre-MCMS Data Feeds package from commit
`c0b9fb2dd3aa17e0d099dda64d18cc109d46aceb`. This baseline already supports
both Forwarders. The commit must be present in the local Git clone. Set
`DATA_FEEDS_BASELINE_REF` to test another compatible baseline.

The test checks:

- MCMS deployment and self-ownership through a signed proposal.
- A signed Forwarder report before the upgrade.
- An in-place upgrade to the current Data Feeds package with registration enabled.
- Preservation of feed data and automatic registration from the new initializer.
- Registry and Router ownership acceptance through signed MCMS proposals.
- Code object ownership transfer and rejection of old-owner administrative calls.
- All supported feed configuration calls through MCMS.
- Signed reports through both Forwarders after the ownership transfer.
- A later upgrade through `mcms_deployer`, with feed data preserved.
- Registry and Router ownership transfer back through MCMS.

MCMS uses a one-signer bypasser configuration in this local test. This exercises
signature checks, Merkle proofs, timelock bypass dispatch, and contract callbacks.
It does not test a production signer quorum or a scheduled proposal delay.

The test uses `#[test_only]` dispatch helpers in `platform::forwarder` and
`platform_secondary::forwarder`. They are not part of the deployed Forwarder
bytecode.

The report fixtures are in `testdata/reports.json`.

To use an existing local node:

```sh
cd integration-tests
DATA_FEEDS_MCMS_E2E=1 \
APTOS_LOCAL_NODE_URL=http://127.0.0.1:18080/v1 \
APTOS_LOCAL_FAUCET_URL=http://127.0.0.1:18081 \
CGO_ENABLED=0 go test ./data_feeds -run '^TestMCMSMigration$' -count=1 -v -timeout 30m
```

The test accepts loopback URLs only. Without `DATA_FEEDS_MCMS_E2E=1`, it skips
the migration.

## Production notes

- Compile the upgrade with `mcms_register_entrypoints=0x1`. The new module
  initializer runs once. If the upgrade uses `0x0`, the entrypoints are not
  registered, and a later upgrade cannot register them without adding another
  module.
- MCMS must be deployed at the address used for the `mcms` named address before
  the Data Feeds upgrade. This also applies to fresh deployments on new
  networks.
- This test covers the in-place upgrade path. It does not cover a fresh
  deployment with registration enabled. Verify that path manually on a new
  network.
- `bindings/data_feeds.Compile` and `DeployToObject` changed signature. Update
  downstream callers before the binding update is released.
