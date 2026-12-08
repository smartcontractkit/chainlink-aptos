# Data Feeds MCMS tests

`TestMCMSMigration` starts with the pre-MCMS package in
`contracts/data-feeds/legacy/data-feeds-pre-mcms-c0b9fb2`. It deploys that package,
upgrades it to the current package, and tests the complete MCMS migration.

`TestMCMSFreshDeployment` publishes the current package to a new code object and
tests MCMS control of the fresh deployment.

Each test starts its own local node.

## Run with an isolated local node

Prerequisites: Docker, the Aptos CLI, and Go. Start the Docker engine before the
test. The test starts an Aptos local node and faucet, then removes the container
on exit. It does not use an Aptos account profile or connect to a public network.

Run from the repository root:

```sh
cd integration-tests
DATA_FEEDS_MCMS_E2E=1 CGO_ENABLED=0 go test ./data_feeds \
  -run '^TestMCMS(Migration|FreshDeployment)$' -count=1 -v -timeout 30m
```

The test selects available host ports. Set `APTOS_LOCAL_NODE_PORT` and
`APTOS_LOCAL_FAUCET_PORT` to use fixed ports. Set `APTOS_LOCAL_IMAGE` to test
another Aptos node image. On failure, the test prints the node logs.

## Run against an existing local node

Set both URLs to use an existing node instead of starting a container:

```sh
cd integration-tests
DATA_FEEDS_MCMS_E2E=1 \
APTOS_LOCAL_NODE_URL=http://127.0.0.1:18080/v1 \
APTOS_LOCAL_FAUCET_URL=http://127.0.0.1:18081 \
CGO_ENABLED=0 go test ./data_feeds -run '^TestMCMS(Migration|FreshDeployment)$' -count=1 -v -timeout 30m
```

The test accepts loopback URLs only. Without `DATA_FEEDS_MCMS_E2E=1`, it skips
the migration. The test does not remove a node that was started separately.

## Coverage

Both tests check:

- MCMS deployment and self-ownership through a signed proposal.
- Automatic entrypoint registration by `mcms_migration::init_module`.
- Registry and Router ownership acceptance through signed MCMS proposals.
- Feed configuration through MCMS and a signed Forwarder report.

`TestMCMSMigration` also checks:

- Deployment of the legacy Data Feeds package and a signed report before the
  upgrade.
- An in-place upgrade to the current package, with feed data preserved.
- Code object ownership transfer and rejection of old-owner administrative calls.
- All supported feed configuration calls through MCMS.
- Signed reports through both Forwarders after the ownership transfer.
- A later upgrade through `mcms_deployer`, with feed data preserved.
- Registry and Router ownership transfer back through MCMS.

MCMS uses a one-signer bypasser configuration in these local tests. This
exercises signature checks, Merkle proofs, timelock bypass dispatch, and contract
callbacks. It does not test a production signer quorum or a scheduled proposal
delay. The report fixtures are in `testdata/reports.json`.

## Production notes

- MCMS must be deployed at the address used for the `mcms` named address before
  the Data Feeds upgrade or a fresh publish. Otherwise the publish aborts.
- After a successful upgrade, `mcms_migration::init_module` does not run again.
- `bindings/data_feeds.Compile` and `DeployToObject` changed signature. Update
  downstream callers before the binding update is released.
