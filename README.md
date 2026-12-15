# Aptos

Development and test instructions for the Chainlink Aptos integration.

## Prerequisites

- Go 1.27.3 or later. See `.tool-versions` and the `go.mod` files.
- Docker. The integration tests start Aptos and EVM containers.
- Aptos CLI on `PATH`, or set `APTOS_CLI` to the binary path. CI uses version 9.1.0. The Move tests, the bindings tests, and the integration tests use the CLI.

On macOS, the Nix development shell does not include the Aptos CLI. Install the CLI separately. See `NOTES.md`.

## Tests

Run the commands from the repository root unless a command says otherwise.

### Move contract tests

```bash
make move-test
```

`make move-test` runs `contracts/scripts/test.sh`. The script runs `aptos move test` for each package with a `Move.toml` file. It skips vendored packages.

### Go tests by module

| Module | Command |
| ------ | ------- |
| Repository root | `go test ./...` |
| `codec` | `go -C codec test ./...` |
| `deployment` | `go -C deployment test -count=1 -p=1 ./...` |
| `integration-tests` | See [Integration tests](#integration-tests). |
| `scripts/on-chain-data` | `go -C scripts/on-chain-data test ./...` |

The root module includes the `relayer` and `bindings` packages. The `bindings` tests call the Aptos CLI to compile Move packages.

### Relayer integration tests

The relayer integration tests need PostgreSQL and the `integration` build tag:

```bash
export TEST_DB_URL=postgres://user:pass@localhost:5432/testdb_test
cd relayer
go test -count=1 -p=1 -tags=integration ./...
```

Tests that need the database skip when `TEST_DB_URL` is not set.

### Integration tests

The `integration-tests` module contains the CCIP and deployment tests. The tests use the Chainlink Testing Framework (CTF) and start Docker containers. Start Docker before you run the tests. The tests also call the Aptos CLI to compile Move packages.

Run the CCIP test:

```bash
cd integration-tests
go test ./ccip -timeout 10m -v
```

Run the deployment tests:

```bash
cd integration-tests
go test -p=1 -timeout=30m ./deployment/...
```

The tests do not use the local stack from `NOTES.md`. They do not need a `.env` file.

### Test helper CLI

To run CCIP operations against a local Aptos node manually, use the test helper CLI:

```bash
cd integration-tests
go run ./cmd ccip deploy --help
```

The default RPC URL is `http://localhost:8080/v1`. The default faucet URL is `http://localhost:8081/`. See `integration-tests/cmd/README.md`.

## Local development stack

`NOTES.md` describes the local stack: Aptos devnet, geth, PostgreSQL, Chainlink core nodes, and workflows. The setup scripts are in `scripts/`.

Copy `.example.env` to `.env` and set the values before you start the stack. `scripts/core.sh` loads `.env`.

## Custom Chainlink core revisions on pull requests

To test a pull request with a custom Chainlink core revision, add the revision to the PR body in this format:

```text
core ref: <sha-or-branch>
```

For example, `core ref: develop`. If the PR body has no override, the CCIP EVM-to-Aptos workflow uses the `develop` branch of `smartcontractkit/chainlink`.
