# Legacy forwarder packages

Earlier versions of `ChainlinkPlatform`, kept so integration tests can reproduce the upgrade path
of deployed forwarders. Not deployed by any changeset.

| Package | Source | What it is |
|---|---|---|
| `register-open` | `734c168` | `storage::register` writes `DispatcherV2` (SmartTable) and is open to anyone. |
| `register-frozen` | `dc0e9e8` | The register freeze live on production forwarders: `register` aborts (0xC0003). |
| `receiver` | test only | A minimal receiver compiled against `register-open`, so it registers into `DispatcherV2`. |
