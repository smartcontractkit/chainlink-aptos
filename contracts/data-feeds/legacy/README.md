# Data Feeds legacy packages

Each directory is an immutable package fixture for a migration test.

## `data-feeds-pre-mcms-c0b9fb2`

Pre-MCMS Data Feeds package from commit
`c0b9fb2dd3aa17e0d099dda64d18cc109d46aceb`. The Move sources match that commit
exactly. The manifest differs only in the relative paths to `platform` and
`platform_secondary`.

`TestMCMSMigration` publishes this package, configures it, and upgrades it to
the current package. Do not modify this fixture. Add a new directory with a new
identifier for each later migration baseline.
