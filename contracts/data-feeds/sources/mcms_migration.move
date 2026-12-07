/// Registers the Registry and Router MCMS entrypoints when this module is added
/// to an existing Data Feeds package during an upgrade.
///
/// Aptos calls `init_module` for a newly added module. That call is the only
/// point where the original `@data_feeds` signer is available outside the
/// initial deployment. The signer is necessary for
/// `mcms_registry::register_entrypoint`.
///
/// On a fresh publish, this `init_module` also runs. MCMS must therefore be
/// deployed at `@mcms` before the package is published.
module data_feeds::mcms_migration {
    use std::error;
    use std::signer;

    use data_feeds::registry;
    use data_feeds::router;

    const ENOT_OWNER: u64 = 1;

    fun init_module(publisher: &signer) {
        assert!(
            signer::address_of(publisher) == @data_feeds,
            error::permission_denied(ENOT_OWNER)
        );

        registry::register_mcms_entrypoint(publisher);
        router::register_mcms_entrypoint(publisher);
    }

    #[test_only]
    public fun test_init_module(publisher: &signer) {
        init_module(publisher);
    }
}
