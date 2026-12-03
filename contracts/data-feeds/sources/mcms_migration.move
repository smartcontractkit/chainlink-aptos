/// Registers the Registry and Router MCMS entrypoints when this module is added
/// to an existing Data Feeds package during an upgrade.
///
/// Aptos calls `init_module` for a newly added module. That call is the only
/// point where the original `@data_feeds` signer is available outside the
/// initial deployment. The signer is necessary for
/// `mcms_registry::register_entrypoint`.
module data_feeds::mcms_migration {
    use std::error;
    use std::signer;

    use data_feeds::registry;
    use data_feeds::router;

    const ENOT_OWNER: u64 = 1;
    const EINVALID_REGISTER_FLAG: u64 = 2;

    fun init_module(publisher: &signer) {
        assert!(
            signer::address_of(publisher) == @data_feeds,
            error::permission_denied(ENOT_OWNER)
        );
        assert!(
            @mcms_register_entrypoints == @0x0 || @mcms_register_entrypoints == @0x1,
            error::invalid_argument(EINVALID_REGISTER_FLAG)
        );

        if (@mcms_register_entrypoints == @0x1) {
            registry::register_mcms_entrypoint(publisher);
            router::register_mcms_entrypoint(publisher);
        };
    }

    #[test_only]
    public fun test_init_module(publisher: &signer) {
        init_module(publisher);
    }
}
