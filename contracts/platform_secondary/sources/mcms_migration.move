/// Registers the forwarder MCMS entrypoint when this module is added to an
/// existing platform package during an upgrade.
///
/// Aptos calls `init_module` for a newly added module. That call is the only
/// point where the original `@platform_secondary` signer is available outside the initial
/// deployment. The signer is necessary for `mcms_registry::register_entrypoint`.
///
/// On a fresh publish, this `init_module` also runs. MCMS must therefore be
/// deployed at `@mcms` before the package is published.
module platform_secondary::mcms_migration {
    use std::error;
    use std::signer;

    use platform_secondary::forwarder;

    const ENOT_OWNER: u64 = 1;

    fun init_module(publisher: &signer) {
        assert!(
            signer::address_of(publisher) == @platform_secondary,
            error::permission_denied(ENOT_OWNER)
        );

        forwarder::register_mcms_entrypoint(publisher);
    }

    #[test_only]
    public fun test_init_module(publisher: &signer) {
        init_module(publisher);
    }
}
