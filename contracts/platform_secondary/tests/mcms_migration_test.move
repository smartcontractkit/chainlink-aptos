#[test_only]
module platform_secondary::mcms_migration_test {
    use std::account;
    use std::signer;
    use std::string;

    use mcms::mcms_account;
    use mcms::mcms_registry;

    use platform_secondary::forwarder;
    use platform_secondary::mcms_migration;

    #[test(owner = @owner_secondary, publisher = @platform_secondary, mcms = @mcms)]
    fun test_init_module_registers_entrypoint(
        owner: &signer, publisher: &signer, mcms: &signer
    ) {
        forwarder::set_up_test(owner, publisher);
        account::create_account_for_test(signer::address_of(mcms));
        mcms_registry::init_module_for_testing(mcms);
        mcms_account::init_module_for_testing(mcms);

        mcms_migration::test_init_module(publisher);

        let mcms_owner =
            mcms_registry::get_preexisting_code_object_owner_address(@platform_secondary);
        forwarder::transfer_ownership(owner, mcms_owner);

        let metadata =
            mcms_registry::test_start_dispatch(
                @platform_secondary,
                string::utf8(b"forwarder"),
                string::utf8(b"accept_ownership"),
                vector[]
            );
        forwarder::mcms_entrypoint(metadata);
        mcms_registry::test_finish_dispatch(@platform_secondary);

        assert!(forwarder::get_owner() == mcms_owner, 1);
    }

    #[test(publisher = @owner_secondary)]
    #[expected_failure(abort_code = 327681, location = platform_secondary::mcms_migration)]
    fun test_non_publisher_rejected(publisher: &signer) {
        mcms_migration::test_init_module(publisher);
    }
}
