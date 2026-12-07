#[test_only]
module data_feeds::mcms_migration_test {
    use std::account;
    use std::signer;
    use std::string;

    use mcms::mcms_account;
    use mcms::mcms_registry;

    use data_feeds::mcms_migration;
    use data_feeds::registry;
    use data_feeds::router;

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    fun test_registration_enabled(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        registry::test_init_module(publisher, platform, platform_secondary);
        router::test_init_module(publisher);
        account::create_account_for_test(signer::address_of(mcms));
        mcms_registry::init_module_for_testing(mcms);
        mcms_account::init_module_for_testing(mcms);

        mcms_migration::test_init_module(publisher, @0x1);

        let mcms_owner =
            mcms_registry::get_preexisting_code_object_owner_address(@data_feeds);
        registry::transfer_ownership(owner, mcms_owner);
        router::transfer_ownership(owner, mcms_owner);

        let metadata =
            mcms_registry::test_start_dispatch(
                @data_feeds,
                string::utf8(b"registry"),
                string::utf8(b"accept_ownership"),
                vector[]
            );
        registry::mcms_entrypoint(metadata);
        mcms_registry::test_finish_dispatch(@data_feeds);

        let metadata =
            mcms_registry::test_start_dispatch(
                @data_feeds,
                string::utf8(b"router"),
                string::utf8(b"accept_ownership"),
                vector[]
            );
        router::mcms_entrypoint(metadata);
        mcms_registry::test_finish_dispatch(@data_feeds);

        assert!(registry::get_owner() == mcms_owner, 1);
        assert!(router::get_owner() == mcms_owner, 2);
    }

    #[test(publisher = @data_feeds)]
    #[expected_failure(abort_code = 65538, location = data_feeds::mcms_migration)]
    fun test_disabled_registration_rejected(publisher: &signer) {
        mcms_migration::test_init_module(publisher, @0x0);
    }

    #[test(publisher = @data_feeds)]
    #[expected_failure(abort_code = 65538, location = data_feeds::mcms_migration)]
    fun test_invalid_registration_flag_rejected(publisher: &signer) {
        mcms_migration::test_init_module(publisher, @0x2);
    }

    #[test(publisher = @owner)]
    #[expected_failure(abort_code = 327681, location = data_feeds::mcms_migration)]
    fun test_non_publisher_rejected(publisher: &signer) {
        mcms_migration::test_init_module(publisher, @0x1);
    }
}
