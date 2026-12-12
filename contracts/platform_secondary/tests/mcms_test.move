#[test_only]
module platform_secondary::mcms_test {
    use std::account;
    use std::bcs;
    use std::option;
    use std::signer;
    use std::string;
    use std::vector;

    use mcms::mcms_account;
    use mcms::mcms_registry;

    use platform_secondary::forwarder;

    const DON_ID: u32 = 7;
    const CONFIG_VERSION: u32 = 3;

    fun setup(owner_secondary: &signer, publisher: &signer, mcms: &signer) {
        forwarder::set_up_test(owner_secondary, publisher);

        account::create_account_for_test(signer::address_of(mcms));
        mcms_registry::init_module_for_testing(mcms);
        mcms_account::init_module_for_testing(mcms);

        forwarder::test_register_mcms_entrypoint(publisher);

        // hand the forwarder over to the MCMS owner_secondary account
        let mcms_owner =
            mcms_registry::get_preexisting_code_object_owner_address(@platform_secondary);
        forwarder::transfer_ownership(owner_secondary, mcms_owner);
        dispatch(b"accept_ownership", vector[]);
        assert!(forwarder::get_owner() == mcms_owner, 1);
    }

    fun dispatch(function: vector<u8>, data: vector<u8>) {
        let metadata =
            mcms_registry::test_start_dispatch(
                @platform_secondary,
                string::utf8(b"forwarder"),
                string::utf8(function),
                data
            );
        forwarder::mcms_entrypoint(metadata);
        mcms_registry::test_finish_dispatch(@platform_secondary);
    }

    fun set_config_data(): vector<u8> {
        // f = 1 requires at least 4 oracles, each a 32-byte ed25519 public key
        let oracles = vector[
            x"0101010101010101010101010101010101010101010101010101010101010101",
            x"0202020202020202020202020202020202020202020202020202020202020202",
            x"0303030303030303030303030303030303030303030303030303030303030303",
            x"0404040404040404040404040404040404040404040404040404040404040404"
        ];
        let data = vector[];
        vector::append(&mut data, bcs::to_bytes(&DON_ID));
        vector::append(&mut data, bcs::to_bytes(&CONFIG_VERSION));
        vector::append(&mut data, bcs::to_bytes(&1u8));
        vector::append(&mut data, bcs::to_bytes(&oracles));
        data
    }

    fun clear_config_data(): vector<u8> {
        let data = vector[];
        vector::append(&mut data, bcs::to_bytes(&DON_ID));
        vector::append(&mut data, bcs::to_bytes(&CONFIG_VERSION));
        data
    }

    #[test(owner_secondary = @owner_secondary, publisher = @platform_secondary, mcms = @mcms)]
    fun test_mcms_set_config(
        owner_secondary: &signer, publisher: &signer, mcms: &signer
    ) {
        setup(owner_secondary, publisher, mcms);

        dispatch(b"set_config", set_config_data());

        // the config exists under the decoded don_id and config_version
        let _config = forwarder::get_config(DON_ID, CONFIG_VERSION);
    }

    #[test(owner_secondary = @owner_secondary, publisher = @platform_secondary, mcms = @mcms)]
    fun test_mcms_clear_config(
        owner_secondary: &signer, publisher: &signer, mcms: &signer
    ) {
        setup(owner_secondary, publisher, mcms);

        dispatch(b"set_config", set_config_data());
        dispatch(b"clear_config", clear_config_data());
    }

    #[test(owner_secondary = @owner_secondary, publisher = @platform_secondary, mcms = @mcms)]
    #[expected_failure]
    fun test_mcms_cleared_config_is_gone(
        owner_secondary: &signer, publisher: &signer, mcms: &signer
    ) {
        setup(owner_secondary, publisher, mcms);

        dispatch(b"set_config", set_config_data());
        dispatch(b"clear_config", clear_config_data());

        // the cleared config no longer exists
        let _config = forwarder::get_config(DON_ID, CONFIG_VERSION);
    }

    #[
        test(
            owner_secondary = @owner_secondary,
            publisher = @platform_secondary,
            mcms = @mcms,
            new_owner = @0xbeef
        )
    ]
    fun test_mcms_transfer_ownership_out(
        owner_secondary: &signer,
        publisher: &signer,
        mcms: &signer,
        new_owner: &signer
    ) {
        setup(owner_secondary, publisher, mcms);

        dispatch(b"transfer_ownership", bcs::to_bytes(&signer::address_of(new_owner)));

        // MCMS remains the owner_secondary until the proposed owner_secondary accepts
        let mcms_owner =
            mcms_registry::get_preexisting_code_object_owner_address(@platform_secondary);
        assert!(forwarder::get_owner() == mcms_owner, 1);

        forwarder::accept_ownership(new_owner);
        assert!(forwarder::get_owner() == signer::address_of(new_owner), 2);
    }

    #[test(owner_secondary = @owner_secondary, publisher = @platform_secondary, mcms = @mcms)]
    #[expected_failure(abort_code = 327687, location = platform_secondary::forwarder)]
    fun test_old_owner_rejected(
        owner_secondary: &signer, publisher: &signer, mcms: &signer
    ) {
        setup(owner_secondary, publisher, mcms);

        // the previous owner_secondary can no longer call the owner_secondary-gated functions directly
        forwarder::set_config(
            owner_secondary,
            DON_ID,
            CONFIG_VERSION,
            1,
            vector[x"0102"]
        );
    }

    #[test(owner_secondary = @owner_secondary, publisher = @platform_secondary, mcms = @mcms)]
    #[expected_failure(abort_code = 65553, location = platform_secondary::forwarder)]
    fun test_mcms_unknown_function(
        owner_secondary: &signer, publisher: &signer, mcms: &signer
    ) {
        setup(owner_secondary, publisher, mcms);

        dispatch(b"not_a_function", vector[]);
    }

    #[test(owner_secondary = @owner_secondary, publisher = @platform_secondary, mcms = @mcms)]
    #[expected_failure(abort_code = 196611, location = mcms::bcs_stream)]
    fun test_mcms_trailing_bytes(
        owner_secondary: &signer, publisher: &signer, mcms: &signer
    ) {
        setup(owner_secondary, publisher, mcms);

        dispatch(b"accept_ownership", vector[0u8]);
    }

    #[test(owner_secondary = @owner_secondary, publisher = @platform_secondary, mcms = @mcms)]
    #[expected_failure(abort_code = 196610, location = mcms::mcms_registry)]
    fun test_mcms_not_dispatched(
        owner_secondary: &signer, publisher: &signer, mcms: &signer
    ) {
        setup(owner_secondary, publisher, mcms);

        let metadata =
            mcms_registry::test_start_dispatch(
                @platform_secondary,
                string::utf8(b"forwarder"),
                string::utf8(b"set_config"),
                set_config_data()
            );
        forwarder::mcms_entrypoint(metadata);
        mcms_registry::test_finish_dispatch(@platform_secondary);

        // the dispatch params are consumed, so a second call cannot get the signer
        forwarder::mcms_entrypoint(metadata);
    }

    #[test(owner_secondary = @owner_secondary, publisher = @platform_secondary, mcms = @mcms)]
    #[expected_failure(abort_code = 65543, location = mcms::mcms_registry)]
    fun test_register_entrypoint_twice(
        owner_secondary: &signer, publisher: &signer, mcms: &signer
    ) {
        setup(owner_secondary, publisher, mcms);

        forwarder::test_register_mcms_entrypoint(publisher);
    }
}
