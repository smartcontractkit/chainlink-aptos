#[test_only]
module data_feeds::mcms_test {
    use std::account;
    use std::bcs;
    use std::signer;
    use std::string::{Self, String};
    use std::vector;

    use mcms::mcms_account;
    use mcms::mcms_registry;

    use data_feeds::registry;
    use data_feeds::router;

    const FEED_ID: vector<u8> = x"0101010101010101010101010101010101010101010101010101010101010101";
    const FEED_ID_2: vector<u8> = x"0202020202020202020202020202020202020202020202020202020202020202";
    const CONFIG_ID: vector<u8> = x"99";
    const DESCRIPTION: vector<u8> = b"LINK / USD";

    fun setup(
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

        data_feeds::mcms_migration::test_init_module(publisher, @0x1);

        let mcms_owner =
            mcms_registry::get_preexisting_code_object_owner_address(@data_feeds);
        registry::transfer_ownership(owner, mcms_owner);
        router::transfer_ownership(owner, mcms_owner);

        dispatch_registry(b"accept_ownership", vector[]);
        dispatch_router(b"accept_ownership", vector[]);
    }

    fun dispatch_registry(function: vector<u8>, data: vector<u8>) {
        let metadata =
            mcms_registry::test_start_dispatch(
                @data_feeds,
                string::utf8(b"registry"),
                string::utf8(function),
                data
            );
        registry::mcms_entrypoint(metadata);
        mcms_registry::test_finish_dispatch(@data_feeds);
    }

    fun dispatch_router(function: vector<u8>, data: vector<u8>) {
        let metadata =
            mcms_registry::test_start_dispatch(
                @data_feeds,
                string::utf8(b"router"),
                string::utf8(function),
                data
            );
        router::mcms_entrypoint(metadata);
        mcms_registry::test_finish_dispatch(@data_feeds);
    }

    fun set_feeds_data(feed_id: vector<u8>, description: String): vector<u8> {
        let data = vector[];
        vector::append(&mut data, bcs::to_bytes(&vector[feed_id]));
        vector::append(&mut data, bcs::to_bytes(&vector[description]));
        vector::append(&mut data, bcs::to_bytes(&CONFIG_ID));
        data
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    fun test_mcms_set_feeds(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );

        dispatch_registry(
            b"set_feeds", set_feeds_data(FEED_ID, string::utf8(DESCRIPTION))
        );

        let metadata = registry::get_feed_metadata(vector[FEED_ID]);
        assert!(vector::length(&metadata) == 1, 1);
        assert!(
            registry::get_feed_metadata_description(vector::borrow(&metadata, 0))
                == string::utf8(DESCRIPTION),
            2
        );
        assert!(
            registry::get_feed_metadata_config_id(vector::borrow(&metadata, 0))
                == CONFIG_ID,
            3
        );
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    fun test_mcms_remove_feeds(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );

        dispatch_registry(
            b"set_feeds", set_feeds_data(FEED_ID, string::utf8(DESCRIPTION))
        );
        assert!(registry::test_feed_count() == 1, 1);

        dispatch_registry(b"remove_feeds", bcs::to_bytes(&vector[FEED_ID]));
        assert!(registry::test_feed_count() == 0, 2);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    fun test_mcms_update_descriptions(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );

        dispatch_registry(
            b"set_feeds", set_feeds_data(FEED_ID, string::utf8(DESCRIPTION))
        );

        let data = vector[];
        vector::append(&mut data, bcs::to_bytes(&vector[FEED_ID]));
        vector::append(
            &mut data,
            bcs::to_bytes(&vector[string::utf8(b"new description")])
        );
        dispatch_registry(b"update_descriptions", data);

        let metadata = registry::get_feed_metadata(vector[FEED_ID]);
        assert!(
            registry::get_feed_metadata_description(vector::borrow(&metadata, 0))
                == string::utf8(b"new description"),
            1
        );
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    fun test_mcms_set_workflow_config(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );

        let owners = vector[vector[1u8]];
        let names = vector[vector[2u8]];
        let data = vector[];
        vector::append(&mut data, bcs::to_bytes(&owners));
        vector::append(&mut data, bcs::to_bytes(&names));
        dispatch_registry(b"set_workflow_config", data);

        let (actual_owners, actual_names) = registry::test_get_workflow_config();
        assert!(actual_owners == owners, 1);
        assert!(actual_names == names, 2);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    fun test_mcms_transfer_ownership(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );

        let new_owner = @0xbeef;
        dispatch_registry(b"transfer_ownership", bcs::to_bytes(&new_owner));
        assert!(registry::test_get_pending_owner() == new_owner, 1);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    fun test_mcms_accept_ownership(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );

        let mcms_owner =
            mcms_registry::get_preexisting_code_object_owner_address(@data_feeds);
        assert!(registry::get_owner() == mcms_owner, 1);
        assert!(router::get_owner() == mcms_owner, 2);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    fun test_mcms_router_configure_feeds(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );

        let data = set_feeds_data(FEED_ID, string::utf8(DESCRIPTION));
        vector::append(&mut data, bcs::to_bytes(&vector[1u8]));
        dispatch_router(b"configure_feeds", data);

        let metadata = registry::get_feed_metadata(vector[FEED_ID]);
        assert!(vector::length(&metadata) == 1, 1);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 65551, location = data_feeds::registry)]
    fun test_mcms_unknown_function(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        dispatch_registry(b"not_a_function", vector[]);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 196611, location = mcms::bcs_stream)]
    fun test_mcms_trailing_bytes(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        dispatch_registry(b"accept_ownership", vector[0u8]);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 196610, location = mcms::mcms_registry)]
    fun test_mcms_not_dispatched(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );

        let metadata =
            mcms_registry::test_start_dispatch(
                @data_feeds,
                string::utf8(b"registry"),
                string::utf8(b"set_feeds"),
                set_feeds_data(FEED_ID, string::utf8(DESCRIPTION))
            );
        registry::mcms_entrypoint(metadata);
        mcms_registry::test_finish_dispatch(@data_feeds);

        // The dispatch state is consumed, so a second call cannot get the signer.
        registry::mcms_entrypoint(metadata);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 327681, location = data_feeds::registry)]
    fun test_mcms_old_owner_rejected(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        registry::set_feeds(
            owner,
            vector[FEED_ID],
            vector[string::utf8(DESCRIPTION)],
            CONFIG_ID
        );
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 65543, location = mcms::mcms_registry)]
    fun test_register_entrypoint_twice(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        registry::test_register_mcms_entrypoint(publisher);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 65543, location = mcms::mcms_registry)]
    fun test_router_register_entrypoint_twice(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        router::test_register_mcms_entrypoint(publisher);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 131074, location = mcms::bcs_stream)]
    fun test_registry_truncated_bcs(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        dispatch_registry(b"transfer_ownership", vector[0u8]);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 65537, location = mcms::bcs_stream)]
    fun test_registry_malformed_bcs(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        dispatch_registry(b"set_feeds", x"808080808000");
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 65539, location = mcms::mcms_registry)]
    fun test_registry_wrong_callback(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        let metadata =
            mcms_registry::test_start_dispatch(
                @data_feeds,
                string::utf8(b"router"),
                string::utf8(b"accept_ownership"),
                vector[]
            );
        registry::mcms_entrypoint(metadata);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 327681, location = data_feeds::registry)]
    fun test_registry_loses_access(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        dispatch_registry(b"transfer_ownership", bcs::to_bytes(&@owner));
        registry::accept_ownership(owner);
        assert!(registry::get_owner() == @owner, 1);
        dispatch_registry(b"transfer_ownership", bcs::to_bytes(&@0xbeef));
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 131074, location = mcms::bcs_stream)]
    fun test_router_truncated_bcs(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        dispatch_router(b"transfer_ownership", vector[0u8]);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 65537, location = mcms::bcs_stream)]
    fun test_router_malformed_bcs(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        dispatch_router(b"configure_feeds", x"808080808000");
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 65539, location = mcms::mcms_registry)]
    fun test_router_wrong_callback(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        let metadata =
            mcms_registry::test_start_dispatch(
                @data_feeds,
                string::utf8(b"registry"),
                string::utf8(b"accept_ownership"),
                vector[]
            );
        router::mcms_entrypoint(metadata);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 65536, location = data_feeds::router)]
    fun test_router_loses_access(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        dispatch_router(b"transfer_ownership", bcs::to_bytes(&@owner));
        router::accept_ownership(owner);
        assert!(router::get_owner() == @owner, 1);
        dispatch_router(b"transfer_ownership", bcs::to_bytes(&@0xbeef));
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 65540, location = data_feeds::router)]
    fun test_router_unknown_function(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        dispatch_router(b"unknown", vector[]);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 196611, location = mcms::bcs_stream)]
    fun test_router_trailing_bytes(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        dispatch_router(b"accept_ownership", vector[0u8]);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 196610, location = mcms::mcms_registry)]
    fun test_router_not_dispatched(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        let metadata =
            mcms_registry::test_start_dispatch(
                @data_feeds,
                string::utf8(b"router"),
                string::utf8(b"transfer_ownership"),
                bcs::to_bytes(&@owner)
            );
        router::mcms_entrypoint(metadata);
        mcms_registry::test_finish_dispatch(@data_feeds);
        router::mcms_entrypoint(metadata);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 327681, location = data_feeds::registry)]
    fun test_registry_old_owner_remove_feeds(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        registry::remove_feeds(owner, vector[]);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 327681, location = data_feeds::registry)]
    fun test_registry_old_owner_update_descriptions(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        registry::update_descriptions(owner, vector[], vector[]);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 327681, location = data_feeds::registry)]
    fun test_registry_old_owner_set_workflow_config(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        registry::set_workflow_config(owner, vector[vector[1u8]], vector[]);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 327681, location = data_feeds::registry)]
    fun test_registry_old_owner_transfer_ownership(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        registry::transfer_ownership(owner, @0xbeef);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 327691, location = data_feeds::registry)]
    fun test_registry_old_owner_accept_ownership(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        registry::accept_ownership(owner);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 65536, location = data_feeds::router)]
    fun test_router_old_owner_configure_feeds(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        router::configure_feeds(owner, vector[], vector[], CONFIG_ID, vector[]);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 65536, location = data_feeds::router)]
    fun test_router_old_owner_transfer_ownership(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        router::transfer_ownership(owner, @0xbeef);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    #[expected_failure(abort_code = 327682, location = data_feeds::router)]
    fun test_router_old_owner_accept_ownership(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        router::accept_ownership(owner);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    fun test_router_transfer_back(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        dispatch_router(b"transfer_ownership", bcs::to_bytes(&@owner));
        router::accept_ownership(owner);
        assert!(router::get_owner() == @owner, 1);
        router::configure_feeds(
            owner,
            vector[FEED_ID_2],
            vector[string::utf8(DESCRIPTION)],
            CONFIG_ID,
            vector[]
        );
        assert!(registry::test_feed_count() == 1, 2);
    }

    #[
        test(
            owner = @owner,
            publisher = @data_feeds,
            platform = @platform,
            platform_secondary = @platform_secondary,
            mcms = @mcms
        )
    ]
    fun test_reports_after_migration(
        owner: &signer,
        publisher: &signer,
        platform: &signer,
        platform_secondary: &signer,
        mcms: &signer
    ) {
        setup(
            owner,
            publisher,
            platform,
            platform_secondary,
            mcms
        );
        dispatch_registry(
            b"set_feeds", set_feeds_data(FEED_ID, string::utf8(DESCRIPTION))
        );
        let metadata =
            x"00000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000000";
        let config = bcs::to_bytes(&vector[vector::slice(&metadata, 42, 62)]);
        vector::append(
            &mut config,
            bcs::to_bytes(&vector<vector<u8>>[])
        );
        dispatch_registry(b"set_workflow_config", config);
        let report =
            x"00000000000000000000000000000000000000000000000000000000000000200000000000000000000000000000000000000000000000000000000000000001";
        vector::append(&mut report, FEED_ID);
        vector::append(
            &mut report,
            x"0000000000000000000000000000000000000000000000000000000000000001000000000000000000000000000000000000000000000000000000000000002a"
        );
        platform::forwarder::test_dispatch(@data_feeds, metadata, report);
        let values = router::get_benchmarks(owner, vector[FEED_ID], vector[]);
        assert!(registry::get_benchmark_value(&values[0]) == 42, 1);
        report[127] = 2;
        report[159] = 43;
        platform_secondary::forwarder::test_dispatch(@data_feeds, metadata, report);
        let values = router::get_benchmarks(owner, vector[FEED_ID], vector[]);
        assert!(registry::get_benchmark_value(&values[0]) == 43, 2);
    }
}
