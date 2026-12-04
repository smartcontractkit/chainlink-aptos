module data_feeds::router {
    use std::error;
    use std::event;
    use std::option;
    use std::signer;
    use std::string::{Self, String};
    use std::vector;

    use aptos_framework::object::{Self, ExtendRef, TransferRef};

    use mcms::bcs_stream;
    use mcms::mcms_registry;

    use data_feeds::registry::{Self, Benchmark, Report};

    friend data_feeds::mcms_migration;

    const APP_OBJECT_SEED: vector<u8> = b"ROUTER";

    struct Router has key, store, drop {
        owner_address: address,
        pending_owner_address: address,
        extend_ref: ExtendRef,
        transfer_ref: TransferRef
    }

    #[event]
    struct OwnershipTransferRequested has drop, store {
        from: address,
        to: address
    }

    #[event]
    struct OwnershipTransferred has drop, store {
        from: address,
        to: address
    }

    #[event]
    struct FeedRead has drop, store {
        feed_ids: vector<vector<u8>>,
        benchmarks: vector<Benchmark>
    }

    const ENOT_OWNER: u64 = 0;
    const ECANNOT_TRANSFER_TO_SELF: u64 = 1;
    const ENOT_PROPOSED_OWNER: u64 = 2;
    const EREPORTS_DEPRECATED: u64 = 3;
    const EUNKNOWN_FUNCTION: u64 = 4;

    fun assert_is_owner(router: &Router, target_address: address) {
        assert!(
            router.owner_address == target_address,
            error::invalid_argument(ENOT_OWNER)
        );
    }

    fun init_module(publisher: &signer) {
        assert!(signer::address_of(publisher) == @data_feeds, 1);

        let constructor_ref = object::create_named_object(publisher, APP_OBJECT_SEED);

        let extend_ref = object::generate_extend_ref(&constructor_ref);
        let transfer_ref = object::generate_transfer_ref(&constructor_ref);
        let object_signer = object::generate_signer(&constructor_ref);

        move_to(
            &object_signer,
            Router {
                owner_address: @owner,
                pending_owner_address: @0x0,
                extend_ref,
                transfer_ref
            }
        );
    }

    inline fun get_state_addr(): address {
        object::create_object_address(&@data_feeds, APP_OBJECT_SEED)
    }

    public fun get_benchmarks(
        _authority: &signer, feed_ids: vector<vector<u8>>, _billing_data: vector<u8>
    ): vector<Benchmark> acquires Router {
        let _router = borrow_global<Router>(get_state_addr());

        let benchmarks = registry::get_benchmarks_unchecked(feed_ids);

        event::emit(FeedRead { feed_ids: feed_ids, benchmarks: benchmarks });

        benchmarks
    }

    // This function has been disabled
    public fun get_reports(
        _authority: &signer, feed_ids: vector<vector<u8>>, _billing_data: vector<u8>
    ): vector<Report> {

        abort error::not_implemented(EREPORTS_DEPRECATED);

        vector::empty<Report>() /* unreachable */
    }

    #[view]
    public fun get_descriptions(feed_ids: vector<vector<u8>>): vector<String> acquires Router {
        let _router = borrow_global<Router>(get_state_addr());

        let results = registry::get_feed_metadata(feed_ids);
        vector::map(
            results,
            |metadata| registry::get_feed_metadata_description(&metadata)
        )
    }

    public entry fun configure_feeds(
        authority: &signer,
        feed_ids: vector<vector<u8>>,
        descriptions: vector<String>,
        config_id: vector<u8>,
        _fee_config_id: vector<u8>
    ) acquires Router {
        let router = borrow_global<Router>(get_state_addr());
        assert_is_owner(router, signer::address_of(authority));

        registry::set_feeds_unchecked(feed_ids, descriptions, config_id);
    }

    // Ownership functions
    #[view]
    public fun get_owner(): address acquires Router {
        let router = borrow_global<Router>(get_state_addr());
        router.owner_address
    }

    public entry fun transfer_ownership(authority: &signer, to: address) acquires Router {
        let router = borrow_global_mut<Router>(get_state_addr());
        assert_is_owner(router, signer::address_of(authority));
        assert!(
            router.owner_address != to,
            error::invalid_argument(ECANNOT_TRANSFER_TO_SELF)
        );

        router.pending_owner_address = to;

        event::emit(OwnershipTransferRequested { from: router.owner_address, to });
    }

    public entry fun accept_ownership(authority: &signer) acquires Router {
        let router = borrow_global_mut<Router>(get_state_addr());
        assert!(
            router.pending_owner_address == signer::address_of(authority),
            error::permission_denied(ENOT_PROPOSED_OWNER)
        );

        let old_owner_address = router.owner_address;
        router.owner_address = router.pending_owner_address;
        router.pending_owner_address = @0x0;

        event::emit(
            OwnershipTransferred {
                from: old_owner_address,
                to: router.owner_address
            }
        );
    }

    // ================================================================
    // |                      MCMS Entrypoint                         |
    // ================================================================
    struct McmsCallback has drop {}

    public fun mcms_entrypoint<T: key>(
        _metadata: object::Object<T>
    ): option::Option<u128> acquires Router {
        let (caller, function, data) =
            mcms_registry::get_callback_params(@data_feeds, McmsCallback {});

        let function_bytes = *function.bytes();
        let stream = bcs_stream::new(data);

        if (function_bytes == b"configure_feeds") {
            let feed_ids =
                bcs_stream::deserialize_vector(
                    &mut stream, |stream| bcs_stream::deserialize_vector_u8(stream)
                );
            let descriptions =
                bcs_stream::deserialize_vector(
                    &mut stream, |stream| bcs_stream::deserialize_string(stream)
                );
            let config_id = bcs_stream::deserialize_vector_u8(&mut stream);
            let fee_config_id = bcs_stream::deserialize_vector_u8(&mut stream);
            bcs_stream::assert_is_consumed(&stream);
            configure_feeds(
                &caller,
                feed_ids,
                descriptions,
                config_id,
                fee_config_id
            )
        } else if (function_bytes == b"transfer_ownership") {
            let to = bcs_stream::deserialize_address(&mut stream);
            bcs_stream::assert_is_consumed(&stream);
            transfer_ownership(&caller, to)
        } else if (function_bytes == b"accept_ownership") {
            bcs_stream::assert_is_consumed(&stream);
            accept_ownership(&caller)
        } else {
            abort error::invalid_argument(EUNKNOWN_FUNCTION)
        };

        option::none()
    }

    /// Callable during upgrades from `mcms_migration::init_module`.
    public(friend) fun register_mcms_entrypoint(publisher: &signer) {
        mcms_registry::register_entrypoint(
            publisher, string::utf8(b"router"), McmsCallback {}
        );
    }

    #[test_only]
    public fun test_register_mcms_entrypoint(publisher: &signer) {
        register_mcms_entrypoint(publisher);
    }

    #[test_only]
    public fun test_init_module(publisher: &signer) {
        set_up_test(publisher);
    }

    #[test_only]
    fun set_up_test(publisher: &signer) {
        init_module(publisher);
    }

    #[test(owner = @owner, publisher = @data_feeds, new_owner = @0xbeef)]
    fun test_transfer_ownership_success(
        owner: &signer, publisher: &signer, new_owner: &signer
    ) acquires Router {
        set_up_test(publisher);

        assert!(get_owner() == @owner, 1);

        transfer_ownership(owner, signer::address_of(new_owner));
        accept_ownership(new_owner);

        assert!(get_owner() == signer::address_of(new_owner), 2);
    }

    #[test(publisher = @data_feeds, unknown_user = @0xbeef)]
    #[expected_failure(abort_code = 65536, location = data_feeds::router)]
    fun test_transfer_ownership_failure_not_owner(
        publisher: &signer, unknown_user: &signer
    ) acquires Router {
        set_up_test(publisher);

        assert!(get_owner() == @owner, 1);

        transfer_ownership(unknown_user, signer::address_of(unknown_user));
    }

    #[test(owner = @owner, publisher = @data_feeds)]
    #[expected_failure(abort_code = 65537, location = data_feeds::router)]
    fun test_transfer_ownership_failure_transfer_to_self(
        owner: &signer, publisher: &signer
    ) acquires Router {
        set_up_test(publisher);

        assert!(get_owner() == @owner, 1);

        transfer_ownership(owner, signer::address_of(owner));
    }

    #[test(owner = @owner, publisher = @data_feeds, new_owner = @0xbeef)]
    #[expected_failure(abort_code = 327682, location = data_feeds::router)]
    fun test_transfer_ownership_failure_not_proposed_owner(
        owner: &signer, publisher: &signer, new_owner: &signer
    ) acquires Router {
        set_up_test(publisher);

        assert!(get_owner() == @owner, 1);

        transfer_ownership(owner, @0xfeeb);
        accept_ownership(new_owner);
    }

    #[test(owner = @owner, publisher = @data_feeds, new_owner = @0xbeef)]
    #[expected_failure(abort_code = 786435, location = data_feeds::router)]
    fun test_get_reports_failure_deprecated_call(
        owner: &signer, publisher: &signer, new_owner: &signer
    ) acquires Router {
        set_up_test(publisher);

        assert!(get_owner() == @owner, 1);

        get_reports(
            owner,
            vector::empty<vector<u8>>(),
            vector::empty<u8>()
        );
    }
}
