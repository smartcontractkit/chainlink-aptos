/// The storage module stores all the state associated with the dispatch service.
module platform_secondary::storage {
    use std::error;
    use std::option;
    use std::string;
    use std::signer;
    use std::vector;

    use aptos_std::table::{Self, Table};
    use aptos_std::smart_table::{SmartTable, Self};
    use aptos_std::type_info::{Self, TypeInfo};

    use aptos_framework::dispatchable_fungible_asset;
    use aptos_framework::function_info::FunctionInfo;
    use aptos_framework::fungible_asset::{Self, Metadata};
    use aptos_framework::object::{Self, ExtendRef, TransferRef, Object};

    const APP_OBJECT_SEED: vector<u8> = b"STORAGE";

    friend platform_secondary::forwarder;

    const E_UNKNOWN_RECEIVER: u64 = 1;
    const E_INVALID_METADATA_LENGTH: u64 = 2;
    const E_REGISTER_DEPRECATED: u64 = 3;
    const E_ALREADY_REGISTERED: u64 = 4;

    struct Entry has key, store, drop {
        metadata: Object<Metadata>,
        extend_ref: ExtendRef
    }

    struct Dispatcher has key {
        /// Tracks the input type to the dispatch handler.
        dispatcher: Table<TypeInfo, Entry>,
        address_to_typeinfo: Table<address, TypeInfo>,
        /// Used to store temporary data for dispatching.
        extend_ref: ExtendRef,
        transfer_ref: TransferRef
    }

    struct DispatcherV2 has key {
        dispatcher: SmartTable<TypeInfo, Entry>,
        address_to_typeinfo: SmartTable<address, TypeInfo>
    }

    /// Per-key tables: a lookup costs the same regardless of how many receivers are registered.
    struct DispatcherV3 has key {
        dispatcher: Table<TypeInfo, Entry>,
        address_to_typeinfo: Table<address, TypeInfo>
    }

    /// Unused. Retained for package layout compatibility.
    struct RegistrationConfig has key {
        open: bool
    }

    /// Store the data to dispatch here.
    struct Storage has drop, key {
        metadata: vector<u8>,
        data: vector<u8>
    }

    struct ReportMetadata has key, store, drop {
        workflow_cid: vector<u8>,
        workflow_name: vector<u8>,
        workflow_owner: vector<u8>,
        report_id: vector<u8>
    }

    public fun register<T: drop>(
        account: &signer, callback: FunctionInfo, _proof: T
    ) acquires Dispatcher, DispatcherV2, DispatcherV3 {
        let account_address = signer::address_of(account);
        assert!(
            !is_registered_v1_or_v2(account_address)
                && !is_migrated_to_v3(account_address),
            error::already_exists(E_ALREADY_REGISTERED)
        );

        let typename = type_info::type_name<T>();
        let constructor_ref =
            object::create_named_object(&storage_signer(), *string::bytes(&typename));
        let extend_ref = object::generate_extend_ref(&constructor_ref);
        let metadata =
            fungible_asset::add_fungibility(
                &constructor_ref,
                option::none(),
                // this was `typename` but it fails due to ENAME_TOO_LONG
                string::utf8(b"storage"),
                string::utf8(b"dis"),
                0,
                string::utf8(b""),
                string::utf8(b"")
            );
        dispatchable_fungible_asset::register_derive_supply_dispatch_function(
            &constructor_ref, option::some(callback)
        );

        ensure_dispatcher_v3();
        let dispatcher = borrow_global_mut<DispatcherV3>(storage_address());
        table::add(
            &mut dispatcher.dispatcher,
            type_info::type_of<T>(),
            Entry { metadata, extend_ref }
        );
        table::add(
            &mut dispatcher.address_to_typeinfo,
            account_address,
            type_info::type_of<T>()
        );
    }

    /// Stub retained for package API compatibility.
    public(friend) fun set_registration_open(_open: bool) {
        abort error::not_implemented(E_REGISTER_DEPRECATED);
    }

    #[view]
    public fun is_registration_open(): bool {
        true
    }

    /// Moves receivers from DispatcherV2 (or Dispatcher) to DispatcherV3. Permissionless: it only
    /// relocates existing entries. Aborts if an address is not registered in V2 or V1.
    public entry fun migrate_to_v3(
        callback_addresses: vector<address>
    ) acquires Dispatcher, DispatcherV2, DispatcherV3 {
        ensure_dispatcher_v3();
        let addr = storage_address();
        let has_v2 = exists<DispatcherV2>(addr);

        vector::for_each_ref(
            &callback_addresses,
            |callback_address| {
                let callback_address = *callback_address;
                let (type_info, entry) =
                    if (has_v2
                        && smart_table::contains(
                            &borrow_global<DispatcherV2>(addr).address_to_typeinfo,
                            callback_address
                        )) {
                        let dispatcher_v2 = borrow_global_mut<DispatcherV2>(addr);
                        let type_info =
                            smart_table::remove(
                                &mut dispatcher_v2.address_to_typeinfo, callback_address
                            );
                        (
                            type_info,
                            smart_table::remove(&mut dispatcher_v2.dispatcher, type_info)
                        )
                    } else {
                        let dispatcher = borrow_global_mut<Dispatcher>(addr);
                        let type_info =
                            table::remove(
                                &mut dispatcher.address_to_typeinfo, callback_address
                            );
                        (type_info, table::remove(&mut dispatcher.dispatcher, type_info))
                    };

                let dispatcher_v3 = borrow_global_mut<DispatcherV3>(addr);
                table::add(
                    &mut dispatcher_v3.address_to_typeinfo,
                    callback_address,
                    type_info
                );
                table::add(&mut dispatcher_v3.dispatcher, type_info, entry);
            }
        );
    }

    #[view]
    public fun is_migrated_to_v3(callback_address: address): bool acquires DispatcherV3 {
        let addr = storage_address();
        exists<DispatcherV3>(addr)
            && table::contains(
                &borrow_global<DispatcherV3>(addr).address_to_typeinfo,
                callback_address
            )
    }

    fun is_registered_v1_or_v2(callback_address: address): bool acquires Dispatcher, DispatcherV2 {
        let addr = storage_address();
        if (exists<DispatcherV2>(addr)
            && smart_table::contains(
                &borrow_global<DispatcherV2>(addr).address_to_typeinfo,
                callback_address
            )) {
            return true
        };
        table::contains(
            &borrow_global<Dispatcher>(addr).address_to_typeinfo,
            callback_address
        )
    }

    fun ensure_dispatcher_v3() acquires Dispatcher {
        if (!exists<DispatcherV3>(storage_address())) {
            move_to(
                &storage_signer(),
                DispatcherV3 {
                    dispatcher: table::new(),
                    address_to_typeinfo: table::new()
                }
            );
        };
    }

    /// Looks up the receiver's entry in V3, then V2, then V1.
    inline fun borrow_entry_by_address(receiver: address): &Entry {
        let addr = storage_address();
        if (exists<DispatcherV3>(addr)
            && table::contains(
                &borrow_global<DispatcherV3>(addr).address_to_typeinfo, receiver
            )) {
            let dispatcher = borrow_global<DispatcherV3>(addr);
            let typeinfo = *table::borrow(&dispatcher.address_to_typeinfo, receiver);
            table::borrow(&dispatcher.dispatcher, typeinfo)
        } else if (exists<DispatcherV2>(addr)
            && smart_table::contains(
                &borrow_global<DispatcherV2>(addr).address_to_typeinfo, receiver
            )) {
            let dispatcher = borrow_global<DispatcherV2>(addr);
            let typeinfo = *smart_table::borrow(
                &dispatcher.address_to_typeinfo, receiver
            );
            smart_table::borrow(&dispatcher.dispatcher, typeinfo)
        } else {
            let dispatcher = borrow_global<Dispatcher>(addr);
            assert!(
                table::contains(&dispatcher.address_to_typeinfo, receiver),
                E_UNKNOWN_RECEIVER
            );
            let typeinfo = *table::borrow(&dispatcher.address_to_typeinfo, receiver);
            table::borrow(&dispatcher.dispatcher, typeinfo)
        }
    }

    /// Looks up the entry for callback type `typeinfo` in V3, then V2, then V1.
    inline fun borrow_entry_by_type(typeinfo: TypeInfo): &Entry {
        let addr = storage_address();
        if (exists<DispatcherV3>(addr)
            && table::contains(&borrow_global<DispatcherV3>(addr).dispatcher, typeinfo)) {
            table::borrow(&borrow_global<DispatcherV3>(addr).dispatcher, typeinfo)
        } else if (exists<DispatcherV2>(addr)
            && smart_table::contains(
                &borrow_global<DispatcherV2>(addr).dispatcher, typeinfo
            )) {
            smart_table::borrow(
                &borrow_global<DispatcherV2>(addr).dispatcher, typeinfo
            )
        } else {
            table::borrow(&borrow_global<Dispatcher>(addr).dispatcher, typeinfo)
        }
    }

    public entry fun migrate_to_v2(
        callback_addresses: vector<address>
    ) acquires Dispatcher, DispatcherV2 {
        let addr = storage_address();

        if (!exists<DispatcherV2>(addr)) {
            move_to(
                &storage_signer(),
                DispatcherV2 {
                    dispatcher: smart_table::new(),
                    address_to_typeinfo: smart_table::new()
                }
            );
        };

        let dispatcher = borrow_global_mut<Dispatcher>(addr);
        let dispatcher_v2 = borrow_global_mut<DispatcherV2>(addr);

        vector::for_each_ref(
            &callback_addresses,
            |callback_address| {
                // Aborts if the callback address does not exist.
                let type_info =
                    table::remove(
                        &mut dispatcher.address_to_typeinfo, *callback_address
                    );
                let entry = table::remove(&mut dispatcher.dispatcher, type_info);

                smart_table::add(
                    &mut dispatcher_v2.address_to_typeinfo,
                    *callback_address,
                    type_info
                );
                smart_table::add(&mut dispatcher_v2.dispatcher, type_info, entry);
            }
        );
    }

    /// Insert into this module as the callback needs to retrieve and avoid a cyclical dependency:
    /// engine -> storage and then engine -> callback -> storage
    public(friend) fun insert(
        receiver: address, callback_metadata: vector<u8>, callback_data: vector<u8>
    ): Object<Metadata> acquires Dispatcher, DispatcherV2, DispatcherV3 {
        let Entry { metadata: asset_metadata, extend_ref } =
            borrow_entry_by_address(receiver);
        let obj_signer = object::generate_signer_for_extending(extend_ref);
        move_to(&obj_signer, Storage { data: callback_data, metadata: callback_metadata });
        *asset_metadata
    }

    public(friend) fun storage_exists(obj_address: address): bool {
        object::object_exists<Storage>(obj_address)
    }

    /// Second half of the process for retrieving. This happens outside engine to prevent the
    /// cyclical dependency.
    public fun retrieve<T: drop>(
        _proof: T
    ): (vector<u8>, vector<u8>) acquires Dispatcher, DispatcherV2, DispatcherV3, Storage {
        let Entry { metadata: _, extend_ref } =
            borrow_entry_by_type(type_info::type_of<T>());
        let obj_address = object::address_from_extend_ref(extend_ref);
        let data = move_from<Storage>(obj_address);
        (data.metadata, data.data)
    }

    #[view]
    public fun parse_report_metadata(metadata: vector<u8>): ReportMetadata {
        // workflow_cid             // offset 0,  size 32
        // workflow_name            // offset 32, size 10
        // workflow_owner           // offset 42, size 20
        // report_id                // offset 62, size  2
        assert!(vector::length(&metadata) == 64, E_INVALID_METADATA_LENGTH);

        let workflow_cid = vector::slice(&metadata, 0, 32);
        let workflow_name = vector::slice(&metadata, 32, 42);
        let workflow_owner = vector::slice(&metadata, 42, 62);
        let report_id = vector::slice(&metadata, 62, 64);

        ReportMetadata {
            workflow_cid,
            workflow_name,
            workflow_owner,
            report_id
        }
    }

    /// Prepares the dispatch table.
    fun init_module(publisher: &signer) {
        assert!(signer::address_of(publisher) == @platform_secondary, 1);

        let constructor_ref = object::create_named_object(publisher, APP_OBJECT_SEED);

        let extend_ref = object::generate_extend_ref(&constructor_ref);
        let transfer_ref = object::generate_transfer_ref(&constructor_ref);
        let object_signer = object::generate_signer(&constructor_ref);

        move_to(
            &object_signer,
            Dispatcher {
                dispatcher: table::new(),
                address_to_typeinfo: table::new(),
                extend_ref,
                transfer_ref
            }
        );

        move_to(
            &object_signer,
            DispatcherV3 {
                dispatcher: table::new(),
                address_to_typeinfo: table::new()
            }
        );
    }

    inline fun storage_address(): address {
        object::create_object_address(&@platform_secondary, APP_OBJECT_SEED)
    }

    inline fun storage_signer(): signer acquires Dispatcher {
        object::generate_signer_for_extending(
            &borrow_global<Dispatcher>(storage_address()).extend_ref
        )
    }

    // Struct accessors
    public fun get_report_metadata_workflow_cid(
        report_metadata: &ReportMetadata
    ): vector<u8> {
        report_metadata.workflow_cid
    }

    public fun get_report_metadata_workflow_name(
        report_metadata: &ReportMetadata
    ): vector<u8> {
        report_metadata.workflow_name
    }

    public fun get_report_metadata_workflow_owner(
        report_metadata: &ReportMetadata
    ): vector<u8> {
        report_metadata.workflow_owner
    }

    public fun get_report_metadata_report_id(
        report_metadata: &ReportMetadata
    ): vector<u8> {
        report_metadata.report_id
    }

    #[test_only]
    public fun init_module_for_testing(publisher: &signer) {
        init_module(publisher);
    }

    #[test]
    fun test_parse_report_metadata() {
        let metadata =
            x"6d795f6964000000000000000000000000000000000000000000000000000000000000000000deadbeef00000000000000000000000000000000000000510001";
        let expected_workflow_cid =
            x"6d795f6964000000000000000000000000000000000000000000000000000000";
        let expected_workflow_name = x"000000000000DEADBEEF";
        let expected_workflow_owner = x"0000000000000000000000000000000000000051";
        let expected_report_id = x"0001";

        let parsed_metadata = parse_report_metadata(metadata);
        assert!(parsed_metadata.workflow_cid == expected_workflow_cid, 1);
        assert!(parsed_metadata.workflow_name == expected_workflow_name, 1);
        assert!(parsed_metadata.workflow_owner == expected_workflow_owner, 1);
        assert!(parsed_metadata.report_id == expected_report_id, 1);
    }

    #[test_only]
    fun init_module_deprecated(publisher: &signer) {
        assert!(signer::address_of(publisher) == @platform_secondary, 1);

        let constructor_ref = object::create_named_object(publisher, APP_OBJECT_SEED);

        let extend_ref = object::generate_extend_ref(&constructor_ref);
        let transfer_ref = object::generate_transfer_ref(&constructor_ref);
        let object_signer = object::generate_signer(&constructor_ref);

        move_to(
            &object_signer,
            Dispatcher {
                dispatcher: table::new(),
                address_to_typeinfo: table::new(),
                extend_ref,
                transfer_ref
            }
        );
    }

    #[test_only]
    fun register_v2_for_test<T: drop>(
        account: &signer, callback: FunctionInfo, _proof: T
    ) acquires Dispatcher, DispatcherV2 {
        if (!exists<DispatcherV2>(storage_address())) {
            move_to(
                &storage_signer(),
                DispatcherV2 {
                    dispatcher: smart_table::new(),
                    address_to_typeinfo: smart_table::new()
                }
            );
        };

        let typename = type_info::type_name<T>();
        let constructor_ref =
            object::create_named_object(&storage_signer(), *string::bytes(&typename));
        let extend_ref = object::generate_extend_ref(&constructor_ref);
        let metadata =
            fungible_asset::add_fungibility(
                &constructor_ref,
                option::none(),
                // this was `typename` but it fails due to ENAME_TOO_LONG
                string::utf8(b"storage"),
                string::utf8(b"dis"),
                0,
                string::utf8(b""),
                string::utf8(b"")
            );
        dispatchable_fungible_asset::register_derive_supply_dispatch_function(
            &constructor_ref, option::some(callback)
        );

        let dispatcher = borrow_global_mut<DispatcherV2>(storage_address());
        smart_table::add(
            &mut dispatcher.dispatcher,
            type_info::type_of<T>(),
            Entry { metadata, extend_ref }
        );
        smart_table::add(
            &mut dispatcher.address_to_typeinfo,
            signer::address_of(account),
            type_info::type_of<T>()
        );
    }

    #[test_only]
    fun register_deprecated<T: drop>(
        account: &signer, callback: FunctionInfo, _proof: T
    ) acquires Dispatcher {
        let typename = type_info::type_name<T>();
        let constructor_ref =
            object::create_named_object(&storage_signer(), *string::bytes(&typename));
        let extend_ref = object::generate_extend_ref(&constructor_ref);
        let metadata =
            fungible_asset::add_fungibility(
                &constructor_ref,
                option::none(),
                // this was `typename` but it fails due to ENAME_TOO_LONG
                string::utf8(b"storage"),
                string::utf8(b"dis"),
                0,
                string::utf8(b""),
                string::utf8(b"")
            );
        dispatchable_fungible_asset::register_derive_supply_dispatch_function(
            &constructor_ref, option::some(callback)
        );

        let dispatcher = borrow_global_mut<Dispatcher>(storage_address());
        table::add(
            &mut dispatcher.dispatcher,
            type_info::type_of<T>(),
            Entry { metadata, extend_ref }
        );
        table::add(
            &mut dispatcher.address_to_typeinfo,
            signer::address_of(account),
            type_info::type_of<T>()
        );
    }

    #[test_only]
    struct TestProof has drop {}

    #[test_only]
    struct TestProof2 has drop {}

    #[test_only]
    struct TestProof3 has drop {}

    #[test_only]
    struct TestProof4 has drop {}

    #[test_only]
    public fun test_callback<T: key>(_metadata: Object<T>): option::Option<u128> {
        option::none()
    }

    #[test_only]
    fun test_callback_info(publisher: &signer): FunctionInfo {
        aptos_framework::function_info::new_function_info(
            publisher,
            string::utf8(b"storage"),
            string::utf8(b"test_callback")
        )
    }

    #[test_only]
    fun assert_round_trip<T: drop>(
        receiver: address, proof: T
    ) acquires Dispatcher, DispatcherV2, DispatcherV3, Storage {
        let callback_metadata = vector[1, 2, 3, 4];
        let callback_data = vector[5, 6, 7, 8, 9];
        insert(receiver, callback_metadata, callback_data);
        let (received_metadata, received_data) = retrieve<T>(proof);
        assert!(received_metadata == callback_metadata, 1);
        assert!(received_data == callback_data, 2);
    }

    #[test_only]
    fun create_receiver(publisher: &signer, seed: vector<u8>): signer {
        let (receiver, _) =
            aptos_framework::account::create_resource_account(publisher, seed);
        receiver
    }

    #[test(publisher = @platform_secondary)]
    fun test_register_v3(publisher: &signer) acquires Dispatcher, DispatcherV2, DispatcherV3, Storage {
        init_module_for_testing(publisher);
        assert!(is_registration_open(), 1);

        register(publisher, test_callback_info(publisher), TestProof {});

        assert!(is_migrated_to_v3(@platform_secondary), 2);
        assert!(!exists<DispatcherV2>(storage_address()), 3);
        assert_round_trip(@platform_secondary, TestProof {});
    }

    #[test(publisher = @platform_secondary)]
    #[expected_failure(abort_code = 0x80004, location = Self)]
    fun test_register_v2_receiver_again(
        publisher: &signer
    ) acquires Dispatcher, DispatcherV2, DispatcherV3 {
        init_module_for_testing(publisher);
        let callback = test_callback_info(publisher);
        register_v2_for_test(publisher, callback, TestProof {});

        register(publisher, callback, TestProof2 {});
    }

    #[test(publisher = @platform_secondary)]
    fun test_v3_migration(
        publisher: &signer
    ) acquires Dispatcher, DispatcherV2, DispatcherV3, Storage {
        init_module_deprecated(publisher);
        let callback = test_callback_info(publisher);

        let v1_receiver = create_receiver(publisher, b"V1");
        let v2_receiver = create_receiver(publisher, b"V2");
        let v3_receiver = create_receiver(publisher, b"V3");
        let v1_addr = signer::address_of(&v1_receiver);
        let v2_addr = signer::address_of(&v2_receiver);
        let v3_addr = signer::address_of(&v3_receiver);

        register_deprecated(publisher, callback, TestProof {});
        register_deprecated(&v1_receiver, callback, TestProof2 {});
        migrate_to_v2(vector[@platform_secondary]);
        register_v2_for_test(&v2_receiver, callback, TestProof3 {});
        register(&v3_receiver, callback, TestProof4 {});

        // mixed state: @platform_secondary and v2_addr in V2, v1_addr in V1, v3_addr in V3
        assert!(!is_migrated_to_v3(@platform_secondary), 1);
        assert!(!is_migrated_to_v3(v1_addr), 2);
        assert!(!is_migrated_to_v3(v2_addr), 3);
        assert!(is_migrated_to_v3(v3_addr), 4);
        assert_round_trip(@platform_secondary, TestProof {});
        assert_round_trip(v1_addr, TestProof2 {});
        assert_round_trip(v2_addr, TestProof3 {});
        assert_round_trip(v3_addr, TestProof4 {});

        migrate_to_v3(vector[@platform_secondary, v1_addr]);
        migrate_to_v3(vector[v2_addr]);

        assert!(is_migrated_to_v3(@platform_secondary), 5);
        assert!(is_migrated_to_v3(v1_addr), 6);
        assert!(is_migrated_to_v3(v2_addr), 7);

        let dispatcher_v2 = borrow_global<DispatcherV2>(storage_address());
        assert!(smart_table::length(&dispatcher_v2.dispatcher) == 0, 8);
        assert!(smart_table::length(&dispatcher_v2.address_to_typeinfo) == 0, 9);
        let dispatcher = borrow_global<Dispatcher>(storage_address());
        assert!(!table::contains(&dispatcher.address_to_typeinfo, v1_addr), 10);
        assert!(
            !table::contains(&dispatcher.dispatcher, type_info::type_of<TestProof2>()),
            11
        );

        assert_round_trip(@platform_secondary, TestProof {});
        assert_round_trip(v1_addr, TestProof2 {});
        assert_round_trip(v2_addr, TestProof3 {});
        assert_round_trip(v3_addr, TestProof4 {});
    }

    #[test(publisher = @platform_secondary)]
    #[expected_failure]
    fun test_migrate_to_v3_unknown_receiver(
        publisher: &signer
    ) acquires Dispatcher, DispatcherV2, DispatcherV3 {
        init_module_for_testing(publisher);
        migrate_to_v3(vector[@0xBEEF]);
    }

    #[test(publisher = @platform_secondary)]
    #[expected_failure]
    fun test_migrate_to_v3_twice(publisher: &signer) acquires Dispatcher, DispatcherV2, DispatcherV3 {
        init_module_for_testing(publisher);
        register(publisher, test_callback_info(publisher), TestProof {});
        migrate_to_v3(vector[@platform_secondary]);
    }

    #[test(publisher = @platform_secondary)]
    #[expected_failure(abort_code = E_UNKNOWN_RECEIVER, location = Self)]
    fun test_insert_unknown_receiver(
        publisher: &signer
    ) acquires Dispatcher, DispatcherV2, DispatcherV3 {
        init_module_for_testing(publisher);
        insert(@0xBEEF, vector[], vector[]);
    }

    #[test(publisher = @platform_secondary)]
    fun test_v2_migration(
        publisher: &signer
    ) acquires Dispatcher, DispatcherV2, DispatcherV3, Storage {
        init_module_deprecated(publisher);

        let test_callback =
            aptos_framework::function_info::new_function_info(
                publisher,
                string::utf8(b"storage"),
                string::utf8(b"test_callback")
            );

        register_deprecated(publisher, test_callback, TestProof {});

        let (derived_publisher, _) =
            aptos_framework::account::create_resource_account(
                publisher, b"TEST_V2_MIGRATION"
            );
        let (derived_publisher2, _) =
            aptos_framework::account::create_resource_account(
                publisher, b"TEST_V2_MIGRATION_2"
            );
        let (derived_publisher3, _) =
            aptos_framework::account::create_resource_account(
                publisher, b"TEST_V2_MIGRATION_3"
            );

        register_deprecated(&derived_publisher, test_callback, TestProof2 {});
        register_deprecated(&derived_publisher2, test_callback, TestProof3 {});

        let callback_metadata = vector[1, 2, 3, 4];
        let callback_data = vector[5, 6, 7, 8, 9];

        // test initial migration
        {
            // test that insert and retrieve work before migration
            insert(signer::address_of(publisher), callback_metadata, callback_data);
            let (received_metadata, received_data) = retrieve<TestProof>(TestProof {});
            assert!(callback_metadata == received_metadata, 1);
            assert!(callback_data == received_data, 1);

            let derived_addr = signer::address_of(&derived_publisher);
            migrate_to_v2(vector[@platform_secondary, derived_addr]);

            // test that insert and retrieve still work after migration
            insert(signer::address_of(publisher), callback_metadata, callback_data);
            let (received_metadata, received_data) = retrieve<TestProof>(TestProof {});
            assert!(callback_metadata == received_metadata, 1);
            assert!(callback_data == received_data, 1);

            let dispatcher = borrow_global<Dispatcher>(storage_address());
            assert!(
                !table::contains(
                    &dispatcher.dispatcher, type_info::type_of<TestProof>()
                ),
                1
            );
            assert!(
                !table::contains(&dispatcher.address_to_typeinfo, @platform_secondary),
                1
            );
            assert!(
                !table::contains(
                    &dispatcher.dispatcher, type_info::type_of<TestProof2>()
                ),
                1
            );
            assert!(!table::contains(&dispatcher.address_to_typeinfo, derived_addr), 1);

            let dispatcher_v2 = borrow_global<DispatcherV2>(storage_address());
            assert!(
                smart_table::contains(
                    &dispatcher_v2.dispatcher, type_info::type_of<TestProof>()
                ),
                1
            );
            assert!(
                smart_table::contains(
                    &dispatcher_v2.address_to_typeinfo, @platform_secondary
                ),
                1
            );
            assert!(
                smart_table::contains(
                    &dispatcher_v2.dispatcher, type_info::type_of<TestProof2>()
                ),
                1
            );
            assert!(
                smart_table::contains(&dispatcher_v2.address_to_typeinfo, derived_addr),
                1
            );
        };

        // migrate a second time, when DispatcherV2 already exists.
        {
            let derived_addr = signer::address_of(&derived_publisher2);
            migrate_to_v2(vector[derived_addr]);

            let dispatcher = borrow_global<Dispatcher>(storage_address());
            assert!(
                !table::contains(
                    &dispatcher.dispatcher, type_info::type_of<TestProof3>()
                ),
                1
            );
            assert!(!table::contains(&dispatcher.address_to_typeinfo, derived_addr), 1);

            let dispatcher_v2 = borrow_global<DispatcherV2>(storage_address());
            assert!(
                smart_table::contains(
                    &dispatcher_v2.dispatcher, type_info::type_of<TestProof3>()
                ),
                1
            );
            assert!(
                smart_table::contains(&dispatcher_v2.address_to_typeinfo, derived_addr),
                1
            );
        };

        // test the upgraded register function
        {
            let derived_addr = signer::address_of(&derived_publisher3);
            register_v2_for_test(&derived_publisher3, test_callback, TestProof4 {});

            let dispatcher = borrow_global<Dispatcher>(storage_address());
            assert!(
                !table::contains(
                    &dispatcher.dispatcher, type_info::type_of<TestProof4>()
                ),
                1
            );
            assert!(!table::contains(&dispatcher.address_to_typeinfo, derived_addr), 1);

            let dispatcher_v2 = borrow_global<DispatcherV2>(storage_address());
            assert!(
                smart_table::contains(
                    &dispatcher_v2.dispatcher, type_info::type_of<TestProof4>()
                ),
                1
            );
            assert!(
                smart_table::contains(&dispatcher_v2.address_to_typeinfo, derived_addr),
                1
            );
        }
    }
}
