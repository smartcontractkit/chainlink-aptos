/// Test receiver: registers with the forwarder storage on publish and records every report.
module test_receiver::receiver {
    use std::option;
    use std::signer;
    use std::string;

    use aptos_framework::object;

    struct OnReport has drop {}

    struct Received has key {
        count: u64,
        last_data: vector<u8>
    }

    fun init_module(publisher: &signer) {
        assert!(signer::address_of(publisher) == @test_receiver, 1);
        let cb =
            aptos_framework::function_info::new_function_info(
                publisher, string::utf8(b"receiver"), string::utf8(b"on_report")
            );
        platform::storage::register(publisher, cb, OnReport {});
        move_to(publisher, Received { count: 0, last_data: vector[] });
    }

    public fun on_report<T: key>(_meta: object::Object<T>): option::Option<u128> acquires Received {
        let (_metadata, data) = platform::storage::retrieve(OnReport {});
        let received = borrow_global_mut<Received>(@test_receiver);
        received.count = received.count + 1;
        received.last_data = data;
        option::none()
    }

    #[view]
    public fun get_received(): (u64, vector<u8>) acquires Received {
        let received = borrow_global<Received>(@test_receiver);
        (received.count, received.last_data)
    }
}
