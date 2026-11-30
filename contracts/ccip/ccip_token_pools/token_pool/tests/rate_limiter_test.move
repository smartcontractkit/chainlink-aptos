#[test_only]
module ccip_token_pool::rate_limiter_test {
    use std::timestamp;
    use ccip_token_pool::rate_limiter;

    const MAX_U64: u64 = 18446744073709551615;

    #[test(aptos_framework = @aptos_framework)]
    fun refill_with_max_rate_and_old_timestamp_clamps_to_capacity(
        aptos_framework: &signer
    ) {
        timestamp::set_time_has_started_for_testing(aptos_framework);

        let capacity = 1_000_000;
        let bucket = rate_limiter::new(true, capacity, MAX_U64);
        timestamp::update_global_time_for_test_secs(1_000_000_000);

        // The refill would overflow u64 and abort before the fix.
        rate_limiter::consume(&mut bucket, capacity);
    }

    #[test(aptos_framework = @aptos_framework)]
    fun set_token_bucket_config_recovers_bucket_with_overflowing_refill(
        aptos_framework: &signer
    ) {
        timestamp::set_time_has_started_for_testing(aptos_framework);

        let bucket = rate_limiter::new(true, 1_000_000, MAX_U64);
        timestamp::update_global_time_for_test_secs(1_000_000_000);

        // The old rate would abort the refill inside the config update.
        rate_limiter::set_token_bucket_config(&mut bucket, true, 1_000, 10);

        rate_limiter::consume(&mut bucket, 1_000);
    }

    #[test(aptos_framework = @aptos_framework)]
    #[expected_failure(abort_code = 0x10002, location = ccip_token_pool::rate_limiter)]
    fun set_token_bucket_config_refills_at_old_rate(
        aptos_framework: &signer
    ) {
        timestamp::set_time_has_started_for_testing(aptos_framework);

        let bucket = rate_limiter::new(true, 1_000_000, 1);
        timestamp::update_global_time_for_test_secs(100);

        rate_limiter::set_token_bucket_config(&mut bucket, true, 1_000_000, 1_000);

        rate_limiter::consume(&mut bucket, 101);
    }
}
