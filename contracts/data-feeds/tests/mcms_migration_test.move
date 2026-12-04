#[test_only]
module data_feeds::mcms_migration_test {
    use data_feeds::mcms_migration;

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
