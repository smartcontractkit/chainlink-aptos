package logpoller

import (
	"context"
	"errors"
	"fmt"
	"testing"
	"time"

	aptos "github.com/aptos-labs/aptos-go-sdk"
	"github.com/aptos-labs/aptos-go-sdk/api"
	"github.com/patrickmn/go-cache"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/smartcontractkit/chainlink-common/pkg/logger"
	"github.com/smartcontractkit/chainlink-common/pkg/types/query"

	"github.com/smartcontractkit/chainlink-aptos/relayer/chainreader/config"
	"github.com/smartcontractkit/chainlink-aptos/relayer/chainreader/db"
	"github.com/smartcontractkit/chainlink-aptos/relayer/monitor/mocks"
	"github.com/smartcontractkit/chainlink-aptos/relayer/types"
)

func TestPreDispatchAbort(t *testing.T) {
	t.Parallel()

	var offRamp aptos.AccountAddress
	require.NoError(t, offRamp.ParseStringRelaxed("0xa1"))
	zeroPaddedOffRamp := "0x00000000000000000000000000000000000000000000000000000000000000a1"

	tests := []struct {
		name     string
		vmStatus string
		want     bool
	}{
		{
			name:     "unknown source chain selector is pre-dispatch",
			vmStatus: "Move abort in 0xa1::offramp: E_UNKNOWN_SOURCE_CHAIN_SELECTOR(0x10004) at code offset 30",
			want:     true,
		},
		{
			name:     "token data mismatch is pre-dispatch",
			vmStatus: "Move abort in 0xa1::offramp: E_TOKEN_DATA_MISMATCH(0x10008)",
			want:     true,
		},
		{
			name:     "root not committed is pre-dispatch",
			vmStatus: "Move abort in 0xa1::offramp: E_ROOT_NOT_COMMITTED(0x10009) at code offset 12",
			want:     true,
		},
		{
			name:     "source chain not enabled is pre-dispatch",
			vmStatus: "Move abort in 0xa1::offramp: E_SOURCE_CHAIN_NOT_ENABLED(0x5000b)",
			want:     true,
		},
		{
			name:     "unsupported token is pre-dispatch",
			vmStatus: "Move abort in 0xa1::offramp: E_UNSUPPORTED_TOKEN(0x30011)",
			want:     true,
		},
		{
			name:     "fungible asset type mismatch is pre-dispatch",
			vmStatus: "Move abort in 0xa1::offramp: E_FUNGIBLE_ASSET_TYPE_MISMATCH(0x30014)",
			want:     true,
		},
		{
			name:     "fungible asset amount mismatch is pre-dispatch",
			vmStatus: "Move abort in 0xa1::offramp: E_FUNGIBLE_ASSET_AMOUNT_MISMATCH(0x30015)",
			want:     true,
		},
		{
			name:     "bare token pool abort code is pre-dispatch",
			vmStatus: "Move abort in 0xa1::offramp: 0x30011",
			want:     true,
		},
		{
			name:     "zero padded offramp address still places the abort",
			vmStatus: "Move abort in " + zeroPaddedOffRamp + "::offramp: E_ROOT_NOT_COMMITTED(0x10009)",
			want:     true,
		},
		{
			name:     "bare abort code is pre-dispatch when the code is",
			vmStatus: "Move abort in 0xa1::offramp: 0x10009",
			want:     true,
		},
		{
			name:     "bare abort code with zero padded address is pre-dispatch",
			vmStatus: "Move abort in " + zeroPaddedOffRamp + "::offramp: 0x10004",
			want:     true,
		},
		{
			name:     "named abort code with description is pre-dispatch",
			vmStatus: "Move abort in 0xa1::offramp: E_ROOT_NOT_COMMITTED(0x10009): Root not committed",
			want:     true,
		},
		{
			name:     "bare receiver induced abort code is a failure",
			vmStatus: "Move abort in 0xa1::offramp: 0x1001a",
			want:     false,
		},
		{
			name:     "abort in an offramp function is pre-dispatch when the code is",
			vmStatus: "Move abort in 0xa1::offramp::execute_single_report: E_ROOT_NOT_COMMITTED(0x10009)",
			want:     true,
		},
		{
			name:     "receiver induced abort inside the offramp is a failure",
			vmStatus: "Move abort in 0xa1::offramp::calculate_message_hash: E_CALCULATE_MESSAGE_HASH_INVALID_ARGUMENTS(0x1001a)",
			want:     false,
		},
		{
			name:     "runtime failure in the offramp is a failure",
			vmStatus: "Execution failed in 0xa1::offramp::execute at code offset 12",
			want:     false,
		},
		{
			name:     "other offramp abort codes are failures",
			vmStatus: "Move abort in 0xa1::offramp: E_DEST_CHAIN_SELECTOR_MISMATCH(0x10007)",
			want:     false,
		},
		{
			name:     "abort at the receiver is a failure",
			vmStatus: "Move abort in 0xd4::receiver: E_REJECTED(0x1)",
			want:     false,
		},
		{
			name:     "abort at the ccip package is a failure",
			vmStatus: "Move abort in 0x2::ccip: E_INVALID_MESSAGE(0x1000c)",
			want:     false,
		},
		{
			name:     "abort naming the offramp outside its location is a failure",
			vmStatus: "Move abort in 0xd4::receiver: E_SOME_ERROR(0x1) at code offset 8 in 0xa1::offramp",
			want:     false,
		},
		{
			name:     "abort without a code is a failure",
			vmStatus: "Move abort in 0xa1::offramp",
			want:     false,
		},
		{
			name:     "unparseable status is a failure",
			vmStatus: "Out of gas",
			want:     false,
		},
	}

	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()
			assert.Equal(t, test.want, preDispatchAbort(test.vmStatus, offRamp, "offramp"))
		})
	}
}

// validReportHex is an Any2Aptos execution report fixture copied from the
// chainreader deserializer tests.
const validReportHex = "0xd91ad9c94fba41de8869e580deb6dbc08e84fb41431d41d04f8849ed00be4a070dca7c34e2f78ecdd91ad9c94fba41de15a9c133ee53500a0300000000000000000000000000000014e30b40bfb1baeed9e4c62f145be85eb3d19ae932184920616d206120746573742063636970206d6573736167654010af5717948371a0b649a59530f8e80e0e1247e015f05f1f3e09c715288dd040420f00000000000000000000000000000000000000000000000000000000000114bd10ffa3815c010d5cf7d38815a0eaabc959eb84a1b6cf2e878987deb2624f9a122297abf6332d45b48c4df6fc3ea705f810980fa08601002000000000000000000000000000000000000000000000000000000000000000120000c16ff2862300000000000000000000000000000000000000000000000000010000"

// reportSourceChainSelector is the source chain selector encoded in validReportHex.
const reportSourceChainSelector uint64 = 16015286601757825753

// fakeTxStore is a test double for the txStore interface.
type fakeTxStore struct {
	sequence      uint64
	configRecords []db.EventRecord
	queryErr      error
	insertErr     error
	updateErr     error
	updatedTo     []uint64
	inserted      []db.EventRecord
}

func (f *fakeTxStore) GetTransmitterSequenceNum(context.Context, string) (uint64, error) {
	return f.sequence, nil
}

func (f *fakeTxStore) UpdateTransmitterSequence(_ context.Context, _ string, sequenceNumber uint64) error {
	if f.updateErr != nil {
		return f.updateErr
	}
	f.updatedTo = append(f.updatedTo, sequenceNumber)
	return nil
}

func (f *fakeTxStore) InsertEvents(_ context.Context, records []db.EventRecord) error {
	if f.insertErr != nil {
		return f.insertErr
	}
	f.inserted = append(f.inserted, records...)
	return nil
}

func (f *fakeTxStore) QueryEvents(context.Context, string, string, string, []query.Expression, query.LimitAndSort) ([]db.EventRecord, error) {
	if f.queryErr != nil {
		return nil, f.queryErr
	}
	return f.configRecords, nil
}

// sourceChainConfigRecord returns a SourceChainConfigSet row that
// getSourceChainConfig decodes into a non-nil config.
func sourceChainConfigRecord() db.EventRecord {
	return db.EventRecord{Data: map[string]any{
		"source_chain_selector": fmt.Sprintf("%d", reportSourceChainSelector),
		"source_chain_config": map[string]any{
			"router":     "0x1",
			"is_enabled": true,
			"on_ramp":    "0x1234",
		},
	}}
}

// buildTxPoller constructs a minimal AptosLogPoller wired to a fake txStore.
func buildTxPoller(t *testing.T, client aptos.AptosRpcClient, store *fakeTxStore) *AptosLogPoller {
	t.Helper()
	cfg := DefaultConfigSet
	batchSize := uint64(10)
	cfg.TxBatchSize = &batchSize

	lp := &AptosLogPoller{
		lggr:    logger.Named(logger.Test(t), "tx-poller-test"),
		txStore: store,
		config:  &cfg,
		getClient: func() (aptos.AptosRpcClient, error) {
			return client, nil
		},
		chainInfo: types.ChainInfo{
			ChainFamilyName: "aptos",
			ChainID:         "test-chain",
			NetworkName:     "test-net",
		},
		blockCache: cache.New(time.Minute, time.Minute),
		modules:    make(map[string]*moduleInfo),
	}

	require.NoError(t, lp.RegisterModule(context.Background(), "OffRamp", boundAddr(t, "0x1"), "offramp",
		map[string]*config.ChainReaderEvent{
			"ExecutionStateChanged": {
				EventHandleStructName: "ExecutionStateChanged",
				EventHandleFieldName:  "execution_state_changed",
			},
			"SourceChainConfigSet": {
				EventHandleStructName: "SourceChainConfigSet",
				EventHandleFieldName:  "source_chain_config_set",
			},
		}))

	return lp
}

// testUserTx wraps a user transaction as the committed transaction returned by the RPC.
func testUserTx(tx *api.UserTransaction) *api.CommittedTransaction {
	return &api.CommittedTransaction{Type: api.TransactionVariantUser, Inner: tx}
}

// failedExecuteTx returns a failed call to the test module's offramp::execute at 0x1.
func failedExecuteTx(sequenceNumber, version uint64, vmStatus string, args []any) *api.CommittedTransaction {
	return testUserTx(&api.UserTransaction{
		Success:        false,
		VmStatus:       vmStatus,
		SequenceNumber: sequenceNumber,
		Version:        version,
		Payload: &api.TransactionPayload{
			Type: api.TransactionPayloadVariantEntryFunction,
			Inner: &api.TransactionPayloadEntryFunction{
				Function:  "0x1::offramp::execute",
				Arguments: args,
			},
		},
	})
}

func TestSyncTransmitterTxs_PersistsFailureAndAdvances(t *testing.T) {
	t.Parallel()

	store := &fakeTxStore{sequence: 5, configRecords: []db.EventRecord{sourceChainConfigRecord()}}
	rpc := mocks.NewAptosRpcClient(t)
	rpc.On("AccountTransactions", mock.Anything, mock.Anything, mock.Anything).
		Return([]*api.CommittedTransaction{failedExecuteTx(5, 100, "", []any{"0x1", validReportHex})}, nil).Once()
	rpc.On("BlockByVersion", uint64(100), false).Return(testBlock(), nil).Once()

	lp := buildTxPoller(t, rpc, store)

	processed, err := lp.syncTransmitterTxs(context.Background(), boundAddr(t, "0xbeef"), 10)
	require.NoError(t, err)
	assert.Equal(t, 1, processed)
	require.Len(t, store.inserted, 1)
	assert.Equal(t, uint64(100), store.inserted[0].TxVersion)
	assert.Equal(t, "0x1::offramp::ExecutionStateChanged", store.inserted[0].EventHandle)
	assert.Equal(t, uint8(3), store.inserted[0].Data["state"])
	assert.Equal(t, []uint64{6}, store.updatedTo)
}

func TestSyncTransmitterTxs_LegitimateSkipsAdvanceCursor(t *testing.T) {
	t.Parallel()

	store := &fakeTxStore{sequence: 5}
	rpc := mocks.NewAptosRpcClient(t)
	txns := []*api.CommittedTransaction{
		testUserTx(&api.UserTransaction{Success: true, SequenceNumber: 5, Version: 100}),
		testUserTx(&api.UserTransaction{
			Success:        false,
			SequenceNumber: 6,
			Version:        101,
			Payload: &api.TransactionPayload{
				Type:  api.TransactionPayloadVariantEntryFunction,
				Inner: &api.TransactionPayloadEntryFunction{Function: "0x1::coin::transfer"},
			},
		}),
		testUserTx(&api.UserTransaction{
			Success:        false,
			SequenceNumber: 7,
			Version:        102,
			Payload:        &api.TransactionPayload{Type: api.TransactionPayloadVariantScript},
		}),
		failedExecuteTx(8, 103, "Move abort in 0x1::offramp: E_ROOT_NOT_COMMITTED(0x10009)", nil),
	}
	rpc.On("AccountTransactions", mock.Anything, mock.Anything, mock.Anything).Return(txns, nil).Once()

	lp := buildTxPoller(t, rpc, store)

	processed, err := lp.syncTransmitterTxs(context.Background(), boundAddr(t, "0xbeef"), 10)
	require.NoError(t, err)
	assert.Equal(t, 0, processed)
	assert.Empty(t, store.inserted)
	assert.Equal(t, []uint64{9}, store.updatedTo)
}

func TestSyncTransmitterTxs_ReportDecodeFailureStopsBatch(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		args []any
	}{
		{name: "report is not a hex string", args: []any{"0x1", 42}},
		{name: "report hex does not decode", args: []any{"0x1", "0xzz"}},
		{name: "report does not deserialize", args: []any{"0x1", "0xdeadbeef"}},
		{name: "wrong argument count", args: []any{"0x1"}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			store := &fakeTxStore{sequence: 5}
			rpc := mocks.NewAptosRpcClient(t)
			// The first transaction is valid; the batch must stop at the second
			// and persist neither, so no cursor advance is lost.
			rpc.On("AccountTransactions", mock.Anything, mock.Anything, mock.Anything).
				Return([]*api.CommittedTransaction{
					failedExecuteTx(5, 100, "", []any{"0x1", validReportHex}),
					failedExecuteTx(6, 101, "", test.args),
				}, nil).Once()

			lp := buildTxPoller(t, rpc, store)

			_, err := lp.syncTransmitterTxs(context.Background(), boundAddr(t, "0xbeef"), 10)
			require.Error(t, err)
			assert.Empty(t, store.inserted)
			assert.Empty(t, store.updatedTo)
		})
	}
}

func TestSyncTransmitterTxs_SourceChainConfigFailureStopsBatch(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name  string
		store *fakeTxStore
	}{
		{name: "config query fails", store: &fakeTxStore{sequence: 5, queryErr: errors.New("db unavailable")}},
		{name: "no config found", store: &fakeTxStore{sequence: 5}},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			t.Parallel()

			rpc := mocks.NewAptosRpcClient(t)
			rpc.On("AccountTransactions", mock.Anything, mock.Anything, mock.Anything).
				Return([]*api.CommittedTransaction{failedExecuteTx(5, 100, "", []any{"0x1", validReportHex})}, nil).Once()

			lp := buildTxPoller(t, rpc, test.store)

			_, err := lp.syncTransmitterTxs(context.Background(), boundAddr(t, "0xbeef"), 10)
			require.Error(t, err)
			assert.Empty(t, test.store.inserted)
			assert.Empty(t, test.store.updatedTo)
		})
	}
}

func TestSyncTransmitterTxs_BlockHeadFailureStopsBatch(t *testing.T) {
	t.Parallel()

	store := &fakeTxStore{sequence: 5, configRecords: []db.EventRecord{sourceChainConfigRecord()}}
	rpc := mocks.NewAptosRpcClient(t)
	rpc.On("AccountTransactions", mock.Anything, mock.Anything, mock.Anything).
		Return([]*api.CommittedTransaction{failedExecuteTx(5, 100, "", []any{"0x1", validReportHex})}, nil).Once()
	rpc.On("BlockByVersion", uint64(100), false).Return(nil, errors.New("rpc unavailable")).Once()

	lp := buildTxPoller(t, rpc, store)

	_, err := lp.syncTransmitterTxs(context.Background(), boundAddr(t, "0xbeef"), 10)
	require.Error(t, err)
	assert.Empty(t, store.inserted)
	assert.Empty(t, store.updatedTo)
}

func TestSyncTransmitterTxs_InsertFailureStopsBatch(t *testing.T) {
	t.Parallel()

	store := &fakeTxStore{
		sequence:      5,
		configRecords: []db.EventRecord{sourceChainConfigRecord()},
		insertErr:     errors.New("insert failed"),
	}
	rpc := mocks.NewAptosRpcClient(t)
	rpc.On("AccountTransactions", mock.Anything, mock.Anything, mock.Anything).
		Return([]*api.CommittedTransaction{failedExecuteTx(5, 100, "", []any{"0x1", validReportHex})}, nil).Once()
	rpc.On("BlockByVersion", uint64(100), false).Return(testBlock(), nil).Once()

	lp := buildTxPoller(t, rpc, store)

	_, err := lp.syncTransmitterTxs(context.Background(), boundAddr(t, "0xbeef"), 10)
	require.Error(t, err)
	assert.Empty(t, store.updatedTo)
}

func TestSyncTransmitterTxs_UpdateSequenceFailureReturnsError(t *testing.T) {
	t.Parallel()

	store := &fakeTxStore{
		sequence:      5,
		configRecords: []db.EventRecord{sourceChainConfigRecord()},
		updateErr:     errors.New("update failed"),
	}
	rpc := mocks.NewAptosRpcClient(t)
	rpc.On("AccountTransactions", mock.Anything, mock.Anything, mock.Anything).
		Return([]*api.CommittedTransaction{failedExecuteTx(5, 100, "", []any{"0x1", validReportHex})}, nil).Once()
	rpc.On("BlockByVersion", uint64(100), false).Return(testBlock(), nil).Once()

	lp := buildTxPoller(t, rpc, store)

	_, err := lp.syncTransmitterTxs(context.Background(), boundAddr(t, "0xbeef"), 10)
	require.Error(t, err)
	require.Len(t, store.inserted, 1)
	assert.Empty(t, store.updatedTo)
}
