package chainreader

import (
	"testing"

	"github.com/aptos-labs/aptos-go-sdk"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	aptos0 "github.com/smartcontractkit/chainlink-common/pkg/types/aptos"

	"github.com/smartcontractkit/chainlink-aptos/relayer/monitor/mocks"
)

// TestComputeEventAccountAddress_RejectsMalformedViewResponse verifies that a view
// response that is not exactly one value returns an error instead of panicking on data[0].
func TestComputeEventAccountAddress_RejectsMalformedViewResponse(t *testing.T) {
	t.Parallel()

	var boundAddress aptos.AccountAddress
	require.NoError(t, boundAddress.ParseStringRelaxed("0x1"))
	eventConfig := &aptos0.ContractReaderEvent{EventAccountAddress: "test::get_event_address"}

	tests := []struct {
		name string
		data []any
	}{
		{name: "empty response", data: []any{}},
		{name: "two elements", data: []any{"0x1", "0x2"}},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			rpc := mocks.NewAptosRpcClient(t)
			reader := &aptosChainReader{
				client:                rpc,
				eventAccountAddresses: map[string]aptos.AccountAddress{},
			}
			rpc.On("View", mock.Anything).Return(tc.data, nil).Once()

			_, err := reader.computeEventAccountAddress(boundAddress, eventConfig)
			require.Error(t, err)
		})
	}
}
