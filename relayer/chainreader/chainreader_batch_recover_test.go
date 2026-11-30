package chainreader

import (
	"testing"

	"github.com/aptos-labs/aptos-go-sdk"
	"github.com/stretchr/testify/require"

	"github.com/smartcontractkit/chainlink-common/pkg/logger"
	"github.com/smartcontractkit/chainlink-common/pkg/types"
	aptos0 "github.com/smartcontractkit/chainlink-common/pkg/types/aptos"
)

type panickingViewClient struct {
	aptos.AptosRpcClient
}

func (panickingViewClient) View(*aptos.ViewPayload, ...uint64) ([]any, error) {
	panic("view client exploded")
}

func TestBatchGetLatestValuesRecoversReadPanic(t *testing.T) {
	const address = "0x0000000000000000000000000000000000000000000000000000000000000123"
	binding := types.BoundContract{Address: address, Name: "testContract"}

	reader := NewChainReader(logger.Test(t), panickingViewClient{}, aptos0.ContractReaderConfig{
		Modules: map[string]*aptos0.ContractReaderModule{
			"testContract": {
				Functions: map[string]*aptos0.ContractReaderFunction{
					"explode": {},
				},
			},
		},
	}, nil, nil)
	require.NoError(t, reader.Bind(t.Context(), []types.BoundContract{binding}))

	var out uint64
	result, err := reader.BatchGetLatestValues(t.Context(), types.BatchGetLatestValuesRequest{
		binding: {{ReadName: "explode", ReturnVal: &out}},
	})
	require.NoError(t, err)

	require.Len(t, result[binding], 1)
	_, readErr := result[binding][0].GetResult()
	require.ErrorContains(t, readErr, "panic in batch read explode")
}
