package logpoller

import (
	"context"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/smartcontractkit/chainlink-aptos/relayer/chainreader/config"
	"github.com/smartcontractkit/chainlink-aptos/relayer/monitor/mocks"
)

// TestRegisterModule_EmptyName_FallsBackToModuleKey verifies that an omitted module
// Name resolves to the map key, the same event handle ChainReader.QueryKey builds.
func TestRegisterModule_EmptyName_FallsBackToModuleKey(t *testing.T) {
	t.Parallel()

	lp := buildPoller(t, mocks.NewAptosRpcClient(t), &fakeEventStore{})
	addr := boundAddr(t, "0x1")
	events := map[string]*config.ChainReaderEvent{"MyEvent": testEventConfig("my_events")}

	require.NoError(t, lp.RegisterModule(context.Background(), "MyModule", addr, "", events))

	_, eventHandle, _, err := lp.getEventConfig("MyModule", "MyEvent")
	require.NoError(t, err)
	assert.Equal(t, addr.String()+"::MyModule::TestHandle", eventHandle)
}
