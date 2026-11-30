package chain

import (
	"net/http"
	"net/http/httptest"
	"testing"
	"time"

	"github.com/aptos-labs/aptos-go-sdk"
	commonconfig "github.com/smartcontractkit/chainlink-common/pkg/config"
	"github.com/smartcontractkit/chainlink-common/pkg/logger"
	"github.com/stretchr/testify/require"

	"github.com/smartcontractkit/chainlink-aptos/relayer/config"
)

func newTestChain(t *testing.T, clientTimeout time.Duration, nodeURL string) *chain {
	t.Helper()
	name := "test-node"
	return &chain{
		id:            "2",
		cfg:           &config.TOMLConfig{ChainID: "2", Nodes: config.Nodes{{Name: &name, URL: commonconfig.MustParseURL(nodeURL)}}},
		lggr:          logger.Test(t),
		clientCache:   make(map[string]aptos.AptosRpcClient),
		clientTimeout: clientTimeout,
		headerRT:      NewHeaderCapturingRoundTripper(nil),
	}
}

func TestGetClient_StalledNodeReturnsWithinTimeout(t *testing.T) {
	t.Parallel()

	requested := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(requested)
		<-r.Context().Done() // never respond; return only when the client gives up
	}))
	defer ts.Close()

	ch := newTestChain(t, 100*time.Millisecond, ts.URL)

	errCh := make(chan error, 1)
	go func() {
		_, err := ch.GetClient()
		errCh <- err
	}()

	select {
	case <-requested:
	case <-time.After(5 * time.Second):
		t.Fatal("node was never contacted")
	}
	select {
	case err := <-errCh:
		require.Error(t, err)
	case <-time.After(5 * time.Second):
		t.Fatal("GetClient did not return after the request timeout")
	}
}

func TestGetClient_MutexNotHeldDuringChainIDCheck(t *testing.T) {
	t.Parallel()

	requested := make(chan struct{})
	release := make(chan struct{})
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		close(requested)
		<-release
	}))
	defer ts.Close()

	ch := newTestChain(t, time.Minute, ts.URL)

	errCh := make(chan error, 1)
	go func() {
		_, err := ch.GetClient()
		errCh <- err
	}()

	select {
	case <-requested:
	case <-time.After(5 * time.Second):
		t.Fatal("chain id verification never reached the node")
	}

	locked := make(chan struct{})
	go func() {
		ch.clientCacheMu.Lock()
		close(locked)
		ch.clientCacheMu.Unlock()
	}()
	select {
	case <-locked:
	case <-time.After(time.Second):
		t.Fatal("clientCacheMu is held across the chain id RPC")
	}

	close(release)
	require.Error(t, <-errCh)
}
