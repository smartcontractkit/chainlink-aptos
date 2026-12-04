package chain

import (
	"context"
	"encoding/base64"
	"fmt"
	"testing"

	"github.com/stretchr/testify/require"

	"github.com/smartcontractkit/chainlink-common/pkg/chains"

	"github.com/smartcontractkit/chainlink-aptos/relayer/config"
)

func pageToken(page, size int) string {
	return base64.RawStdEncoding.EncodeToString([]byte(fmt.Sprintf("page=%d&size=%d", page, size)))
}

func TestListNodeStatuses_PageBounds(t *testing.T) {
	t.Parallel()

	n1, n2 := "node-1", "node-2"
	c := &chain{cfg: &config.TOMLConfig{Nodes: config.Nodes{
		{Name: &n1},
		{Name: &n2},
	}}}

	tests := []struct {
		name      string
		pageSize  int32
		pageToken string
		wantErr   bool
		wantStats int
	}{
		{name: "negative page", pageSize: 1, pageToken: pageToken(-1, 1), wantErr: true},
		{name: "negative start from size", pageSize: 1, pageToken: pageToken(1, -1), wantErr: true},
		{name: "page past end", pageSize: 1, pageToken: pageToken(2, 1), wantErr: true},
		{name: "negative size returns all", pageSize: 1, pageToken: pageToken(0, -1), wantStats: 2},
		{name: "zero size returns all", pageSize: 1, pageToken: pageToken(0, 0), wantStats: 2},
		{name: "core all-nodes call", pageSize: -1, pageToken: "", wantStats: 2},
		{name: "end clamps to total", pageSize: 1, pageToken: pageToken(0, 5), wantStats: 2},
		{name: "valid page", pageSize: 1, pageToken: pageToken(0, 1), wantStats: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stats, _, _, err := c.ListNodeStatuses(context.Background(), tt.pageSize, tt.pageToken)
			if tt.wantErr {
				require.ErrorIs(t, err, chains.ErrOutOfRange)
				return
			}
			require.NoError(t, err)
			require.Len(t, stats, tt.wantStats)
		})
	}
}
