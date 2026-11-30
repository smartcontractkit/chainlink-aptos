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

func TestListNodeStatuses_RejectsNegativePageBounds(t *testing.T) {
	t.Parallel()

	n1, n2 := "node-1", "node-2"
	c := &chain{cfg: &config.TOMLConfig{Nodes: config.Nodes{
		{Name: &n1},
		{Name: &n2},
	}}}

	tests := []struct {
		name      string
		pageToken string
		wantErr   bool
		wantStats int
	}{
		{name: "negative page", pageToken: pageToken(-1, 1), wantErr: true},
		{name: "negative size", pageToken: pageToken(0, -1), wantErr: true},
		{name: "valid page", pageToken: pageToken(0, 1), wantStats: 1},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			t.Parallel()

			stats, _, _, err := c.ListNodeStatuses(context.Background(), 1, tt.pageToken)
			if tt.wantErr {
				require.ErrorIs(t, err, chains.ErrOutOfRange)
				return
			}
			require.NoError(t, err)
			require.Len(t, stats, tt.wantStats)
		})
	}
}
