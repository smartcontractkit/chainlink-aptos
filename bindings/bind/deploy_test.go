package bind

import (
	"errors"
	"testing"

	"github.com/aptos-labs/aptos-go-sdk/api"
	"github.com/stretchr/testify/require"
)

func TestConfirmTransaction(t *testing.T) {
	waitErr := errors.New("RPC unavailable")
	for _, tt := range []struct {
		name string
		tx   *api.UserTransaction
		err  error
		want string
	}{
		{name: "successful transaction", tx: &api.UserTransaction{Success: true}},
		{name: "failed transaction", tx: &api.UserTransaction{VmStatus: "LINKER_ERROR"}, want: "LINKER_ERROR"},
		{name: "confirmation error", err: waitErr, want: "RPC unavailable"},
		{name: "missing transaction", want: "no transaction"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			err := confirmTransaction(&largePackagesTestClient{waitResult: tt.tx, waitErr: tt.err}, "0x123")
			if tt.want == "" {
				require.NoError(t, err)
			} else {
				require.ErrorContains(t, err, tt.want)
				require.ErrorContains(t, err, "0x123")
			}
		})
	}
}
