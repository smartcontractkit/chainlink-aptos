package bind

import (
	"errors"
	"testing"

	"github.com/aptos-labs/aptos-go-sdk"
	"github.com/aptos-labs/aptos-go-sdk/api"
	"github.com/stretchr/testify/require"
)

type largePackagesTestClient struct {
	aptos.AptosRpcClient
	chainID    uint8
	accountErr error
	waitResult *api.UserTransaction
	waitErr    error
}

func (c *largePackagesTestClient) Info() (aptos.NodeInfo, error) {
	return aptos.NodeInfo{ChainId: c.chainID}, nil
}

func (c *largePackagesTestClient) Account(_ aptos.AccountAddress, _ ...uint64) (aptos.AccountInfo, error) {
	return aptos.AccountInfo{}, c.accountErr
}

func (c *largePackagesTestClient) WaitForTransaction(_ string, _ ...any) (*api.UserTransaction, error) {
	return c.waitResult, c.waitErr
}

func TestDeployOrBindLargePackages(t *testing.T) {
	signer, err := aptos.NewEd25519Account()
	require.NoError(t, err)
	deploymentErr := errors.New("deployment reached")
	for _, tt := range []struct {
		name    string
		chainID uint8
		address string
	}{
		{name: "mainnet", chainID: 1, address: LargePackagesModuleAddress},
		{name: "testnet", chainID: 2, address: LargePackagesTestnetAddress},
	} {
		t.Run(tt.name, func(t *testing.T) {
			client := &largePackagesTestClient{chainID: tt.chainID, accountErr: deploymentErr}
			address, tx, binding, err := DeployOrBindLargePackages(signer, client)
			require.NoError(t, err)
			require.Nil(t, tx)
			var expected aptos.AccountAddress
			require.NoError(t, expected.ParseStringRelaxed(tt.address))
			require.Equal(t, expected, address)
			require.Equal(t, expected, binding.Address)
		})
	}
	t.Run("localnet deploys publisher", func(t *testing.T) {
		client := &largePackagesTestClient{chainID: 4, accountErr: deploymentErr}
		_, _, _, err := DeployOrBindLargePackages(signer, client)
		require.ErrorIs(t, err, deploymentErr)
	})
}

