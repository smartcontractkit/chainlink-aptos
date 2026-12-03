package bind

import (
	"errors"
	"net/http"
	"testing"

	"github.com/aptos-labs/aptos-go-sdk"
	"github.com/aptos-labs/aptos-go-sdk/api"
	"github.com/stretchr/testify/require"
)

type largePackagesTestClient struct {
	aptos.AptosRpcClient
	chainID    uint8
	moduleAddr aptos.AccountAddress
	moduleName string
	moduleErr  error
	accountErr error
	waitResult *api.UserTransaction
	waitErr    error
}

func (c *largePackagesTestClient) Info() (aptos.NodeInfo, error) {
	return aptos.NodeInfo{ChainId: c.chainID}, nil
}

func (c *largePackagesTestClient) AccountModule(address aptos.AccountAddress, name string, _ ...uint64) (*api.MoveBytecode, error) {
	c.moduleAddr = address
	c.moduleName = name
	if c.moduleErr != nil {
		return nil, c.moduleErr
	}
	return &api.MoveBytecode{}, nil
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
			require.Equal(t, expected, client.moduleAddr)
			require.Equal(t, "large_packages", client.moduleName)
		})
	}
	t.Run("missing testnet module does not deploy", func(t *testing.T) {
		lookupErr := &aptos.HttpError{StatusCode: http.StatusNotFound, Body: []byte(`{"error_code":"module_not_found"}`)}
		client := &largePackagesTestClient{chainID: 2, moduleErr: lookupErr, accountErr: deploymentErr}
		_, _, _, err := DeployOrBindLargePackages(signer, client)
		require.ErrorIs(t, err, lookupErr)
	})
	t.Run("localnet deploys publisher", func(t *testing.T) {
		client := &largePackagesTestClient{chainID: 4, accountErr: deploymentErr}
		_, _, _, err := DeployOrBindLargePackages(signer, client)
		require.ErrorIs(t, err, deploymentErr)
	})
	t.Run("lookup failure does not deploy", func(t *testing.T) {
		lookupErr := &aptos.HttpError{StatusCode: http.StatusInternalServerError}
		client := &largePackagesTestClient{chainID: 2, moduleErr: lookupErr, accountErr: deploymentErr}
		_, _, _, err := DeployOrBindLargePackages(signer, client)
		require.ErrorIs(t, err, lookupErr)
	})
	t.Run("unrecognized 404 does not deploy", func(t *testing.T) {
		lookupErr := &aptos.HttpError{StatusCode: http.StatusNotFound}
		client := &largePackagesTestClient{chainID: 2, moduleErr: lookupErr, accountErr: deploymentErr}
		_, _, _, err := DeployOrBindLargePackages(signer, client)
		require.ErrorIs(t, err, lookupErr)
	})
}

