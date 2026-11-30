package data_feeds

import (
	"testing"

	"github.com/aptos-labs/aptos-go-sdk"
	"github.com/stretchr/testify/require"
)

func TestCompile(t *testing.T) {
	t.Parallel()

	output, err := Compile(
		aptos.AccountOne,
		aptos.AccountTwo,
		aptos.AccountThree,
		aptos.AccountFour,
		aptos.AccountTwo,
		aptos.AccountTwo,
		true,
	)
	require.NoError(t, err)
	require.NotZero(t, output.Metadata, "Compilation resulted in no metadata")
	require.NotZero(t, output.Bytecode, "Compilation resulted in no bytecode")
}

func TestDataFeedsNamedAddresses(t *testing.T) {
	t.Parallel()

	namedAddresses := dataFeedsNamedAddresses(
		aptos.AccountOne,
		aptos.AccountTwo,
		aptos.AccountThree,
		aptos.AccountFour,
		aptos.AccountTwo,
		false,
	)
	require.Equal(t, aptos.AccountZero, namedAddresses["mcms_register_entrypoints"])
	require.Equal(t, aptos.AccountTwo, namedAddresses["mcms"])

	namedAddresses = dataFeedsNamedAddresses(
		aptos.AccountOne,
		aptos.AccountTwo,
		aptos.AccountThree,
		aptos.AccountFour,
		aptos.AccountTwo,
		true,
	)
	require.Equal(t, aptos.AccountOne, namedAddresses["mcms_register_entrypoints"])
}
