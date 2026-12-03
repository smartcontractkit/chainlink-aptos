package data_feeds

import (
	"github.com/aptos-labs/aptos-go-sdk"
	"github.com/aptos-labs/aptos-go-sdk/api"
	"github.com/smartcontractkit/chainlink-aptos/bindings/bind"
	"github.com/smartcontractkit/chainlink-aptos/bindings/compile"
	module_registry "github.com/smartcontractkit/chainlink-aptos/bindings/data_feeds/registry"
	module_router "github.com/smartcontractkit/chainlink-aptos/bindings/data_feeds/router"
	"github.com/smartcontractkit/chainlink-aptos/contracts"
)

type DataFeeds interface {
	Address() aptos.AccountAddress

	Registry() module_registry.RegistryInterface
	Router() module_router.RouterInterface
}

var _ DataFeeds = DataFeedsContract{}

type DataFeedsContract struct {
	address aptos.AccountAddress

	registry module_registry.RegistryInterface
	router   module_router.RouterInterface
}

func (C DataFeedsContract) Address() aptos.AccountAddress {
	return C.address
}

func (C DataFeedsContract) Registry() module_registry.RegistryInterface {
	return C.registry
}
func (C DataFeedsContract) Router() module_router.RouterInterface {
	return C.router
}

var FunctionInfo = bind.MustParseFunctionInfo(
	module_registry.FunctionInfo,
	module_router.FunctionInfo,
)

// Compile builds the Data Feeds package with the given named addresses.
//
// The signature requires the Data Feeds address and the MCMS address. Update
// downstream callers in the same release.
func Compile(
	address aptos.AccountAddress,
	ownerAddress aptos.AccountAddress,
	platformAddress aptos.AccountAddress,
	ownerSecondaryAddress aptos.AccountAddress,
	platformSecondaryAddress aptos.AccountAddress,
	mcmsAddress aptos.AccountAddress,
	registerMCMSEntrypoints bool,
) (compile.CompiledPackage, error) {
	namedAddresses := dataFeedsNamedAddresses(
		ownerAddress,
		platformAddress,
		ownerSecondaryAddress,
		platformSecondaryAddress,
		mcmsAddress,
		registerMCMSEntrypoints,
	)
	namedAddresses["data_feeds"] = address
	// Compile using CLI
	return compile.CompilePackage(contracts.DataFeeds, namedAddresses)
}

func Bind(address aptos.AccountAddress, client aptos.AptosRpcClient) DataFeeds {
	return DataFeedsContract{
		address:  address,
		registry: module_registry.NewRegistry(address, client),
		router:   module_router.NewRouter(address, client),
	}
}

// DeployToObject deploys the Data Feeds contract to a new named object.
// The resulting address will be calculated using the deployer's account address and the next sequence number.
//
// The signature requires the MCMS address and registration flag. Update
// downstream callers in the same release.
func DeployToObject(
	auth aptos.TransactionSigner,
	client aptos.AptosRpcClient,
	ownerAddress aptos.AccountAddress,
	platformAddress aptos.AccountAddress,
	ownerSecondaryAddress aptos.AccountAddress,
	platformSecondaryAddress aptos.AccountAddress,
	mcmsAddress aptos.AccountAddress,
	registerMCMSEntrypoints bool,
) (aptos.AccountAddress, *api.PendingTransaction, DataFeeds, error) {
	namedAddresses := dataFeedsNamedAddresses(
		ownerAddress,
		platformAddress,
		ownerSecondaryAddress,
		platformSecondaryAddress,
		mcmsAddress,
		registerMCMSEntrypoints,
	)
	address, tx, err := bind.DeployPackageToObject(auth, client, contracts.DataFeeds, namedAddresses)
	if err != nil {
		return aptos.AccountAddress{}, nil, nil, err
	}
	return address, tx, Bind(address, client), nil
}

func dataFeedsNamedAddresses(
	ownerAddress aptos.AccountAddress,
	platformAddress aptos.AccountAddress,
	ownerSecondaryAddress aptos.AccountAddress,
	platformSecondaryAddress aptos.AccountAddress,
	mcmsAddress aptos.AccountAddress,
	registerMCMSEntrypoints bool,
) map[string]aptos.AccountAddress {
	namedAddresses := map[string]aptos.AccountAddress{
		"owner":                     ownerAddress,
		"platform":                  platformAddress,
		"owner_secondary":           ownerSecondaryAddress,
		"platform_secondary":        platformSecondaryAddress,
		"mcms":                      mcmsAddress,
		"mcms_register_entrypoints": aptos.AccountZero,
	}
	if registerMCMSEntrypoints {
		namedAddresses["mcms_register_entrypoints"] = aptos.AccountOne
	}
	return namedAddresses
}
