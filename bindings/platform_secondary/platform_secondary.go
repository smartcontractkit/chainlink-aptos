package platform_secondary

import (
	"errors"

	"github.com/aptos-labs/aptos-go-sdk"
	"github.com/aptos-labs/aptos-go-sdk/api"

	"github.com/smartcontractkit/chainlink-aptos/bindings/bind"
	"github.com/smartcontractkit/chainlink-aptos/bindings/compile"
	module_forwarder "github.com/smartcontractkit/chainlink-aptos/bindings/platform_secondary/forwarder"
	module_storage "github.com/smartcontractkit/chainlink-aptos/bindings/platform_secondary/storage"
	"github.com/smartcontractkit/chainlink-aptos/contracts"
)

type PlatformSecondary interface {
	Address() aptos.AccountAddress

	Forwarder() module_forwarder.ForwarderInterface
	Storage() module_storage.StorageInterface
}

var _ PlatformSecondary = PlatformSecondaryContract{}

type PlatformSecondaryContract struct {
	address aptos.AccountAddress

	forwarder module_forwarder.ForwarderInterface
	storage   module_storage.StorageInterface
}

func (C PlatformSecondaryContract) Address() aptos.AccountAddress {
	return C.address
}

func (C PlatformSecondaryContract) Forwarder() module_forwarder.ForwarderInterface {
	return C.forwarder
}
func (C PlatformSecondaryContract) Storage() module_storage.StorageInterface {
	return C.storage
}

var FunctionInfo = bind.MustParseFunctionInfo(
	module_forwarder.FunctionInfo,
	module_storage.FunctionInfo,
)

func CompileWithMCMS(
	address aptos.AccountAddress,
	ownerAddress aptos.AccountAddress,
	mcmsAddress aptos.AccountAddress,
) (compile.CompiledPackage, error) {
	namedAddresses := platformSecondaryNamedAddresses(ownerAddress, mcmsAddress)
	namedAddresses["platform_secondary"] = address
	// Compile using CLI
	return compile.CompilePackage(contracts.PlatformSecondary, namedAddresses)
}

// ErrMCMSRequired is returned by Compile and DeployToObject: the package registers its MCMS
// entrypoint when published, so it can only be built against a deployed MCMS.
var ErrMCMSRequired = errors.New("platform_secondary requires an MCMS address: use CompileWithMCMS or DeployToObjectWithMCMS")

// Deprecated: use CompileWithMCMS.
func Compile(address aptos.AccountAddress, ownerAddress aptos.AccountAddress) (compile.CompiledPackage, error) {
	return compile.CompiledPackage{}, ErrMCMSRequired
}

// Deprecated: use DeployToObjectWithMCMS.
func DeployToObject(auth aptos.TransactionSigner, client aptos.AptosRpcClient, ownerAddress aptos.AccountAddress) (aptos.AccountAddress, *api.PendingTransaction, PlatformSecondary, error) {
	return aptos.AccountAddress{}, nil, nil, ErrMCMSRequired
}
func Bind(address aptos.AccountAddress, client aptos.AptosRpcClient) PlatformSecondary {
	return PlatformSecondaryContract{
		address:   address,
		forwarder: module_forwarder.NewForwarder(address, client),
		storage:   module_storage.NewStorage(address, client),
	}
}

// DeployToObjectWithMCMS deploys the PlatformSecondary contract to a new named object.
// The resulting address will be calculated using the deployer's account address and the next sequence number
func DeployToObjectWithMCMS(
	auth aptos.TransactionSigner,
	client aptos.AptosRpcClient,
	ownerAddress aptos.AccountAddress,
	mcmsAddress aptos.AccountAddress,
) (aptos.AccountAddress, *api.PendingTransaction, PlatformSecondary, error) {
	namedAddresses := platformSecondaryNamedAddresses(ownerAddress, mcmsAddress)
	address, tx, err := bind.DeployPackageToObject(auth, client, contracts.PlatformSecondary, namedAddresses)
	if err != nil {
		return aptos.AccountAddress{}, nil, nil, err
	}
	return address, tx, Bind(address, client), nil
}

func platformSecondaryNamedAddresses(
	ownerAddress aptos.AccountAddress,
	mcmsAddress aptos.AccountAddress,
) map[string]aptos.AccountAddress {
	return map[string]aptos.AccountAddress{
		"owner_secondary": ownerAddress,
		"mcms":            mcmsAddress,
	}
}
