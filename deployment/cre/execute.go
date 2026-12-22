package cre

import (
	"fmt"

	"github.com/aptos-labs/aptos-go-sdk"
	"github.com/aptos-labs/aptos-go-sdk/api"
	"github.com/smartcontractkit/mcms"
	mcmstypes "github.com/smartcontractkit/mcms/types"

	cldf_aptos "github.com/smartcontractkit/chainlink-deployments-framework/chain/aptos"
	cldf "github.com/smartcontractkit/chainlink-deployments-framework/deployment"
	cldfproposalutils "github.com/smartcontractkit/chainlink-deployments-framework/engine/cld/mcms/proposalutils"

	"github.com/smartcontractkit/chainlink-aptos/bindings/bind"
	mcmsbind "github.com/smartcontractkit/chainlink-aptos/bindings/mcms"
	"github.com/smartcontractkit/chainlink-aptos/deployment/ccip/utils"
)

// governance is the CRE MCMS that owns forwarders in proposal mode. MCMS acts on a forwarder as
// that forwarder's registered MCMS owner account, through forwarder::mcms_entrypoint.
type governance struct {
	mcms     aptos.AccountAddress
	registry mcmsRegistryOwnerReader
}

func loadGovernance(env cldf.Environment, chain cldf_aptos.Chain, qualifier string) (governance, error) {
	mcmsAddr, err := mcmsAddress(env, chain.Selector, qualifier)
	if err != nil {
		return governance{}, err
	}
	return governance{mcms: mcmsAddr, registry: mcmsbind.Bind(mcmsAddr, chain.Client).MCMSRegistry()}, nil
}

// forwarderOwner is the account MCMS signs as when calling fwd's mcms_entrypoint. The forwarder
// must have the entrypoint (its package includes mcms_migration), which registers it with MCMS.
func (g governance) forwarderOwner(client aptos.AptosRpcClient, fwd forwarder) (aptos.AccountAddress, error) {
	ok, err := fwd.hasMCMSEntrypoint(client)
	if err != nil {
		return aptos.AccountAddress{}, err
	}
	if !ok {
		return aptos.AccountAddress{}, fmt.Errorf("%s forwarder %s has no MCMS entrypoint (no %s module): upgrade it first", fwd.zone, fwd.address.StringLong(), mcmsMigrationModule)
	}
	owner, err := g.registry.GetRegisteredOwnerAddress(nil, fwd.address)
	if err != nil {
		return aptos.AccountAddress{}, fmt.Errorf("%s forwarder %s is not registered with MCMS %s: %w", fwd.zone, fwd.address.StringLong(), g.mcms.StringLong(), err)
	}
	return owner, nil
}

// forwarderTx wraps one forwarder call (from the forwarder binding's Encoder) as an MCMS transaction
// that MCMS dispatches to forwarder::mcms_entrypoint.
func forwarderTx(module bind.ModuleInformation, function string, _ []aptos.TypeTag, args [][]byte, err error) (mcmstypes.Transaction, error) {
	if err != nil {
		return mcmstypes.Transaction{}, fmt.Errorf("encode forwarder %s: %w", function, err)
	}
	return utils.GenerateMCMSTx(module.Address, module, function, args)
}

// proposalOutput builds a single timelock proposal for MCMS on chain from one batch of
// transactions (executed atomically, in order).
func proposalOutput(env cldf.Environment, chainSelector uint64, mcmsAddr aptos.AccountAddress, batches []mcmstypes.BatchOperation, description string, cfg cldfproposalutils.TimelockConfig) (cldf.ChangesetOutput, error) {
	proposal, err := utils.GenerateProposal(env, mcmsAddr, chainSelector, batches, description, cfg)
	if err != nil {
		return cldf.ChangesetOutput{}, fmt.Errorf("generate MCMS proposal for chain %d: %w", chainSelector, err)
	}
	return cldf.ChangesetOutput{MCMSTimelockProposals: []mcms.TimelockProposal{*proposal}}, nil
}

func singleBatch(chainSelector uint64, txs []mcmstypes.Transaction) []mcmstypes.BatchOperation {
	return []mcmstypes.BatchOperation{{
		ChainSelector: mcmstypes.ChainSelector(chainSelector),
		Transactions:  txs,
	}}
}

// confirm waits for a direct (deployer-signed) transaction.
func confirm(chain cldf_aptos.Chain, tx *api.PendingTransaction, err error, what string) error {
	if err != nil {
		return fmt.Errorf("%s: %w", what, err)
	}
	if err := chain.Confirm(tx.Hash); err != nil {
		return fmt.Errorf("%s (tx %s): %w", what, tx.Hash, err)
	}
	return nil
}

func deployerOpts(chain cldf_aptos.Chain) *bind.TransactOpts {
	return &bind.TransactOpts{Signer: chain.DeployerSigner}
}
