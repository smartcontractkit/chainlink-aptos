package cre

import (
	"errors"
	"fmt"

	"github.com/aptos-labs/aptos-go-sdk"
	mcmstypes "github.com/smartcontractkit/mcms/types"

	cldf_aptos "github.com/smartcontractkit/chainlink-deployments-framework/chain/aptos"
	cldf "github.com/smartcontractkit/chainlink-deployments-framework/deployment"
	cldfproposalutils "github.com/smartcontractkit/chainlink-deployments-framework/engine/cld/mcms/proposalutils"

	"github.com/smartcontractkit/chainlink-aptos/bindings/bind"
	mcmsbind "github.com/smartcontractkit/chainlink-aptos/bindings/mcms"
	"github.com/smartcontractkit/chainlink-aptos/deployment/ccip/utils"
)

var (
	_ cldf.ChangeSetV2[ForwarderCodeObjectTransferConfig] = TransferForwarderCodeObject{}
	_ cldf.ChangeSetV2[ForwarderCodeObjectTransferConfig] = ExecuteForwarderCodeObjectTransfer{}
)

// ForwarderCodeObjectTransferConfig configures TransferForwarderCodeObject and ExecuteForwarderCodeObjectTransfer.
type ForwarderCodeObjectTransferConfig struct {
	ChainSelector uint64 `json:"chainSelector" yaml:"chainSelector"`
	// Qualifier selects the CRE MCMS. Defaults to DefaultQualifier.
	Qualifier string `json:"qualifier,omitempty" yaml:"qualifier,omitempty"`
	// Zones whose forwarder code objects to move out of MCMS. Defaults to both.
	Zones []Zone `json:"zones,omitempty" yaml:"zones,omitempty"`
	// To is the new code object owner.
	To             string                           `json:"to" yaml:"to"`
	TimelockConfig cldfproposalutils.TimelockConfig `json:"timelockConfig" yaml:"timelockConfig"`
}

// TransferForwarderCodeObject proposes mcms_registry::transfer_code_object(forwarder, To) for each
// selected forwarder: step 1 of moving a forwarder code object (upgrade authority) out of MCMS.
//
//  1. this changeset (MCMS proposal);
//  2. To calls mcms_registry::accept_code_object(forwarder) with its own key;
//  3. ExecuteForwarderCodeObjectTransfer (MCMS proposal) moves the object to To.
type TransferForwarderCodeObject struct{}

// ExecuteForwarderCodeObjectTransfer proposes mcms_registry::execute_code_object_transfer(forwarder, To)
// for each selected forwarder: step 3, after To has accepted.
type ExecuteForwarderCodeObjectTransfer struct{}

type codeObjectTransferPlan struct {
	chain      cldf_aptos.Chain
	mcms       aptos.AccountAddress
	to         aptos.AccountAddress
	forwarders []codeObjectTransfer
}

type codeObjectTransfer struct {
	zone      Zone
	forwarder aptos.AccountAddress
	mcmsOwner aptos.AccountAddress
}

// mcmsRegistryOwnerReader is the part of the mcms_registry binding used to plan code object transfers.
type mcmsRegistryOwnerReader interface {
	GetRegisteredOwnerAddress(opts *bind.CallOpts, accountAddress aptos.AccountAddress) (aptos.AccountAddress, error)
}

func planCodeObjectTransfer(env cldf.Environment, cfg ForwarderCodeObjectTransferConfig) (codeObjectTransferPlan, error) {
	chain, err := aptosChain(env, cfg.ChainSelector)
	if err != nil {
		return codeObjectTransferPlan{}, err
	}
	zones, err := zonesOrAll(cfg.Zones)
	if err != nil {
		return codeObjectTransferPlan{}, err
	}
	if cfg.To == "" {
		return codeObjectTransferPlan{}, errors.New("to is required (the new code object owner)")
	}
	plan := codeObjectTransferPlan{chain: chain}
	if err := plan.to.ParseStringRelaxed(cfg.To); err != nil {
		return codeObjectTransferPlan{}, fmt.Errorf("invalid To address %q: %w", cfg.To, err)
	}
	plan.mcms, err = mcmsAddress(env, cfg.ChainSelector, qualifierOrDefault(cfg.Qualifier))
	if err != nil {
		return codeObjectTransferPlan{}, err
	}
	owned, err := mcmsSelfOwned(chain.Client, plan.mcms)
	if err != nil {
		return codeObjectTransferPlan{}, err
	}
	if !owned {
		return codeObjectTransferPlan{}, fmt.Errorf("MCMS %s does not own itself: code object transfers must be called by MCMS", plan.mcms.StringLong())
	}

	registry := mcmsbind.Bind(plan.mcms, chain.Client).MCMSRegistry()
	var errs []error
	for _, zone := range zones {
		t, err := planZoneCodeObjectTransfer(env, chain, registry, zone, plan.to)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		plan.forwarders = append(plan.forwarders, t)
	}

	return plan, errors.Join(errs...)
}

func planZoneCodeObjectTransfer(env cldf.Environment, chain cldf_aptos.Chain, registry mcmsRegistryOwnerReader, zone Zone, to aptos.AccountAddress) (codeObjectTransfer, error) {
	fwd, err := loadForwarder(env, chain, zone)
	if err != nil {
		return codeObjectTransfer{}, err
	}
	mcmsOwner, err := registry.GetRegisteredOwnerAddress(nil, fwd.address)
	if err != nil {
		return codeObjectTransfer{}, fmt.Errorf("%s forwarder %s is not registered with MCMS: %w", zone, fwd.address.StringLong(), err)
	}
	current, err := objectOwner(chain.Client, fwd.address)
	if err != nil {
		return codeObjectTransfer{}, err
	}
	if current != mcmsOwner {
		return codeObjectTransfer{}, fmt.Errorf("%s forwarder %s code object is owned by %s, not its MCMS owner %s: MCMS cannot transfer it",
			zone, fwd.address.StringLong(), current.StringLong(), mcmsOwner.StringLong())
	}
	if to == mcmsOwner {
		return codeObjectTransfer{}, fmt.Errorf("%s forwarder %s code object is already owned by %s", zone, fwd.address.StringLong(), to.StringLong())
	}

	return codeObjectTransfer{zone: zone, forwarder: fwd.address, mcmsOwner: mcmsOwner}, nil
}

type codeObjectEncodeFn func(object, to aptos.AccountAddress) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error)

func codeObjectTransferProposal(env cldf.Environment, cfg ForwarderCodeObjectTransferConfig, plan codeObjectTransferPlan, encode codeObjectEncodeFn, function, description string) (cldf.ChangesetOutput, error) {
	txs := make([]mcmstypes.Transaction, 0, len(plan.forwarders))
	for _, t := range plan.forwarders {
		module, fn, _, args, err := encode(t.forwarder, plan.to)
		if err != nil {
			return cldf.ChangesetOutput{}, fmt.Errorf("encode %s(%s, %s): %w", function, t.forwarder.StringLong(), plan.to.StringLong(), err)
		}
		tx, err := utils.GenerateMCMSTx(plan.mcms, module, fn, args)
		if err != nil {
			return cldf.ChangesetOutput{}, err
		}
		txs = append(txs, tx)
		env.Logger.Infow("Proposing "+function,
			"zone", t.zone,
			"forwarder", t.forwarder.StringLong(),
			"mcmsCodeObjectOwner", t.mcmsOwner.StringLong(),
			"to", plan.to.StringLong(),
		)
	}

	return proposalOutput(env, cfg.ChainSelector, plan.mcms, singleBatch(cfg.ChainSelector, txs), description, cfg.TimelockConfig)
}

func (TransferForwarderCodeObject) VerifyPreconditions(env cldf.Environment, cfg ForwarderCodeObjectTransferConfig) error {
	_, err := planCodeObjectTransfer(env, cfg)
	return err
}

func (TransferForwarderCodeObject) Apply(env cldf.Environment, cfg ForwarderCodeObjectTransferConfig) (cldf.ChangesetOutput, error) {
	plan, err := planCodeObjectTransfer(env, cfg)
	if err != nil {
		return cldf.ChangesetOutput{}, err
	}
	encoder := mcmsbind.Bind(plan.mcms, plan.chain.Client).MCMSRegistry().Encoder()

	return codeObjectTransferProposal(env, cfg, plan, encoder.TransferCodeObject, "transfer_code_object",
		fmt.Sprintf("Request transfer of the CRE forwarder code objects to %s (it must then accept_code_object)", plan.to.StringLong()))
}

func (ExecuteForwarderCodeObjectTransfer) VerifyPreconditions(env cldf.Environment, cfg ForwarderCodeObjectTransferConfig) error {
	_, err := planCodeObjectTransfer(env, cfg)
	return err
}

func (ExecuteForwarderCodeObjectTransfer) Apply(env cldf.Environment, cfg ForwarderCodeObjectTransferConfig) (cldf.ChangesetOutput, error) {
	plan, err := planCodeObjectTransfer(env, cfg)
	if err != nil {
		return cldf.ChangesetOutput{}, err
	}
	encoder := mcmsbind.Bind(plan.mcms, plan.chain.Client).MCMSRegistry().Encoder()

	return codeObjectTransferProposal(env, cfg, plan, encoder.ExecuteCodeObjectTransfer, "execute_code_object_transfer",
		fmt.Sprintf("Complete transfer of the CRE forwarder code objects to %s", plan.to.StringLong()))
}
