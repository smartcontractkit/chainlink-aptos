package cre

import (
	"errors"
	"fmt"
	"slices"
	"strings"

	"github.com/aptos-labs/aptos-go-sdk"
	mcmstypes "github.com/smartcontractkit/mcms/types"

	cldf_aptos "github.com/smartcontractkit/chainlink-deployments-framework/chain/aptos"
	cldf "github.com/smartcontractkit/chainlink-deployments-framework/deployment"
	cldfproposalutils "github.com/smartcontractkit/chainlink-deployments-framework/engine/cld/mcms/proposalutils"

	"github.com/smartcontractkit/chainlink-aptos/bindings/bind"
	mcmsbind "github.com/smartcontractkit/chainlink-aptos/bindings/mcms"
	"github.com/smartcontractkit/chainlink-aptos/deployment/ccip/utils"
)

var _ cldf.ChangeSetV2[RegisterForwarderCodeObjectsConfig] = RegisterForwarderCodeObjects{}

// RegisterForwarderCodeObjectsConfig configures RegisterForwarderCodeObjects.
type RegisterForwarderCodeObjectsConfig struct {
	ChainSelector uint64 `json:"chainSelector" yaml:"chainSelector"`
	// Qualifier selects the CRE MCMS. Defaults to DefaultQualifier.
	Qualifier string `json:"qualifier,omitempty" yaml:"qualifier,omitempty"`
	// Zones whose forwarder code objects to register. Defaults to both.
	Zones          []Zone                           `json:"zones,omitempty" yaml:"zones,omitempty"`
	TimelockConfig cldfproposalutils.TimelockConfig `json:"timelockConfig" yaml:"timelockConfig"`
}

// RegisterForwarderCodeObjects proposes mcms_registry::create_owner_for_preexisting_code_object for
// each selected forwarder. It registers the account that will own the forwarder's code object
// (upgrade authority) with MCMS, so that mcms_deployer can sign upgrades for it.
//
// Registration does not require the object to be transferred first. The safe order is:
//  1. run this changeset and execute its proposal;
//  2. the current owner calls 0x1::object::transfer_call(<forwarder>, <code object owner>), using the
//     address this changeset logs for each zone (mcms_registry::get_preexisting_code_object_owner_address).
//
// The code object owner is NOT the adapter's MCMS owner account. Sending the object there leaves the
// forwarder un-upgradable.
type RegisterForwarderCodeObjects struct{}

type codeObjectRegistration struct {
	zone         Zone
	forwarder    aptos.AccountAddress
	owner        aptos.AccountAddress // get_preexisting_code_object_owner_address(forwarder)
	currentOwner aptos.AccountAddress // 0x1::object::ObjectCore.owner of the forwarder today
}

type registerCodeObjectsPlan struct {
	chain         cldf_aptos.Chain
	mcms          aptos.AccountAddress
	registrations []codeObjectRegistration
}

func planRegisterCodeObjects(env cldf.Environment, cfg RegisterForwarderCodeObjectsConfig) (registerCodeObjectsPlan, error) {
	chain, err := aptosChain(env, cfg.ChainSelector)
	if err != nil {
		return registerCodeObjectsPlan{}, err
	}
	zones, err := zonesOrAll(cfg.Zones)
	if err != nil {
		return registerCodeObjectsPlan{}, err
	}
	mcmsAddr, err := mcmsAddress(env, cfg.ChainSelector, qualifierOrDefault(cfg.Qualifier))
	if err != nil {
		return registerCodeObjectsPlan{}, err
	}
	owned, err := mcmsSelfOwned(chain.Client, mcmsAddr)
	if err != nil {
		return registerCodeObjectsPlan{}, err
	}
	if !owned {
		return registerCodeObjectsPlan{}, fmt.Errorf("MCMS %s does not own itself: create_owner_for_preexisting_code_object must be called by MCMS", mcmsAddr.StringLong())
	}

	registry := mcmsbind.Bind(mcmsAddr, chain.Client).MCMSRegistry()
	plan := registerCodeObjectsPlan{chain: chain, mcms: mcmsAddr}
	var errs []error
	for _, zone := range zones {
		reg, err := planZoneRegistration(env, chain, registry, zone)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		plan.registrations = append(plan.registrations, reg)
	}

	return plan, errors.Join(errs...)
}

func planZoneRegistration(env cldf.Environment, chain cldf_aptos.Chain, registry mcmsRegistryReader, zone Zone) (codeObjectRegistration, error) {
	fwd, err := loadForwarder(env, chain, zone)
	if err != nil {
		return codeObjectRegistration{}, err
	}
	names, err := packageNames(chain.Client, fwd.address)
	if err != nil {
		return codeObjectRegistration{}, fmt.Errorf("%s forwarder %s is not a code object: %w", zone, fwd.address.StringLong(), err)
	}
	if !slices.Contains(names, zone.onChainPackageName()) {
		return codeObjectRegistration{}, fmt.Errorf("%s forwarder %s hosts packages %v, expected %s", zone, fwd.address.StringLong(), names, zone.onChainPackageName())
	}

	registered, err := registry.GetRegisteredOwnerAddress(nil, fwd.address)
	switch {
	case err == nil:
		return codeObjectRegistration{}, fmt.Errorf("%s forwarder %s is already registered with MCMS (owner %s); nothing to register", zone, fwd.address.StringLong(), registered.StringLong())
	case !strings.Contains(err.Error(), "E_ADDRESS_NOT_REGISTERED"):
		return codeObjectRegistration{}, fmt.Errorf("check MCMS registration of %s forwarder %s: %w", zone, fwd.address.StringLong(), err)
	}

	owner, err := registry.GetPreexistingCodeObjectOwnerAddress(nil, fwd.address)
	if err != nil {
		return codeObjectRegistration{}, fmt.Errorf("derive code object owner for %s forwarder %s: %w", zone, fwd.address.StringLong(), err)
	}
	current, err := objectOwner(chain.Client, fwd.address)
	if err != nil {
		return codeObjectRegistration{}, err
	}

	return codeObjectRegistration{zone: zone, forwarder: fwd.address, owner: owner, currentOwner: current}, nil
}

// mcmsRegistryReader is the part of the mcms_registry binding used to plan registrations.
type mcmsRegistryReader interface {
	GetRegisteredOwnerAddress(opts *bind.CallOpts, accountAddress aptos.AccountAddress) (aptos.AccountAddress, error)
	GetPreexistingCodeObjectOwnerAddress(opts *bind.CallOpts, objectAddress aptos.AccountAddress) (aptos.AccountAddress, error)
}

func (RegisterForwarderCodeObjects) VerifyPreconditions(env cldf.Environment, cfg RegisterForwarderCodeObjectsConfig) error {
	_, err := planRegisterCodeObjects(env, cfg)

	return err
}

func (RegisterForwarderCodeObjects) Apply(env cldf.Environment, cfg RegisterForwarderCodeObjectsConfig) (cldf.ChangesetOutput, error) {
	plan, err := planRegisterCodeObjects(env, cfg)
	if err != nil {
		return cldf.ChangesetOutput{}, err
	}

	encoder := mcmsbind.Bind(plan.mcms, plan.chain.Client).MCMSRegistry().Encoder()
	txs := make([]mcmstypes.Transaction, 0, len(plan.registrations))
	for _, reg := range plan.registrations {
		module, function, _, args, err := encoder.CreateOwnerForPreexistingCodeObject(reg.forwarder)
		if err != nil {
			return cldf.ChangesetOutput{}, fmt.Errorf("encode create_owner_for_preexisting_code_object(%s): %w", reg.forwarder.StringLong(), err)
		}
		tx, err := utils.GenerateMCMSTx(plan.mcms, module, function, args)
		if err != nil {
			return cldf.ChangesetOutput{}, err
		}
		txs = append(txs, tx)

		env.Logger.Infow("Registering forwarder code object with MCMS. After the proposal executes, the current owner must transfer the code object to codeObjectOwner with 0x1::object::transfer_call(forwarder, codeObjectOwner). Do NOT send it to the adapter's MCMS owner account.",
			"zone", reg.zone,
			"forwarder", reg.forwarder.StringLong(),
			"codeObjectOwner", reg.owner.StringLong(),
			"currentCodeObjectOwner", reg.currentOwner.StringLong(),
			"alreadyTransferred", reg.currentOwner == reg.owner,
		)
	}

	return proposalOutput(env, cfg.ChainSelector, plan.mcms, singleBatch(cfg.ChainSelector, txs),
		"Register the CRE forwarder code objects with MCMS (create_owner_for_preexisting_code_object)", cfg.TimelockConfig)
}

// objectOwner reads 0x1::object::ObjectCore.owner of an object.
func objectOwner(client aptos.AptosRpcClient, obj aptos.AccountAddress) (aptos.AccountAddress, error) {
	var owner aptos.AccountAddress
	res, err := client.AccountResource(obj, "0x1::object::ObjectCore")
	if err != nil {
		return owner, fmt.Errorf("read ObjectCore of %s: %w", obj.StringLong(), err)
	}
	data, ok := res["data"].(map[string]any)
	if !ok {
		return owner, fmt.Errorf("unexpected ObjectCore of %s", obj.StringLong())
	}
	s, ok := data["owner"].(string)
	if !ok {
		return owner, fmt.Errorf("unexpected ObjectCore owner of %s: %v", obj.StringLong(), data["owner"])
	}

	return owner, owner.ParseStringRelaxed(s)
}
