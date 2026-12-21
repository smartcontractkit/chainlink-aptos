package cre

import (
	"errors"
	"fmt"

	"github.com/aptos-labs/aptos-go-sdk"
	mcmstypes "github.com/smartcontractkit/mcms/types"

	cldf_aptos "github.com/smartcontractkit/chainlink-deployments-framework/chain/aptos"
	cldf "github.com/smartcontractkit/chainlink-deployments-framework/deployment"
)

var (
	_ cldf.ChangeSetV2[TransferForwarderOwnershipConfig] = TransferForwarderOwnership{}
	_ cldf.ChangeSetV2[AcceptForwarderOwnershipConfig]   = AcceptForwarderOwnership{}
)

// TransferForwarderOwnership proposes a new owner for the selected forwarders (the first step of
// the forwarder's two-step ownership transfer).
//
//   - Direct (MCMS unset): the deployer, which must own the forwarders, proposes To, by default
//     each forwarder's MCMS owner account. This is the handover to MCMS. Forwarders owned by a
//     native multisig are handed over with that multisig's own tooling instead.
//   - MCMS: each forwarder's MCMS owner account, which must own it, proposes To (required)
//     through the forwarder's MCMS entrypoint. This hands forwarders back out of MCMS.
type TransferForwarderOwnership struct{}

type ownershipTarget struct {
	fwd forwarder
	// to is the proposed owner (transfer) or the account that accepts (accept).
	to aptos.AccountAddress
}

type transferPlan struct {
	chain   cldf_aptos.Chain
	targets []ownershipTarget
	gov     governance // MCMS mode, or direct mode with To defaulted
}

func planTransfer(env cldf.Environment, cfg TransferForwarderOwnershipConfig) (transferPlan, error) {
	chain, err := aptosChain(env, cfg.ChainSelector)
	if err != nil {
		return transferPlan{}, err
	}
	zones, err := zonesOrAll(cfg.Zones)
	if err != nil {
		return transferPlan{}, err
	}
	plan := transferPlan{chain: chain}

	var to aptos.AccountAddress
	if cfg.To != "" {
		if err := to.ParseStringRelaxed(cfg.To); err != nil {
			return transferPlan{}, fmt.Errorf("invalid To address %q: %w", cfg.To, err)
		}
	} else if cfg.MCMS != nil {
		return transferPlan{}, errors.New("To is required in MCMS mode (the owner to hand the forwarders to)")
	}
	if cfg.MCMS != nil || cfg.To == "" {
		if plan.gov, err = loadGovernance(env, chain, qualifierOrDefault(cfg.Qualifier)); err != nil {
			return transferPlan{}, err
		}
	}
	var deployer aptos.AccountAddress
	if cfg.MCMS == nil {
		if deployer, err = deployerAddress(chain); err != nil {
			return transferPlan{}, err
		}
	}

	var errs []error
	for _, zone := range zones {
		target, err := planZoneTransfer(env, chain, cfg, plan.gov, deployer, zone, to)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		plan.targets = append(plan.targets, target)
	}
	return plan, errors.Join(errs...)
}

func planZoneTransfer(env cldf.Environment, chain cldf_aptos.Chain, cfg TransferForwarderOwnershipConfig, gov governance, deployer aptos.AccountAddress, zone Zone, to aptos.AccountAddress) (ownershipTarget, error) {
	fwd, err := loadForwarder(env, chain, zone)
	if err != nil {
		return ownershipTarget{}, err
	}
	current, currentDesc := deployer, "the deployer"
	if cfg.MCMS != nil || cfg.To == "" {
		mcmsOwner, err := gov.forwarderOwner(chain.Client, fwd)
		if err != nil {
			return ownershipTarget{}, err
		}
		if cfg.MCMS != nil {
			current, currentDesc = mcmsOwner, "its MCMS owner account"
		}
		if cfg.To == "" {
			to = mcmsOwner
		}
	}
	if to == current {
		return ownershipTarget{}, fmt.Errorf("%s forwarder %s would be transferred to its current owner %s", zone, fwd.address.StringLong(), current.StringLong())
	}
	if err := fwd.requireOwner(current, currentDesc); err != nil {
		return ownershipTarget{}, err
	}
	return ownershipTarget{fwd: fwd, to: to}, nil
}

func (TransferForwarderOwnership) VerifyPreconditions(env cldf.Environment, cfg TransferForwarderOwnershipConfig) error {
	_, err := planTransfer(env, cfg)
	return err
}

func (TransferForwarderOwnership) Apply(env cldf.Environment, cfg TransferForwarderOwnershipConfig) (cldf.ChangesetOutput, error) {
	plan, err := planTransfer(env, cfg)
	if err != nil {
		return cldf.ChangesetOutput{}, err
	}

	if cfg.MCMS == nil {
		for _, t := range plan.targets {
			tx, err := t.fwd.contract.TransferOwnership(deployerOpts(plan.chain), t.to)
			if err := confirm(plan.chain, tx, err, fmt.Sprintf("transfer ownership of %s forwarder %s", t.fwd.zone, t.fwd.address.StringLong())); err != nil {
				return cldf.ChangesetOutput{}, err
			}
			env.Logger.Infow("Proposed new forwarder owner; it must accept_ownership", "zone", t.fwd.zone, "forwarder", t.fwd.address.StringLong(), "to", t.to.StringLong())
		}
		return cldf.ChangesetOutput{}, nil
	}

	txs := make([]mcmstypes.Transaction, 0, len(plan.targets))
	for _, t := range plan.targets {
		tx, err := forwarderTx(t.fwd.encoder.TransferOwnership(t.to))
		if err != nil {
			return cldf.ChangesetOutput{}, err
		}
		txs = append(txs, tx)
	}
	return proposalOutput(env, cfg.ChainSelector, plan.gov.mcms, singleBatch(cfg.ChainSelector, txs),
		fmt.Sprintf("Transfer CRE forwarder ownership to %s", cfg.To), *cfg.MCMS)
}

// AcceptForwarderOwnership completes a pending ownership transfer of the selected forwarders.
//
//   - MCMS: accepts as each forwarder's MCMS owner account through its MCMS entrypoint (the
//     handover to MCMS). Each forwarder's pending owner must be that account.
//   - Direct (MCMS unset): the deployer accepts (e.g. after MCMS handed a forwarder back).
type AcceptForwarderOwnership struct{}

type acceptPlan struct {
	chain   cldf_aptos.Chain
	targets []ownershipTarget
	gov     governance // MCMS mode only
}

func planAccept(env cldf.Environment, cfg AcceptForwarderOwnershipConfig) (acceptPlan, error) {
	chain, err := aptosChain(env, cfg.ChainSelector)
	if err != nil {
		return acceptPlan{}, err
	}
	zones, err := zonesOrAll(cfg.Zones)
	if err != nil {
		return acceptPlan{}, err
	}
	plan := acceptPlan{chain: chain}

	var deployer aptos.AccountAddress
	if cfg.MCMS != nil {
		if plan.gov, err = loadGovernance(env, chain, qualifierOrDefault(cfg.Qualifier)); err != nil {
			return acceptPlan{}, err
		}
	} else if deployer, err = deployerAddress(chain); err != nil {
		return acceptPlan{}, err
	}

	var errs []error
	for _, zone := range zones {
		fwd, err := loadForwarder(env, chain, zone)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		acceptor, acceptorDesc := deployer, "the deployer"
		if cfg.MCMS != nil {
			if acceptor, err = plan.gov.forwarderOwner(chain.Client, fwd); err != nil {
				errs = append(errs, err)
				continue
			}
			acceptorDesc = "its MCMS owner account"
		}
		owner, err := fwd.owner()
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if owner == acceptor {
			env.Logger.Infow("Forwarder already owned by the acceptor, skipping", "zone", zone, "forwarder", fwd.address.StringLong(), "owner", owner.StringLong())
			continue
		}
		pending, err := fwd.pendingOwner(chain.Client)
		if err != nil {
			errs = append(errs, err)
			continue
		}
		if pending != acceptor {
			errs = append(errs, fmt.Errorf("%s forwarder %s has pending owner %s, not %s (%s): the current owner must transfer_ownership to it first",
				zone, fwd.address.StringLong(), pending.StringLong(), acceptorDesc, acceptor.StringLong()))
			continue
		}
		plan.targets = append(plan.targets, ownershipTarget{fwd: fwd, to: acceptor})
	}
	return plan, errors.Join(errs...)
}

func (AcceptForwarderOwnership) VerifyPreconditions(env cldf.Environment, cfg AcceptForwarderOwnershipConfig) error {
	_, err := planAccept(env, cfg)
	return err
}

func (AcceptForwarderOwnership) Apply(env cldf.Environment, cfg AcceptForwarderOwnershipConfig) (cldf.ChangesetOutput, error) {
	plan, err := planAccept(env, cfg)
	if err != nil {
		return cldf.ChangesetOutput{}, err
	}

	if cfg.MCMS == nil {
		for _, t := range plan.targets {
			tx, err := t.fwd.contract.AcceptOwnership(deployerOpts(plan.chain))
			if err := confirm(plan.chain, tx, err, fmt.Sprintf("accept ownership of %s forwarder %s", t.fwd.zone, t.fwd.address.StringLong())); err != nil {
				return cldf.ChangesetOutput{}, err
			}
			env.Logger.Infow("Accepted forwarder ownership", "zone", t.fwd.zone, "forwarder", t.fwd.address.StringLong())
		}
		return cldf.ChangesetOutput{}, nil
	}

	if len(plan.targets) == 0 {
		return cldf.ChangesetOutput{}, nil
	}
	txs := make([]mcmstypes.Transaction, 0, len(plan.targets))
	for _, t := range plan.targets {
		tx, err := forwarderTx(t.fwd.encoder.AcceptOwnership())
		if err != nil {
			return cldf.ChangesetOutput{}, err
		}
		txs = append(txs, tx)
		env.Logger.Infow("MCMS accepts forwarder ownership", "zone", t.fwd.zone, "forwarder", t.fwd.address.StringLong(), "mcmsOwner", t.to.StringLong())
	}
	return proposalOutput(env, cfg.ChainSelector, plan.gov.mcms, singleBatch(cfg.ChainSelector, txs),
		"MCMS accepts ownership of the CRE forwarders", *cfg.MCMS)
}
