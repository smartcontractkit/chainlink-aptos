package cre

import (
	"fmt"

	"github.com/aptos-labs/aptos-go-sdk"
	mcmstypes "github.com/smartcontractkit/mcms/types"

	cldf_aptos "github.com/smartcontractkit/chainlink-deployments-framework/chain/aptos"
	cldf "github.com/smartcontractkit/chainlink-deployments-framework/deployment"
	cldfproposalutils "github.com/smartcontractkit/chainlink-deployments-framework/engine/cld/mcms/proposalutils"

	"github.com/smartcontractkit/chainlink-aptos/bindings/bind"
	"github.com/smartcontractkit/chainlink-aptos/bindings/compile"
	mcmsbind "github.com/smartcontractkit/chainlink-aptos/bindings/mcms"
	"github.com/smartcontractkit/chainlink-aptos/contracts"
	"github.com/smartcontractkit/chainlink-aptos/deployment/ccip/utils"
)

var _ cldf.ChangeSetV2[UpgradeForwarderConfig] = UpgradeForwarder{}

// UpgradeForwarderConfig configures UpgradeForwarder.
type UpgradeForwarderConfig struct {
	ChainSelector uint64 `json:"chainSelector" yaml:"chainSelector"`
	// Qualifier selects the CRE MCMS, which the forwarder package is compiled against (and which
	// proposes the upgrade in MCMS mode). Defaults to DefaultQualifier.
	Qualifier string `json:"qualifier,omitempty" yaml:"qualifier,omitempty"`
	Zone      Zone   `json:"zone" yaml:"zone"`
	// MCMS, when set, proposes the upgrade through the CRE MCMS (the code object must be owned by MCMS).
	// When unset the deployer key upgrades directly (the code object must be owned by the deployer).
	MCMS *cldfproposalutils.TimelockConfig `json:"mcms,omitempty" yaml:"mcms,omitempty"`
}

// UpgradeForwarder upgrades a zone's forwarder package in place. It compiles the forwarder package from
// this repository at the forwarder's address, then:
//   - MCMS mode: proposes the mcms_deployer::stage_code_chunk* operations, ending with
//     stage_code_chunk_and_upgrade_object_code. The code object must be owned by MCMS (registered with
//     RegisterForwarderCodeObjects and transferred to its code object owner).
//   - Direct mode: the deployer upgrades the code object it owns (object_code_deployment::upgrade, chunked
//     through LargePackages when the package is too large for one transaction).
//
// The package's upgrade policy is compatible: the new code must keep every public function signature and
// existing struct layout.
type UpgradeForwarder struct{}

type upgradeForwarderPlan struct {
	chain         cldf_aptos.Chain
	mcms          aptos.AccountAddress
	forwarder     forwarder
	stateOwner    aptos.AccountAddress
	upgradeNumber string
}

func planUpgradeForwarder(env cldf.Environment, cfg UpgradeForwarderConfig) (upgradeForwarderPlan, error) {
	chain, err := aptosChain(env, cfg.ChainSelector)
	if err != nil {
		return upgradeForwarderPlan{}, err
	}
	if err := cfg.Zone.Validate(); err != nil {
		return upgradeForwarderPlan{}, err
	}
	fwd, err := loadForwarder(env, chain, cfg.Zone)
	if err != nil {
		return upgradeForwarderPlan{}, err
	}
	upgradeNumber, err := packageUpgradeNumber(chain.Client, fwd.address, cfg.Zone.onChainPackageName())
	if err != nil {
		return upgradeForwarderPlan{}, err
	}
	stateOwner, err := fwd.owner()
	if err != nil {
		return upgradeForwarderPlan{}, err
	}
	plan := upgradeForwarderPlan{chain: chain, forwarder: fwd, stateOwner: stateOwner, upgradeNumber: upgradeNumber}

	// The forwarder package depends on MCMS (mcms_migration registers the forwarder's MCMS entrypoint
	// on upgrade), so it compiles against the CRE MCMS in both modes.
	plan.mcms, err = mcmsAddress(env, cfg.ChainSelector, qualifierOrDefault(cfg.Qualifier))
	if err != nil {
		return upgradeForwarderPlan{}, err
	}
	if cfg.MCMS == nil {
		return plan, requireDeployerOwnsCodeObject(chain, cfg.Zone, fwd.address)
	}

	owned, err := mcmsSelfOwned(chain.Client, plan.mcms)
	if err != nil {
		return upgradeForwarderPlan{}, err
	}
	if !owned {
		return upgradeForwarderPlan{}, fmt.Errorf("MCMS %s does not own itself: mcms_deployer only upgrades for a self-owned MCMS", plan.mcms.StringLong())
	}
	codeOwned, err := mcmsbind.Bind(plan.mcms, chain.Client).MCMSRegistry().IsOwnedCodeObject(nil, fwd.address)
	if err != nil {
		return upgradeForwarderPlan{}, fmt.Errorf("%s forwarder %s code object is not registered with MCMS (run RegisterForwarderCodeObjects): %w", cfg.Zone, fwd.address.StringLong(), err)
	}
	if !codeOwned {
		return upgradeForwarderPlan{}, fmt.Errorf("%s forwarder %s code object is registered but not held by its MCMS code object owner: transfer it to mcms_registry::get_preexisting_code_object_owner_address first", cfg.Zone, fwd.address.StringLong())
	}

	return plan, nil
}

func requireDeployerOwnsCodeObject(chain cldf_aptos.Chain, zone Zone, forwarderAddr aptos.AccountAddress) error {
	deployer, err := deployerAddress(chain)
	if err != nil {
		return err
	}
	owner, err := objectOwner(chain.Client, forwarderAddr)
	if err != nil {
		return err
	}
	if owner != deployer {
		return fmt.Errorf("%s forwarder %s code object is owned by %s, not the deployer %s; set mcms to upgrade through MCMS", zone, forwarderAddr.StringLong(), owner.StringLong(), deployer.StringLong())
	}

	return nil
}

func (UpgradeForwarder) VerifyPreconditions(env cldf.Environment, cfg UpgradeForwarderConfig) error {
	_, err := planUpgradeForwarder(env, cfg)

	return err
}

func (UpgradeForwarder) Apply(env cldf.Environment, cfg UpgradeForwarderConfig) (cldf.ChangesetOutput, error) {
	plan, err := planUpgradeForwarder(env, cfg)
	if err != nil {
		return cldf.ChangesetOutput{}, err
	}
	forwarderAddr := plan.forwarder.address
	pkg, namedAddresses := forwarderPackage(cfg.Zone, forwarderAddr, plan.stateOwner, plan.mcms)

	if cfg.MCMS == nil {
		tx, err := bind.UpgradePackageToObject(plan.chain.DeployerSigner, plan.chain.Client, pkg, namedAddresses, forwarderAddr)
		if err := confirm(plan.chain, tx, err, fmt.Sprintf("upgrade %s forwarder %s", cfg.Zone, forwarderAddr.StringLong())); err != nil {
			return cldf.ChangesetOutput{}, err
		}
		upgradeNumber, err := packageUpgradeNumber(plan.chain.Client, forwarderAddr, cfg.Zone.onChainPackageName())
		if err != nil {
			return cldf.ChangesetOutput{}, err
		}
		env.Logger.Infow("Upgraded forwarder in place with the deployer key",
			"zone", cfg.Zone,
			"forwarder", forwarderAddr.StringLong(),
			"package", cfg.Zone.onChainPackageName(),
			"previousUpgradeNumber", plan.upgradeNumber,
			"upgradeNumber", upgradeNumber,
			"tx", tx.Hash,
		)

		return cldf.ChangesetOutput{}, nil
	}

	payload, err := compile.CompilePackage(pkg, namedAddresses)
	if err != nil {
		return cldf.ChangesetOutput{}, fmt.Errorf("compile %s forwarder package: %w", cfg.Zone, err)
	}
	mcmsContract := mcmsbind.Bind(plan.mcms, plan.chain.Client)
	batches, err := cleanupStagingBatch(plan.chain, mcmsContract)
	if err != nil {
		return cldf.ChangesetOutput{}, err
	}
	ops, err := utils.CreateChunksAndStage(payload, mcmsContract, cfg.ChainSelector, "", &forwarderAddr)
	if err != nil {
		return cldf.ChangesetOutput{}, fmt.Errorf("create upgrade operations: %w", err)
	}
	batches = append(batches, utils.ToBatchOperations(ops)...)

	env.Logger.Infow("Proposed in-place forwarder upgrade through MCMS",
		"zone", cfg.Zone,
		"forwarder", forwarderAddr.StringLong(),
		"package", cfg.Zone.onChainPackageName(),
		"currentUpgradeNumber", plan.upgradeNumber,
		"operations", len(batches),
	)

	return proposalOutput(env, cfg.ChainSelector, plan.mcms, batches,
		fmt.Sprintf("Upgrade the %s CRE forwarder (%s) in place", cfg.Zone, cfg.Zone.onChainPackageName()), *cfg.MCMS)
}

// forwarderPackage returns the zone's forwarder package and the named addresses to compile it at its
// deployed address. The owner named address is only read by the forwarder's init_module, which does
// not run on an upgrade.
func forwarderPackage(zone Zone, forwarderAddr, owner, mcmsAddr aptos.AccountAddress) (contracts.Package, map[string]aptos.AccountAddress) {
	if zone == ZoneB {
		return contracts.PlatformSecondary, map[string]aptos.AccountAddress{
			"platform_secondary": forwarderAddr,
			"owner_secondary":    owner,
			"mcms":               mcmsAddr,
		}
	}

	return contracts.Platform, map[string]aptos.AccountAddress{
		"platform": forwarderAddr,
		"owner":    owner,
		"mcms":     mcmsAddr,
	}
}

// packageUpgradeNumber returns the upgrade_number of the named package published at addr, and fails
// unless that package is there.
func packageUpgradeNumber(client aptos.AptosRpcClient, addr aptos.AccountAddress, packageName string) (string, error) {
	res, err := client.AccountResource(addr, "0x1::code::PackageRegistry")
	if err != nil {
		return "", fmt.Errorf("read PackageRegistry at %s: %w", addr.StringLong(), err)
	}
	data, ok := res["data"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("unexpected PackageRegistry at %s", addr.StringLong())
	}
	pkgs, _ := data["packages"].([]any)
	var names []string
	for _, p := range pkgs {
		m, ok := p.(map[string]any)
		if !ok {
			continue
		}
		name, _ := m["name"].(string)
		names = append(names, name)
		if name == packageName {
			number, _ := m["upgrade_number"].(string)

			return number, nil
		}
	}

	return "", fmt.Errorf("%s hosts packages %v, expected %s", addr.StringLong(), names, packageName)
}

// cleanupStagingBatch returns a batch clearing a leftover mcms_deployer staging area, or nothing
// when it is already clean. It reads chain state directly rather than through the CCIP
// operation, whose report could be replayed after the area was cleaned.
func cleanupStagingBatch(chain cldf_aptos.Chain, mcmsContract mcmsbind.MCMS) ([]mcmstypes.BatchOperation, error) {
	clean, err := utils.IsMCMSStagingAreaClean(chain.Client, mcmsContract.Address())
	if err != nil {
		return nil, fmt.Errorf("check MCMS staging area: %w", err)
	}
	if clean {
		return nil, nil
	}
	module, function, _, args, err := mcmsContract.MCMSDeployer().Encoder().CleanupStagingArea()
	if err != nil {
		return nil, fmt.Errorf("encode cleanup_staging_area: %w", err)
	}
	tx, err := utils.GenerateMCMSTx(mcmsContract.Address(), module, function, args)
	if err != nil {
		return nil, err
	}
	if tx.Data == nil {
		tx.Data = []byte{}
	}
	return singleBatch(chain.Selector, []mcmstypes.Transaction{tx}), nil
}
