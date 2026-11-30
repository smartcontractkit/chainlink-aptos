package data_feeds_test

import (
	"bytes"
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/aptos-labs/aptos-go-sdk"
	"github.com/aptos-labs/aptos-go-sdk/api"
	"github.com/aptos-labs/aptos-go-sdk/bcs"
	"github.com/ethereum/go-ethereum/common"
	ethcrypto "github.com/ethereum/go-ethereum/crypto"
	selectors "github.com/smartcontractkit/chain-selectors"
	mcmslib "github.com/smartcontractkit/mcms"
	mcmssdk "github.com/smartcontractkit/mcms/sdk"
	aptossdk "github.com/smartcontractkit/mcms/sdk/aptos"
	mcmstypes "github.com/smartcontractkit/mcms/types"
	"github.com/stretchr/testify/require"

	"github.com/smartcontractkit/chainlink-aptos/bindings/bind"
	"github.com/smartcontractkit/chainlink-aptos/bindings/compile"
	df "github.com/smartcontractkit/chainlink-aptos/bindings/data_feeds"
	"github.com/smartcontractkit/chainlink-aptos/bindings/mcms"
	"github.com/smartcontractkit/chainlink-aptos/bindings/platform"
	secondary "github.com/smartcontractkit/chainlink-aptos/bindings/platform_secondary"
)

type migrationTest struct {
	t        *testing.T
	client   *aptos.Client
	account  *aptos.Account
	contract mcms.MCMS
	key      *ecdsa.PrivateKey
	selector mcmstypes.ChainSelector
}

func (h *migrationTest) wait(tx *api.PendingTransaction, err error) {
	h.t.Helper()
	require.NoError(h.t, err)
	require.NotNil(h.t, tx)
	result, err := h.client.WaitForTransaction(tx.Hash)
	require.NoError(h.t, err)
	require.True(h.t, result.Success, result.VmStatus)
}

func (h *migrationTest) reject(module string, reason string) func(*api.PendingTransaction, error) {
	return func(tx *api.PendingTransaction, err error) {
		h.t.Helper()
		if err != nil {
			require.Contains(h.t, err.Error(), module)
			require.Contains(h.t, strings.ToLower(err.Error()), "abort")
			require.Contains(h.t, err.Error(), reason)
			return
		}
		require.NotNil(h.t, tx)
		result, err := h.client.WaitForTransaction(tx.Hash)
		require.NoError(h.t, err)
		require.False(h.t, result.Success)
		require.Contains(h.t, result.VmStatus, module)
		require.Contains(h.t, result.VmStatus, reason)
	}
}

func (h *migrationTest) proposal(module bind.ModuleInformation, function string, tags []aptos.TypeTag, args [][]byte, err error) {
	h.t.Helper()
	require.NoError(h.t, err)
	require.Empty(h.t, tags)
	tx, err := aptossdk.NewTransaction(module.PackageName, module.ModuleName, function, module.Address, aptossdk.ArgsToData(args), "DataFeeds", nil)
	require.NoError(h.t, err)
	mcmsAddress := h.contract.Address()
	inspector := aptossdk.NewInspector(h.client, aptossdk.TimelockRoleBypasser)
	count, err := inspector.GetOpCount(h.t.Context(), mcmsAddress.StringLong())
	require.NoError(h.t, err)
	additional, err := json.Marshal(aptossdk.AdditionalFieldsMetadata{Role: aptossdk.TimelockRoleBypasser})
	require.NoError(h.t, err)
	timelock, err := mcmslib.NewTimelockProposalBuilder().
		SetVersion("v1").SetValidUntil(uint32(time.Now().Add(time.Hour).Unix())).
		SetDescription("Test Data Feeds migration").
		AddTimelockAddress(h.selector, mcmsAddress.StringLong()).
		AddChainMetadata(h.selector, mcmstypes.ChainMetadata{StartingOpCount: count, MCMAddress: mcmsAddress.StringLong(), AdditionalFields: additional}).
		SetAction(mcmstypes.TimelockActionBypass).
		AddOperation(mcmstypes.BatchOperation{ChainSelector: h.selector, Transactions: []mcmstypes.Transaction{tx}}).Build()
	require.NoError(h.t, err)
	proposal, _, err := timelock.Convert(h.t.Context(), map[mcmstypes.ChainSelector]mcmssdk.TimelockConverter{h.selector: aptossdk.NewTimelockConverter()})
	require.NoError(h.t, err)
	signable, err := mcmslib.NewSignable(&proposal, map[mcmstypes.ChainSelector]mcmssdk.Inspector{h.selector: inspector})
	require.NoError(h.t, err)
	_, err = signable.SignAndAppend(mcmslib.NewPrivateKeySigner(h.key))
	require.NoError(h.t, err)
	encoders, err := proposal.GetEncoders()
	require.NoError(h.t, err)
	executable, err := mcmslib.NewExecutable(&proposal, map[mcmstypes.ChainSelector]mcmssdk.Executor{h.selector: aptossdk.NewExecutor(h.client, h.account, encoders[h.selector].(*aptossdk.Encoder), aptossdk.TimelockRoleBypasser)})
	require.NoError(h.t, err)
	result, err := executable.SetRoot(h.t.Context(), h.selector)
	require.NoError(h.t, err)
	h.wait(&api.PendingTransaction{Hash: result.Hash}, nil)
	for i := range proposal.Operations {
		result, err = executable.Execute(h.t.Context(), i)
		require.NoError(h.t, err)
		h.wait(&api.PendingTransaction{Hash: result.Hash}, nil)
	}
}

func command(t *testing.T, dir, name string, args ...string) []byte {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), name, args...)
	cmd.Dir = dir
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s %v\n%s", name, args, out)
	return out
}

func compileBaseline(t *testing.T, root, ref string, address aptos.AccountAddress, named map[string]aptos.AccountAddress) compile.CompiledPackage {
	t.Helper()
	dir := t.TempDir()
	files := []string{"Move.toml", "sources/registry.move", "sources/router.move", "sources/migration_helper.move"}
	for _, file := range files {
		data := command(t, root, "git", "show", ref+":contracts/data-feeds/"+file)
		if file == "Move.toml" {
			data = bytes.ReplaceAll(data, []byte("local = \"../"), []byte("local = \""+filepath.Join(root, "contracts")+"/"))
		}
		target := filepath.Join(dir, file)
		require.NoError(t, os.MkdirAll(filepath.Dir(target), 0755))
		require.NoError(t, os.WriteFile(target, data, 0600))
	}
	names := []string{"data_feeds=" + address.StringLong()}
	for name, value := range named {
		if !strings.HasPrefix(name, "mcms") {
			names = append(names, name+"="+value.StringLong())
		}
	}
	payload := filepath.Join(dir, "payload.json")
	command(t, dir, "aptos", "move", "build-publish-payload", "--package-dir", dir, "--named-addresses", strings.Join(names, ","), "--json-output-file", payload, "--skip-fetch-latest-git-deps", "--assume-yes")
	data, err := os.ReadFile(payload)
	require.NoError(t, err)
	var parsed struct {
		Args []struct{ Value json.RawMessage }
	}
	require.NoError(t, json.Unmarshal(data, &parsed))
	var metadata string
	var code []string
	require.NoError(t, json.Unmarshal(parsed.Args[0].Value, &metadata))
	require.NoError(t, json.Unmarshal(parsed.Args[1].Value, &code))
	output := compile.CompiledPackage{Metadata: decode(t, metadata)}
	for _, c := range code {
		output.Bytecode = append(output.Bytecode, decode(t, c))
	}
	return output
}

func decode(t *testing.T, value string) []byte {
	t.Helper()
	out, err := hex.DecodeString(strings.TrimPrefix(value, "0x"))
	require.NoError(t, err)
	return out
}
func encodeBytes(t *testing.T, value []byte) []byte {
	t.Helper()
	out, err := bcs.SerializeBytes(value)
	require.NoError(t, err)
	return out
}
func encodeCode(t *testing.T, value [][]byte) []byte {
	t.Helper()
	s := &bcs.Serializer{}
	bcs.SerializeSequenceWithFunction(value, s, func(s *bcs.Serializer, v []byte) { s.WriteBytes(v) })
	require.NoError(t, s.Error())
	return s.ToBytes()
}

func (h *migrationTest) submit(module aptos.AccountAddress, name, function string, tags []aptos.TypeTag, args ...[]byte) (*api.PendingTransaction, error) {
	return h.client.BuildSignAndSubmitTransaction(h.account, aptos.TransactionPayload{Payload: &aptos.EntryFunction{Module: aptos.ModuleId{Address: module, Name: name}, Function: function, ArgTypes: tags, Args: args}}, aptos.MaxGasAmount(2000000))
}

func TestMCMSMigration(t *testing.T) {
	if os.Getenv("DATA_FEEDS_MCMS_E2E") != "1" {
		t.Skip("Set DATA_FEEDS_MCMS_E2E=1 to run against a local node")
	}
	root := strings.TrimSpace(string(command(t, "", "git", "rev-parse", "--show-toplevel")))
	ref := os.Getenv("DATA_FEEDS_BASELINE_REF")
	if ref == "" {
		ref = "c0b9fb2dd3aa17e0d099dda64d18cc109d46aceb"
	}
	t.Logf("Pre-MCMS baseline: %s", ref)
	nodeURL := os.Getenv("APTOS_LOCAL_NODE_URL")
	if nodeURL == "" {
		nodeURL = "http://127.0.0.1:18080/v1"
	}
	faucetURL := os.Getenv("APTOS_LOCAL_FAUCET_URL")
	if faucetURL == "" {
		faucetURL = "http://127.0.0.1:18081"
	}
	require.True(t, strings.HasPrefix(nodeURL, "http://127.0.0.1:"), "Use a loopback node for this test")
	require.True(t, strings.HasPrefix(faucetURL, "http://127.0.0.1:"), "Use a loopback faucet for this test")
	client, err := aptos.NewClient(aptos.NetworkConfig{NodeUrl: nodeURL, FaucetUrl: faucetURL})
	require.NoError(t, err)
	account, err := aptos.NewEd25519Account()
	require.NoError(t, err)
	require.NoError(t, client.Fund(account.Address, 10000000000))
	h := &migrationTest{t: t, client: client, account: account}
	opts := &bind.TransactOpts{Signer: account}
	chainID, err := client.GetChainId()
	require.NoError(t, err)
	details, err := selectors.GetChainDetailsByChainIDAndFamily(strconv.Itoa(int(chainID)), selectors.FamilyAptos)
	require.NoError(t, err)
	h.selector = mcmstypes.ChainSelector(details.ChainSelector)
	mcmsAddress, tx, contract, err := mcms.DeployToResourceAccount(account, client, "data-feeds-migration")
	h.wait(tx, err)
	h.contract = contract
	h.key, err = ethcrypto.GenerateKey()
	require.NoError(t, err)
	configurer := aptossdk.NewConfigurer(client, account, aptossdk.TimelockRoleBypasser)
	result, err := configurer.SetConfig(t.Context(), mcmsAddress.StringLong(), &mcmstypes.Config{Quorum: 1, Signers: []common.Address{ethcrypto.PubkeyToAddress(h.key.PublicKey)}}, false)
	require.NoError(t, err)
	h.wait(&api.PendingTransaction{Hash: result.Hash}, nil)
	h.wait(contract.MCMSAccount().TransferOwnershipToSelf(opts))
	h.proposal(contract.MCMSAccount().Encoder().AcceptOwnership())
	selfOwned, err := contract.MCMSAccount().IsSelfOwned(nil)
	require.NoError(t, err)
	require.True(t, selfOwned)
	t.Log("MCMS deployed and self-owned")

	first, tx, p1, err := platform.DeployToObject(account, client, account.Address)
	h.wait(tx, err)
	second, tx, p2, err := secondary.DeployToObject(account, client, account.Address)
	h.wait(tx, err)
	var fixtures map[string]json.RawMessage
	raw, err := os.ReadFile("testdata/reports.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &fixtures))
	text := func(key string) string {
		var value string
		require.NoError(t, json.Unmarshal(fixtures[key], &value))
		return value
	}
	list := func(key string) [][]byte {
		var values []string
		require.NoError(t, json.Unmarshal(fixtures[key], &values))
		out := [][]byte{}
		for _, v := range values {
			out = append(out, decode(t, v))
		}
		return out
	}
	h.wait(p1.Forwarder().SetConfig(opts, 1, 1, 1, list("ORACLE_PUBKEYS")))
	h.wait(p2.Forwarder().SetConfig(opts, 1, 1, 1, list("ORACLE_PUBKEYS")))
	info, err := client.Account(account.Address)
	require.NoError(t, err)
	seq, err := info.SequenceNumber()
	require.NoError(t, err)
	seed := encodeBytes(t, []byte("aptos_framework::object_code_deployment"))
	seqBytes, err := bcs.SerializeU64(seq + 1)
	require.NoError(t, err)
	address := account.Address.NamedObjectAddress(append(seed, seqBytes...))
	named := map[string]aptos.AccountAddress{"owner": account.Address, "platform": first, "owner_secondary": account.Address, "platform_secondary": second, "mcms": mcmsAddress, "mcms_register_entrypoints": aptos.AccountOne}
	baseline := compileBaseline(t, root, ref, address, named)
	h.wait(h.submit(aptos.AccountOne, "object_code_deployment", "publish", nil, encodeBytes(t, baseline.Metadata), encodeCode(t, baseline.Bytecode)))
	feeds := df.Bind(address, client)
	feedID := decode(t, text("FEED_ID_1"))
	workflow := decode(t, text("WORKFLOW_ONWER"))
	h.wait(feeds.Registry().SetWorkflowConfig(opts, [][]byte{workflow}, [][]byte{}))
	h.wait(feeds.Registry().SetFeeds(opts, [][]byte{feedID}, []string{"LINK"}, []byte{0x99}))
	h.wait(p1.Forwarder().Report(opts, address, decode(t, text("FORWARDER_REPORT_PAYLOAD_1")), list("ORACLE_SIGNATURES_1")))
	before, err := feeds.Registry().GetFeeds(nil)
	require.NoError(t, err)
	require.Len(t, before, 1)
	require.Equal(t, text("EXPECTED_BENCHMARK_1"), before[0].Feed.Benchmark.String())
	t.Logf("Baseline report: %+v", before)
	upgrade, err := df.Compile(address, account.Address, first, account.Address, second, mcmsAddress, true)
	require.NoError(t, err)
	h.wait(h.submit(aptos.AccountOne, "object_code_deployment", "upgrade", nil, encodeBytes(t, upgrade.Metadata), encodeCode(t, upgrade.Bytecode), address[:]))
	after, err := feeds.Registry().GetFeeds(nil)
	require.NoError(t, err)
	require.Equal(t, before, after)
	owner, err := contract.MCMSRegistry().GetPreexistingCodeObjectOwnerAddress(nil, address)
	require.NoError(t, err)
	t.Logf("Upgrade preserved data; MCMS owner: %s", owner.StringLong())
	h.wait(feeds.Registry().TransferOwnership(opts, owner))
	h.wait(feeds.Router().TransferOwnership(opts, owner))
	h.proposal(feeds.Registry().Encoder().AcceptOwnership())
	h.proposal(feeds.Router().Encoder().AcceptOwnership())
	registryOwner, err := feeds.Registry().GetOwner(nil)
	require.NoError(t, err)
	require.Equal(t, owner, registryOwner)
	routerOwner, err := feeds.Router().GetOwner(nil)
	require.NoError(t, err)
	require.Equal(t, owner, routerOwner)
	h.wait(h.submit(aptos.AccountOne, "object", "transfer", []aptos.TypeTag{aptos.NewTypeTag(&aptos.StructTag{Address: aptos.AccountOne, Module: "code", Name: "PackageRegistry"})}, address[:], owner[:]))
	owned, err := contract.MCMSRegistry().IsOwnedCodeObject(nil, address)
	require.NoError(t, err)
	require.True(t, owned)
	t.Log("Registry, Router, and code object ownership transferred")
	h.reject("registry", "ENOT_OWNER")(feeds.Registry().SetFeeds(opts, [][]byte{feedID}, []string{"blocked"}, []byte{0x99}))
	h.reject("registry", "ENOT_OWNER")(feeds.Registry().RemoveFeeds(opts, [][]byte{feedID}))
	h.reject("registry", "ENOT_OWNER")(feeds.Registry().UpdateDescriptions(opts, [][]byte{feedID}, []string{"blocked"}))
	h.reject("registry", "ENOT_OWNER")(feeds.Registry().SetWorkflowConfig(opts, [][]byte{workflow}, [][]byte{}))
	h.reject("registry", "ENOT_OWNER")(feeds.Registry().TransferOwnership(opts, account.Address))
	h.reject("registry", "ENOT_PROPOSED_OWNER")(feeds.Registry().AcceptOwnership(opts))
	h.reject("router", "ENOT_OWNER")(feeds.Router().ConfigureFeeds(opts, [][]byte{feedID}, []string{"blocked"}, []byte{0x99}, []byte{}))
	h.reject("router", "ENOT_OWNER")(feeds.Router().TransferOwnership(opts, account.Address))
	h.reject("router", "ENOT_PROPOSED_OWNER")(feeds.Router().AcceptOwnership(opts))
	t.Log("All old-owner administrative calls rejected")

	extra := decode(t, text("FEED_ID_2"))
	h.proposal(feeds.Registry().Encoder().SetFeeds([][]byte{extra}, []string{"APT"}, []byte{0x99}))
	added, err := feeds.Registry().GetFeedMetadata(nil, [][]byte{extra})
	require.NoError(t, err)
	require.Len(t, added, 1)
	require.Equal(t, "APT", added[0].Description)
	require.Equal(t, []byte{0x99}, added[0].ConfigId)

	h.proposal(feeds.Registry().Encoder().RemoveFeeds([][]byte{extra}))
	h.proposal(feeds.Router().Encoder().ConfigureFeeds([][]byte{extra}, []string{"APT router"}, []byte{0x99}, []byte{}))
	h.proposal(feeds.Registry().Encoder().UpdateDescriptions([][]byte{extra}, []string{"APT updated"}))
	updated, err := feeds.Registry().GetFeedMetadata(nil, [][]byte{extra})
	require.NoError(t, err)
	require.Len(t, updated, 1)
	require.Equal(t, "APT updated", updated[0].Description)

	h.proposal(feeds.Registry().Encoder().SetWorkflowConfig([][]byte{workflow}, [][]byte{}))
	h.proposal(feeds.Registry().Encoder().RemoveFeeds([][]byte{extra}))
	h.wait(p1.Forwarder().Report(opts, address, decode(t, text("FORWARDER_REPORT_PAYLOAD_2")), list("ORACLE_SIGNATURES_2")))
	primary, err := feeds.Registry().GetFeeds(nil)
	require.NoError(t, err)
	require.Len(t, primary, 1)
	require.Equal(t, text("EXPECTED_BENCHMARK_2"), primary[0].Feed.Benchmark.String())
	h.wait(p2.Forwarder().Report(opts, address, decode(t, text("FORWARDER_REPORT_PAYLOAD_3")), list("ORACLE_SIGNATURES_3")))
	final, err := feeds.Registry().GetFeeds(nil)
	require.NoError(t, err)
	require.Len(t, final, 1)
	require.NotEqual(t, before, final)
	require.Equal(t, text("EXPECTED_BENCHMARK_3"), final[0].Feed.Benchmark.String())
	t.Logf("Reports after migration: %+v", final)
	chunks, err := bind.CreateChunks(upgrade, 15000)
	require.NoError(t, err)
	for i, chunk := range chunks {
		if i == len(chunks)-1 {
			h.proposal(contract.MCMSDeployer().Encoder().StageCodeChunkAndUpgradeObjectCode(chunk.Metadata, chunk.CodeIndices, chunk.Chunks, address))
		} else {
			h.proposal(contract.MCMSDeployer().Encoder().StageCodeChunk(chunk.Metadata, chunk.CodeIndices, chunk.Chunks))
		}
	}
	preserved, err := feeds.Registry().GetFeeds(nil)
	require.NoError(t, err)
	require.Equal(t, final, preserved)
	t.Log("Later upgrade through MCMS passed and preserved feed data")
	h.proposal(feeds.Registry().Encoder().TransferOwnership(account.Address))
	h.proposal(feeds.Router().Encoder().TransferOwnership(account.Address))
	h.wait(feeds.Registry().AcceptOwnership(opts))
	h.wait(feeds.Router().AcceptOwnership(opts))
	registryOwner, err = feeds.Registry().GetOwner(nil)
	require.NoError(t, err)
	require.Equal(t, account.Address, registryOwner)
	routerOwner, err = feeds.Router().GetOwner(nil)
	require.NoError(t, err)
	require.Equal(t, account.Address, routerOwner)
	t.Log("MCMS ownership transfer back passed for both modules")

}
