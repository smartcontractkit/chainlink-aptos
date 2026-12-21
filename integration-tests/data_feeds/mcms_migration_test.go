package data_feeds_test

import (
	"crypto/ecdsa"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"os"
	"os/exec"
	"runtime"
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
	"github.com/smartcontractkit/chainlink-aptos/contracts"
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

func command(t *testing.T, name string, args ...string) []byte {
	t.Helper()
	cmd := exec.CommandContext(t.Context(), name, args...)
	out, err := cmd.CombinedOutput()
	require.NoError(t, err, "%s %v\n%s", name, args, out)
	return out
}

func localNodeReady(client *http.Client, url string) bool {
	response, err := client.Get(url)
	if err != nil {
		return false
	}
	defer response.Body.Close()
	return response.StatusCode < http.StatusBadRequest
}

func availablePort(t *testing.T) string {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	port := listener.Addr().(*net.TCPAddr).Port
	require.NoError(t, listener.Close())
	return strconv.Itoa(port)
}

func startLocalNode(t *testing.T) (string, string) {
	t.Helper()
	nodePort := os.Getenv("APTOS_LOCAL_NODE_PORT")
	if nodePort == "" {
		nodePort = availablePort(t)
	}
	faucetPort := os.Getenv("APTOS_LOCAL_FAUCET_PORT")
	if faucetPort == "" {
		faucetPort = availablePort(t)
	}
	image := os.Getenv("APTOS_LOCAL_IMAGE")
	if image == "" {
		image = "aptoslabs/tools:aptos-node-v1.42.1"
		if runtime.GOARCH == "arm64" {
			image = "ghcr.io/friedemannf/aptos-tools:aptos-node-v1.42.1@sha256:65441942e2dc9765af3c597fc4287d8b30439d6b6aa6a02b1e5b7f8e1291f97f"
		}
	}
	container := fmt.Sprintf("data-feeds-mcms-%d-%d", os.Getpid(), time.Now().UnixNano())
	t.Cleanup(func() {
		if t.Failed() {
			logs, err := exec.Command("docker", "logs", container).CombinedOutput()
			if err != nil {
				t.Logf("Failed to read local node logs: %v\n%s", err, logs)
			} else {
				t.Logf("Local node logs:\n%s", logs)
			}
		}
		output, err := exec.Command("docker", "rm", "-f", container).CombinedOutput()
		if err != nil {
			t.Logf("Failed to remove local node container: %v\n%s", err, output)
		}
	})
	command(t, "docker", "run", "-d", "--name", container,
		"-p", "127.0.0.1:"+nodePort+":8080",
		"-p", "127.0.0.1:"+faucetPort+":8081",
		image, "aptos", "node", "run-local-testnet", "--with-faucet", "--no-txn-stream", "--assume-yes")

	nodeURL := "http://127.0.0.1:" + nodePort + "/v1"
	faucetURL := "http://127.0.0.1:" + faucetPort
	httpClient := &http.Client{Timeout: 2 * time.Second}
	for attempt := 0; attempt < 180; attempt++ {
		if localNodeReady(httpClient, nodeURL) && localNodeReady(httpClient, faucetURL+"/") {
			t.Logf("Local Aptos node ready at %s", nodeURL)
			return nodeURL, faucetURL
		}
		running, err := exec.CommandContext(t.Context(), "docker", "inspect", "-f", "{{.State.Running}}", container).CombinedOutput()
		if err == nil && strings.TrimSpace(string(running)) != "true" {
			t.Fatalf("Local Aptos node container stopped: %s", running)
		}
		select {
		case <-t.Context().Done():
			require.NoError(t, t.Context().Err())
		case <-time.After(time.Second):
		}
	}
	t.Fatal("Local Aptos node or faucet did not become ready")
	return "", ""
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

// testEnvironment holds a local node with a self-owned MCMS, both Forwarders,
// and the report fixtures.
type testEnvironment struct {
	h           *migrationTest
	opts        *bind.TransactOpts
	mcmsAddress aptos.AccountAddress
	first       aptos.AccountAddress
	second      aptos.AccountAddress
	p1          platform.Platform
	p2          secondary.PlatformSecondary
	fixtures    map[string]json.RawMessage
}

func (e *testEnvironment) text(key string) string {
	e.h.t.Helper()
	var value string
	require.NoError(e.h.t, json.Unmarshal(e.fixtures[key], &value))
	return value
}

func (e *testEnvironment) list(key string) [][]byte {
	e.h.t.Helper()
	var values []string
	require.NoError(e.h.t, json.Unmarshal(e.fixtures[key], &values))
	out := [][]byte{}
	for _, v := range values {
		out = append(out, decode(e.h.t, v))
	}
	return out
}

func newTestEnvironment(t *testing.T) *testEnvironment {
	t.Helper()
	if os.Getenv("DATA_FEEDS_MCMS_E2E") != "1" {
		t.Skip("Set DATA_FEEDS_MCMS_E2E=1 to run against a local node")
	}
	nodeURL := os.Getenv("APTOS_LOCAL_NODE_URL")
	faucetURL := os.Getenv("APTOS_LOCAL_FAUCET_URL")
	if nodeURL == "" && faucetURL == "" {
		nodeURL, faucetURL = startLocalNode(t)
	} else {
		require.NotEmpty(t, nodeURL, "Set both APTOS_LOCAL_NODE_URL and APTOS_LOCAL_FAUCET_URL")
		require.NotEmpty(t, faucetURL, "Set both APTOS_LOCAL_NODE_URL and APTOS_LOCAL_FAUCET_URL")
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

	first, tx, p1, err := platform.DeployToObjectWithMCMS(account, client, account.Address, mcmsAddress)
	h.wait(tx, err)
	second, tx, p2, err := secondary.DeployToObjectWithMCMS(account, client, account.Address, mcmsAddress)
	h.wait(tx, err)
	e := &testEnvironment{h: h, opts: opts, mcmsAddress: mcmsAddress, first: first, second: second, p1: p1, p2: p2}
	raw, err := os.ReadFile("testdata/reports.json")
	require.NoError(t, err)
	require.NoError(t, json.Unmarshal(raw, &e.fixtures))
	h.wait(p1.Forwarder().SetConfig(opts, 1, 1, 1, e.list("ORACLE_PUBKEYS")))
	h.wait(p2.Forwarder().SetConfig(opts, 1, 1, 1, e.list("ORACLE_PUBKEYS")))
	return e
}

func TestMCMSMigration(t *testing.T) {
	e := newTestEnvironment(t)
	h, opts, client, account, contract := e.h, e.opts, e.h.client, e.h.account, e.h.contract
	mcmsAddress, first, second, p1, p2 := e.mcmsAddress, e.first, e.second, e.p1, e.p2
	text, list := e.text, e.list
	info, err := client.Account(account.Address)
	require.NoError(t, err)
	seq, err := info.SequenceNumber()
	require.NoError(t, err)
	seed := encodeBytes(t, []byte("aptos_framework::object_code_deployment"))
	seqBytes, err := bcs.SerializeU64(seq + 1)
	require.NoError(t, err)
	address := account.Address.NamedObjectAddress(append(seed, seqBytes...))
	baseline, err := compile.CompilePackage(contracts.DataFeedsPreMCMS, map[string]aptos.AccountAddress{
		"data_feeds":         address,
		"owner":              account.Address,
		"platform":           first,
		"owner_secondary":    account.Address,
		"platform_secondary": second,
		"mcms":               mcmsAddress,
	})
	require.NoError(t, err)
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
	upgrade, err := df.Compile(address, account.Address, first, account.Address, second, mcmsAddress)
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

// TestMCMSFreshDeployment publishes the current package to a new code object.
// On a fresh publish, every module runs init_module, so mcms_migration must
// register both entrypoints after the Registry and Router are initialized.
func TestMCMSFreshDeployment(t *testing.T) {
	e := newTestEnvironment(t)
	h, opts, account, contract := e.h, e.opts, e.h.account, e.h.contract

	address, tx, feeds, err := df.DeployToObject(account, h.client, account.Address, e.first, account.Address, e.second, e.mcmsAddress)
	h.wait(tx, err)
	owner, err := contract.MCMSRegistry().GetPreexistingCodeObjectOwnerAddress(nil, address)
	require.NoError(t, err)
	registered, err := contract.MCMSRegistry().GetRegisteredOwnerAddress(nil, address)
	require.NoError(t, err)
	require.Equal(t, owner, registered)
	t.Logf("Fresh deployment registered MCMS owner %s", owner.StringLong())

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

	feedID := decode(t, e.text("FEED_ID_1"))
	workflow := decode(t, e.text("WORKFLOW_ONWER"))
	h.proposal(feeds.Registry().Encoder().SetWorkflowConfig([][]byte{workflow}, [][]byte{}))
	h.proposal(feeds.Router().Encoder().ConfigureFeeds([][]byte{feedID}, []string{"LINK"}, []byte{0x99}, []byte{}))
	h.wait(e.p1.Forwarder().Report(opts, address, decode(t, e.text("FORWARDER_REPORT_PAYLOAD_1")), e.list("ORACLE_SIGNATURES_1")))
	reported, err := feeds.Registry().GetFeeds(nil)
	require.NoError(t, err)
	require.Len(t, reported, 1)
	require.Equal(t, e.text("EXPECTED_BENCHMARK_1"), reported[0].Feed.Benchmark.String())
	t.Log("Fresh deployment accepted MCMS ownership and a Forwarder report")
}
