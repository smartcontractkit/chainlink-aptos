package forwarder

import (
	"context"
	"crypto/ed25519"
	"encoding/binary"
	"slices"
	"strings"
	"testing"

	"github.com/aptos-labs/aptos-go-sdk"
	"github.com/aptos-labs/aptos-go-sdk/bcs"
	"github.com/aptos-labs/aptos-go-sdk/crypto"
	mcmstypes "github.com/smartcontractkit/mcms/types"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/blake2b"

	"github.com/smartcontractkit/chainlink-common/pkg/logger"
	"github.com/smartcontractkit/chainlink-testing-framework/framework/components/blockchain"

	"github.com/smartcontractkit/chainlink-aptos/bindings/bind"
	"github.com/smartcontractkit/chainlink-aptos/bindings/compile"
	"github.com/smartcontractkit/chainlink-aptos/bindings/platform"
	"github.com/smartcontractkit/chainlink-aptos/contracts"
	"github.com/smartcontractkit/chainlink-aptos/relayer/codec"
)

const (
	donID         uint32 = 1
	configVersion uint32 = 1
	f             uint8  = 1
)

// Test_ForwarderMCMSMigration reproduces the path of the staging zone-a forwarder on an Aptos
// localnet and upgrades it in place to the current code:
//
//  1. a forwarder with open registration (DispatcherV2) and a receiver registered into it;
//  2. the register-freeze upgrade, and the code object registered with MCMS;
//  3. the deployer upgrades it to the current code, whose mcms_migration reuses that registration;
//  4. the receiver moves to DispatcherV3 and reports record their transaction's sequence number;
//  5. state and code object are handed to MCMS, which configures and upgrades the forwarder.
func Test_ForwarderMCMSMigration(t *testing.T) {
	lggr := logger.Test(t)
	ctx := t.Context()

	// CI runs this after the CCIP smoke test in the same job, and that test's localnet container
	// still holds the default host ports 8080/8081. Use our own host ports and clean up after.
	b, err := blockchain.NewBlockchainNetwork(&blockchain.Input{
		Type:        blockchain.TypeAptos,
		CustomPorts: []string{"18080:" + blockchain.DefaultAptosAPIPort, "18081:" + blockchain.DefaultAptosFaucetPort},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		if b.Container != nil {
			_ = b.Container.Terminate(context.Background())
		}
	})
	rpcURL := b.Nodes[0].ExternalHTTPUrl + "/v1"
	client, err := aptos.NewNodeClient(rpcURL, 0)
	require.NoError(t, err)
	pkBytes, err := crypto.ParsePrivateKey(blockchain.DefaultAptosPrivateKey, crypto.PrivateKeyVariantEd25519, false)
	require.NoError(t, err)
	privateKey := &crypto.Ed25519PrivateKey{}
	require.NoError(t, privateKey.FromBytes(pkBytes))
	deployer, err := aptos.NewAccountFromSigner(privateKey)
	require.NoError(t, err)

	d, err := newDeployment(client, deployer)
	require.NoError(t, err)
	require.NoError(t, d.deployMCMS(ctx))
	registry := d.mcms.MCMSRegistry()
	lggr.Infof("MCMS at %s", d.mcmsAddress.StringLong())

	owner := deployer.AccountAddress()
	oracles := newOracles(t, 4)

	// ===== 1. Forwarder with open registration, and a receiver registered into DispatcherV2 =====
	fwdAddr := d.publish(t, contracts.PlatformLegacyRegisterOpen, map[string]aptos.AccountAddress{"owner": owner}, "platform")
	fwd := platform.Bind(fwdAddr, client)
	require.NoError(t, d.send(fwd.Forwarder().SetConfig(d.opts(), donID, configVersion, f, oracles.publicKeys())))
	receiver := d.publish(t, contracts.PlatformLegacyTestReceiver, map[string]aptos.AccountAddress{"platform": fwdAddr, "owner": owner}, "test_receiver")
	lggr.Infof("forwarder at %s, receiver at %s", fwdAddr.StringLong(), receiver.StringLong())

	reports := &reportSender{t: t, d: d, fwd: fwd, receiver: receiver, oracles: oracles}
	reports.deliver(configVersion)

	// ===== 2. Register freeze, and the code object registered with MCMS =====
	d.upgrade(t, contracts.PlatformLegacyRegisterFrozen, map[string]aptos.AccountAddress{"platform": fwdAddr, "owner": owner}, fwdAddr)
	reports.deliver(configVersion)

	op, err := d.mcmsOp(registry.Encoder().CreateOwnerForPreexistingCodeObject(fwdAddr))
	require.NoError(t, err)
	require.NoError(t, d.executeProposal(ctx, "Register the forwarder code object", op))
	mcmsOwner, err := registry.GetRegisteredOwnerAddress(nil, fwdAddr)
	require.NoError(t, err)

	// ===== 3. Deployer upgrades to the current code =====
	t.Run("upgrade to the current code reuses the MCMS registration", func(t *testing.T) {
		require.NoError(t, d.send(bind.UpgradePackageToObject(deployer, client, contracts.Platform, map[string]aptos.AccountAddress{"owner": owner, "mcms": d.mcmsAddress}, fwdAddr)))

		registered, err := registry.GetRegisteredOwnerAddress(nil, fwdAddr)
		require.NoError(t, err)
		require.Equal(t, mcmsOwner, registered)
		require.Equal(t, owner, d.mustCodeObjectOwner(t, fwdAddr), "the deployer still owns the code object")
		open, err := fwd.Storage().IsRegistrationOpen(nil)
		require.NoError(t, err)
		require.True(t, open)
		reports.recordsSequenceNumber = true
	})

	// ===== 4. DispatcherV3 and transmission sequence numbers =====
	t.Run("a V2 receiver still gets reports before migrating", func(t *testing.T) {
		migrated, err := fwd.Storage().IsMigratedToV3(nil, receiver)
		require.NoError(t, err)
		require.False(t, migrated)
		reports.deliver(configVersion)
	})

	t.Run("migrate_to_v3 moves the receiver", func(t *testing.T) {
		require.NoError(t, d.send(fwd.Storage().MigrateToV3(d.opts(), []aptos.AccountAddress{receiver})))
		migrated, err := fwd.Storage().IsMigratedToV3(nil, receiver)
		require.NoError(t, err)
		require.True(t, migrated)
		reports.deliver(configVersion)

		require.Error(t, d.send(fwd.Storage().MigrateToV3(d.opts(), []aptos.AccountAddress{receiver})), "an already migrated receiver cannot be migrated again")
	})

	t.Run("reports from before the upgrade have no recorded sequence number", func(t *testing.T) {
		seq, err := fwd.Forwarder().GetTransmissionSequenceNumber(nil, receiver, reports.executionID(1), reportID)
		require.NoError(t, err)
		require.Nil(t, seq)
	})

	// ===== 5. Hand state and code object to MCMS =====
	t.Run("MCMS accepts forwarder ownership through the entrypoint", func(t *testing.T) {
		require.NoError(t, d.send(fwd.Forwarder().TransferOwnership(d.opts(), mcmsOwner)))
		op, err := d.mcmsOp(fwd.Forwarder().Encoder().AcceptOwnership())
		require.NoError(t, err)
		require.NoError(t, d.executeProposal(ctx, "MCMS accepts forwarder ownership", op))

		current, err := fwd.Forwarder().GetOwner(nil)
		require.NoError(t, err)
		require.Equal(t, mcmsOwner, current)
		requireAbort(t, d.send(fwd.Forwarder().SetConfig(d.opts(), donID, 2, f, oracles.publicKeys())), "E_NOT_OWNER", "0x50007")
	})

	t.Run("deployer transfers the code object to its MCMS owner", func(t *testing.T) {
		object := bind.NewBoundContract(aptos.AccountOne, "", "object", client)
		module, fn, typeTags, args, err := object.Encode("transfer_call", nil, []string{"address", "address"}, []any{fwdAddr, mcmsOwner})
		require.NoError(t, err)
		require.NoError(t, d.send(object.Transact(d.opts(), module, fn, typeTags, args)))

		owned, err := registry.IsOwnedCodeObject(nil, fwdAddr)
		require.NoError(t, err)
		require.True(t, owned)
	})

	t.Run("MCMS sets a new config and reports use it", func(t *testing.T) {
		op, err := d.mcmsOp(fwd.Forwarder().Encoder().SetConfig(donID, 2, f, oracles.publicKeys()))
		require.NoError(t, err)
		require.NoError(t, d.executeProposal(ctx, "MCMS sets config version 2", op))
		reports.deliver(2)
	})

	t.Run("MCMS upgrades the forwarder through mcms_deployer", func(t *testing.T) {
		before := d.upgradeNumber(t, fwdAddr)
		payload, err := compile.CompilePackage(contracts.Platform, map[string]aptos.AccountAddress{"platform": fwdAddr, "owner": owner, "mcms": d.mcmsAddress})
		require.NoError(t, err)
		chunks, err := bind.CreateChunks(payload, 15000)
		require.NoError(t, err)
		deployerEncoder := d.mcms.MCMSDeployer().Encoder()
		ops := make([]mcmstypes.Operation, 0, len(chunks))
		for i, chunk := range chunks {
			var op mcmstypes.Operation
			if i == len(chunks)-1 {
				op, err = d.mcmsOp(deployerEncoder.StageCodeChunkAndUpgradeObjectCode(chunk.Metadata, chunk.CodeIndices, chunk.Chunks, fwdAddr))
			} else {
				op, err = d.mcmsOp(deployerEncoder.StageCodeChunk(chunk.Metadata, chunk.CodeIndices, chunk.Chunks))
			}
			require.NoError(t, err)
			ops = append(ops, op)
		}
		require.NoError(t, d.executeProposal(ctx, "MCMS upgrades the forwarder", ops...))
		require.NotEqual(t, before, d.upgradeNumber(t, fwdAddr))

		current, err := fwd.Forwarder().GetOwner(nil)
		require.NoError(t, err)
		require.Equal(t, mcmsOwner, current, "the upgrade keeps forwarder state")
		reports.deliver(2)
	})
}

const reportID uint16 = 1

// reportSender delivers signed reports to one receiver and checks they arrive.
type reportSender struct {
	t        *testing.T
	d        *deployment
	fwd      platform.Platform
	receiver aptos.AccountAddress
	oracles  oracleSet
	sent     uint64
	// recordsSequenceNumber is set once the forwarder runs code with get_transmission_sequence_number.
	recordsSequenceNumber bool
}

func (r *reportSender) executionID(n uint64) []byte {
	id := make([]byte, 32)
	binary.BigEndian.PutUint64(id[24:], n)
	return id
}

// deliver sends report number sent+1 for the given config version and checks the receiver got it,
// and, once the forwarder records it, that the report's transaction can be found from the
// transmitter and the recorded sequence number.
func (r *reportSender) deliver(version uint32) {
	t := r.t
	t.Helper()
	r.sent++
	executionID := r.executionID(r.sent)
	data := []byte("report " + strings.Repeat("#", int(r.sent)))
	raw := buildRawReport(executionID, version, data)
	tx, err := r.fwd.Forwarder().Report(r.d.opts(), r.receiver, raw, r.oracles.sign(raw, int(f)+1))
	require.NoError(t, r.d.send(tx, err))

	var count uint64
	var lastData []byte
	r.d.view(t, r.receiver, "receiver", "get_received", &count, &lastData)
	require.Equal(t, r.sent, count)
	require.Equal(t, data, lastData)

	if !r.recordsSequenceNumber {
		return
	}
	transmitter, err := r.fwd.Forwarder().GetTransmitter(nil, r.receiver, executionID, reportID)
	require.NoError(t, err)
	require.NotNil(t, transmitter)
	seq, err := r.fwd.Forwarder().GetTransmissionSequenceNumber(nil, r.receiver, executionID, reportID)
	require.NoError(t, err)
	require.NotNil(t, seq, "the forwarder recorded the report's sequence number")
	limit := uint64(1)
	txs, err := r.d.client.AccountTransactions(*transmitter, seq, &limit)
	require.NoError(t, err)
	require.Len(t, txs, 1)
	require.Equal(t, tx.Hash, txs[0].Hash())
}

// buildRawReport builds report_context (96 bytes) || report, where report is
// version | workflow_execution_id | timestamp | don_id | config_version | metadata (workflow_cid,
// workflow_name, workflow_owner, report_id) | data.
func buildRawReport(executionID []byte, version uint32, data []byte) []byte {
	raw := make([]byte, 96)
	raw = append(raw, 1)
	raw = append(raw, executionID...)
	raw = binary.BigEndian.AppendUint32(raw, 1)
	raw = binary.BigEndian.AppendUint32(raw, donID)
	raw = binary.BigEndian.AppendUint32(raw, version)
	raw = append(raw, make([]byte, 32)...)
	raw = append(raw, make([]byte, 10)...)
	raw = append(raw, make([]byte, 20)...)
	raw = binary.BigEndian.AppendUint16(raw, reportID)
	return append(raw, data...)
}

type oracleSet []ed25519.PrivateKey

func newOracles(t *testing.T, n int) oracleSet {
	t.Helper()
	keys := make(oracleSet, n)
	for i := range keys {
		_, priv, err := ed25519.GenerateKey(nil)
		require.NoError(t, err)
		keys[i] = priv
	}
	return keys
}

func (o oracleSet) publicKeys() [][]byte {
	pubs := make([][]byte, len(o))
	for i, k := range o {
		pubs[i] = slices.Clone(k.Public().(ed25519.PublicKey))
	}
	return pubs
}

// sign returns n forwarder signatures (public key || ed25519 signature over blake2b-256(raw)).
func (o oracleSet) sign(raw []byte, n int) [][]byte {
	msg := blake2b.Sum256(raw)
	sigs := make([][]byte, n)
	for i := range n {
		sigs[i] = append(slices.Clone(o[i].Public().(ed25519.PublicKey)), ed25519.Sign(o[i], msg[:])...)
	}
	return sigs
}

// publish compiles pkg with its own named address set to the next object_code_deployment address
// and publishes it with the deployer key.
func (d *deployment) publish(t *testing.T, pkg contracts.Package, namedAddresses map[string]aptos.AccountAddress, selfName string) aptos.AccountAddress {
	t.Helper()
	info, err := d.client.Account(d.deployer.AccountAddress())
	require.NoError(t, err)
	seq, err := info.SequenceNumber()
	require.NoError(t, err)
	seed, err := bcs.SerializeBytes([]byte("aptos_framework::object_code_deployment"))
	require.NoError(t, err)
	seqBytes, err := bcs.SerializeU64(seq + 1)
	require.NoError(t, err)
	deployerAddr := d.deployer.AccountAddress()
	addr := deployerAddr.NamedObjectAddress(append(seed, seqBytes...))

	named := map[string]aptos.AccountAddress{selfName: addr}
	for k, v := range namedAddresses {
		named[k] = v
	}
	payload, err := compile.CompilePackage(pkg, named)
	require.NoError(t, err)
	d.codeDeployment(t, "publish", payload, nil)
	return addr
}

// upgrade compiles pkg (namedAddresses must include its own address) and upgrades the code object.
func (d *deployment) upgrade(t *testing.T, pkg contracts.Package, namedAddresses map[string]aptos.AccountAddress, obj aptos.AccountAddress) {
	t.Helper()
	payload, err := compile.CompilePackage(pkg, namedAddresses)
	require.NoError(t, err)
	d.codeDeployment(t, "upgrade", payload, &obj)
}

func (d *deployment) codeDeployment(t *testing.T, function string, payload compile.CompiledPackage, obj *aptos.AccountAddress) {
	t.Helper()
	types := []string{"vector<u8>", "vector<vector<u8>>"}
	values := []any{payload.Metadata, payload.Bytecode}
	if obj != nil {
		types = append(types, "address")
		values = append(values, *obj)
	}
	c := bind.NewBoundContract(aptos.AccountOne, "", "object_code_deployment", d.client)
	module, fn, typeTags, args, err := c.Encode(function, nil, types, values)
	require.NoError(t, err)
	require.NoError(t, d.send(c.Transact(d.opts(), module, fn, typeTags, args)))
}

// view calls a view function and decodes its results into out.
func (d *deployment) view(t *testing.T, addr aptos.AccountAddress, module, function string, out ...any) {
	t.Helper()
	c := bind.NewBoundContract(addr, "", module, d.client)
	m, fn, typeTags, args, err := c.Encode(function, nil, nil, nil)
	require.NoError(t, err)
	res, err := c.Call(nil, m, fn, typeTags, args)
	require.NoError(t, err)
	require.NoError(t, codec.DecodeAptosJsonArray(res, out...))
}

func (d *deployment) upgradeNumber(t *testing.T, addr aptos.AccountAddress) string {
	t.Helper()
	nodeClient, ok := d.client.(*aptos.NodeClient)
	require.True(t, ok)
	res, err := nodeClient.AccountResource(addr, "0x1::code::PackageRegistry")
	require.NoError(t, err)
	pkgs := res["data"].(map[string]any)["packages"].([]any)
	return pkgs[0].(map[string]any)["upgrade_number"].(string)
}

func (d *deployment) mustCodeObjectOwner(t *testing.T, obj aptos.AccountAddress) aptos.AccountAddress {
	t.Helper()
	owner, err := d.codeObjectOwner(obj)
	require.NoError(t, err)
	return owner
}
