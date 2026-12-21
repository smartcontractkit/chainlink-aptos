// Code generated - DO NOT EDIT.
// This file is a generated binding and any manual changes will be lost.

package module_storage

import (
	"math/big"

	"github.com/aptos-labs/aptos-go-sdk"
	"github.com/aptos-labs/aptos-go-sdk/api"

	"github.com/smartcontractkit/chainlink-aptos/bindings/bind"
	"github.com/smartcontractkit/chainlink-aptos/relayer/codec"
)

var (
	_ = aptos.AccountAddress{}
	_ = api.PendingTransaction{}
	_ = big.NewInt
	_ = bind.NewBoundContract
	_ = codec.DecodeAptosJsonValue
)

type StorageInterface interface {
	IsRegistrationOpen(opts *bind.CallOpts) (bool, error)
	IsMigratedToV3(opts *bind.CallOpts, callbackAddress aptos.AccountAddress) (bool, error)
	ParseReportMetadata(opts *bind.CallOpts, metadata []byte) (ReportMetadata, error)

	MigrateToV3(opts *bind.TransactOpts, callbackAddresses []aptos.AccountAddress) (*api.PendingTransaction, error)
	MigrateToV2(opts *bind.TransactOpts, callbackAddresses []aptos.AccountAddress) (*api.PendingTransaction, error)

	// Encoder returns the encoder implementation of this module.
	Encoder() StorageEncoder
}

type StorageEncoder interface {
	IsRegistrationOpen() (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error)
	IsMigratedToV3(callbackAddress aptos.AccountAddress) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error)
	ParseReportMetadata(metadata []byte) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error)
	MigrateToV3(callbackAddresses []aptos.AccountAddress) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error)
	MigrateToV2(callbackAddresses []aptos.AccountAddress) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error)
	SetRegistrationOpen(Open bool) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error)
	IsRegisteredV1OrV2(callbackAddress aptos.AccountAddress) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error)
	EnsureDispatcherV3() (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error)
	Insert(receiver aptos.AccountAddress, callbackMetadata []byte, callbackData []byte) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error)
	StorageExists(objAddress aptos.AccountAddress) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error)
	StorageAddress() (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error)
}

const FunctionInfo = `[{"package":"platform_secondary","module":"storage","name":"ensure_dispatcher_v3","parameters":null},{"package":"platform_secondary","module":"storage","name":"insert","parameters":[{"name":"receiver","type":"address"},{"name":"callback_metadata","type":"vector\u003cu8\u003e"},{"name":"callback_data","type":"vector\u003cu8\u003e"}]},{"package":"platform_secondary","module":"storage","name":"is_registered_v1_or_v2","parameters":[{"name":"callback_address","type":"address"}]},{"package":"platform_secondary","module":"storage","name":"migrate_to_v2","parameters":[{"name":"callback_addresses","type":"vector\u003caddress\u003e"}]},{"package":"platform_secondary","module":"storage","name":"migrate_to_v3","parameters":[{"name":"callback_addresses","type":"vector\u003caddress\u003e"}]},{"package":"platform_secondary","module":"storage","name":"set_registration_open","parameters":[{"name":"_open","type":"bool"}]},{"package":"platform_secondary","module":"storage","name":"storage_address","parameters":null},{"package":"platform_secondary","module":"storage","name":"storage_exists","parameters":[{"name":"obj_address","type":"address"}]}]`

func NewStorage(address aptos.AccountAddress, client aptos.AptosRpcClient) StorageInterface {
	contract := bind.NewBoundContract(address, "platform_secondary", "storage", client)
	return StorageContract{
		BoundContract:  contract,
		storageEncoder: storageEncoder{BoundContract: contract},
	}
}

// Constants
const (
	E_UNKNOWN_RECEIVER        uint64 = 1
	E_INVALID_METADATA_LENGTH uint64 = 2
	E_REGISTRATION_CLOSED     uint64 = 3
	E_REGISTER_DEPRECATED     uint64 = 3
	E_ALREADY_REGISTERED      uint64 = 4
)

// Structs

type Entry struct {
	Metadata bind.StdObject `move:"aptos_framework::object::Object"`
}

type Dispatcher struct {
}

type DispatcherV2 struct {
}

type DispatcherV3 struct {
}

type RegistrationConfig struct {
	Open bool `move:"bool"`
}

type Storage struct {
	Metadata []byte `move:"vector<u8>"`
	Data     []byte `move:"vector<u8>"`
}

type ReportMetadata struct {
	WorkflowCid   []byte `move:"vector<u8>"`
	WorkflowName  []byte `move:"vector<u8>"`
	WorkflowOwner []byte `move:"vector<u8>"`
	ReportId      []byte `move:"vector<u8>"`
}

type TestProof struct {
}

type TestProof2 struct {
}

type TestProof3 struct {
}

type TestProof4 struct {
}

type StorageContract struct {
	*bind.BoundContract
	storageEncoder
}

var _ StorageInterface = StorageContract{}

func (c StorageContract) Encoder() StorageEncoder {
	return c.storageEncoder
}

// View Functions

func (c StorageContract) IsRegistrationOpen(opts *bind.CallOpts) (bool, error) {
	module, function, typeTags, args, err := c.storageEncoder.IsRegistrationOpen()
	if err != nil {
		return *new(bool), err
	}

	callData, err := c.Call(opts, module, function, typeTags, args)
	if err != nil {
		return *new(bool), err
	}

	var (
		r0 bool
	)

	if err := codec.DecodeAptosJsonArray(callData, &r0); err != nil {
		return *new(bool), err
	}
	return r0, nil
}

func (c StorageContract) IsMigratedToV3(opts *bind.CallOpts, callbackAddress aptos.AccountAddress) (bool, error) {
	module, function, typeTags, args, err := c.storageEncoder.IsMigratedToV3(callbackAddress)
	if err != nil {
		return *new(bool), err
	}

	callData, err := c.Call(opts, module, function, typeTags, args)
	if err != nil {
		return *new(bool), err
	}

	var (
		r0 bool
	)

	if err := codec.DecodeAptosJsonArray(callData, &r0); err != nil {
		return *new(bool), err
	}
	return r0, nil
}

func (c StorageContract) ParseReportMetadata(opts *bind.CallOpts, metadata []byte) (ReportMetadata, error) {
	module, function, typeTags, args, err := c.storageEncoder.ParseReportMetadata(metadata)
	if err != nil {
		return *new(ReportMetadata), err
	}

	callData, err := c.Call(opts, module, function, typeTags, args)
	if err != nil {
		return *new(ReportMetadata), err
	}

	var (
		r0 ReportMetadata
	)

	if err := codec.DecodeAptosJsonArray(callData, &r0); err != nil {
		return *new(ReportMetadata), err
	}
	return r0, nil
}

// Entry Functions

func (c StorageContract) MigrateToV3(opts *bind.TransactOpts, callbackAddresses []aptos.AccountAddress) (*api.PendingTransaction, error) {
	module, function, typeTags, args, err := c.storageEncoder.MigrateToV3(callbackAddresses)
	if err != nil {
		return nil, err
	}

	return c.BoundContract.Transact(opts, module, function, typeTags, args)
}

func (c StorageContract) MigrateToV2(opts *bind.TransactOpts, callbackAddresses []aptos.AccountAddress) (*api.PendingTransaction, error) {
	module, function, typeTags, args, err := c.storageEncoder.MigrateToV2(callbackAddresses)
	if err != nil {
		return nil, err
	}

	return c.BoundContract.Transact(opts, module, function, typeTags, args)
}

// Encoder
type storageEncoder struct {
	*bind.BoundContract
}

func (c storageEncoder) IsRegistrationOpen() (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error) {
	return c.BoundContract.Encode("is_registration_open", nil, []string{}, []any{})
}

func (c storageEncoder) IsMigratedToV3(callbackAddress aptos.AccountAddress) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error) {
	return c.BoundContract.Encode("is_migrated_to_v3", nil, []string{
		"address",
	}, []any{
		callbackAddress,
	})
}

func (c storageEncoder) ParseReportMetadata(metadata []byte) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error) {
	return c.BoundContract.Encode("parse_report_metadata", nil, []string{
		"vector<u8>",
	}, []any{
		metadata,
	})
}

func (c storageEncoder) MigrateToV3(callbackAddresses []aptos.AccountAddress) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error) {
	return c.BoundContract.Encode("migrate_to_v3", nil, []string{
		"vector<address>",
	}, []any{
		callbackAddresses,
	})
}

func (c storageEncoder) MigrateToV2(callbackAddresses []aptos.AccountAddress) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error) {
	return c.BoundContract.Encode("migrate_to_v2", nil, []string{
		"vector<address>",
	}, []any{
		callbackAddresses,
	})
}

func (c storageEncoder) SetRegistrationOpen(Open bool) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error) {
	return c.BoundContract.Encode("set_registration_open", nil, []string{
		"bool",
	}, []any{
		Open,
	})
}

func (c storageEncoder) IsRegisteredV1OrV2(callbackAddress aptos.AccountAddress) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error) {
	return c.BoundContract.Encode("is_registered_v1_or_v2", nil, []string{
		"address",
	}, []any{
		callbackAddress,
	})
}

func (c storageEncoder) EnsureDispatcherV3() (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error) {
	return c.BoundContract.Encode("ensure_dispatcher_v3", nil, []string{}, []any{})
}

func (c storageEncoder) Insert(receiver aptos.AccountAddress, callbackMetadata []byte, callbackData []byte) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error) {
	return c.BoundContract.Encode("insert", nil, []string{
		"address",
		"vector<u8>",
		"vector<u8>",
	}, []any{
		receiver,
		callbackMetadata,
		callbackData,
	})
}

func (c storageEncoder) StorageExists(objAddress aptos.AccountAddress) (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error) {
	return c.BoundContract.Encode("storage_exists", nil, []string{
		"address",
	}, []any{
		objAddress,
	})
}

func (c storageEncoder) StorageAddress() (bind.ModuleInformation, string, []aptos.TypeTag, [][]byte, error) {
	return c.BoundContract.Encode("storage_address", nil, []string{}, []any{})
}
