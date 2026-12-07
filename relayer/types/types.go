package types

import "github.com/smartcontractkit/chainlink-common/pkg/monitoring/balance"

// ChainInfo contains the chain information (used as execution context)
//
// Deprecated: use balance.ChainInfo from chainlink-common/pkg/monitoring/balance.
//
//go:fix inline
type ChainInfo = balance.ChainInfo
