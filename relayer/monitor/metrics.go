package monitor

import (
	"context"
	"fmt"

	"go.opentelemetry.io/otel/attribute"
	"go.opentelemetry.io/otel/metric"

	"github.com/smartcontractkit/chainlink-common/pkg/beholder"
	"github.com/smartcontractkit/chainlink-common/pkg/monitoring/balance"

	"github.com/smartcontractkit/chainlink-aptos/relayer/monitoring/prom"
)

// GaugeAccBalance is a gauge metric for account balance.
//
// Deprecated: use the chain-agnostic equivalent in chainlink-common/pkg/monitoring/balance.
// Note that it mirrors balances to Prometheus as node_balance rather than aptos_account_balance.
type GaugeAccBalance struct {
	// account_balance
	gauge metric.Float64Gauge
}

// NewGaugeAccBalance creates a new GaugeAccBalance.
//
// Deprecated: use the chain-agnostic equivalent in chainlink-common/pkg/monitoring/balance.
// Note that it mirrors balances to Prometheus as node_balance rather than aptos_account_balance.
func NewGaugeAccBalance(unitStr string) (*GaugeAccBalance, error) {
	name := "account_balance"
	description := "Balance for configured WT account"
	gauge, err := beholder.GetMeter().Float64Gauge(name, metric.WithUnit(unitStr), metric.WithDescription(description))
	if err != nil {
		return nil, fmt.Errorf("failed to create new gauge %s: %+w", name, err)
	}
	return &GaugeAccBalance{gauge}, nil
}

func (g *GaugeAccBalance) Record(ctx context.Context, balance float64, account string, chainInfo balance.ChainInfo) {
	oAttrs := metric.WithAttributeSet(g.GetAttributes(account, chainInfo))
	g.gauge.Record(ctx, balance, oAttrs)

	// Also record in Prom for availability to NOPs
	prom.SetAccountBalance(chainInfo, account, balance)
}

func (g *GaugeAccBalance) GetAttributes(account string, chainInfo balance.ChainInfo) attribute.Set {
	return attribute.NewSet(
		attribute.String("account", account),

		// Execution Context - Source
		attribute.String("source_id", balance.ValOrUnknown(account)), // reusing account as source_id
		// Execution Context - Chain
		attribute.String("chain_family_name", balance.ValOrUnknown(chainInfo.ChainFamilyName)),
		attribute.String("chain_id", balance.ValOrUnknown(chainInfo.ChainID)),
		attribute.String("network_name", balance.ValOrUnknown(chainInfo.NetworkName)),
		attribute.String("network_name_full", balance.ValOrUnknown(chainInfo.NetworkNameFull)),
	)
}
