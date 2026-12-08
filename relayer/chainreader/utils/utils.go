package utils

import (
	"fmt"
	"strconv"
	"strings"

	"github.com/smartcontractkit/chainlink-common/pkg/chainreader"
	"github.com/smartcontractkit/chainlink-common/pkg/types/query"
	"github.com/smartcontractkit/chainlink-common/pkg/types/query/primitives"
	"github.com/smartcontractkit/chainlink-framework/chains/jsonbquery"
)

// Deprecated: use chainreader.UnwrapSlice from chainlink-common/pkg/chainreader.
//
//go:fix inline
func UnwrapSlice(value any) ([]any, bool) {
	return chainreader.UnwrapSlice(value)
}

func ExtractTimestampFilter(expressions []query.Expression) (uint64, bool) {
	for _, expr := range expressions {
		if expr.IsPrimitive() {
			if tsExpr, ok := expr.Primitive.(*primitives.Timestamp); ok {
				if tsExpr.Operator == primitives.Gte {
					return tsExpr.Timestamp, true
				}
			}
		}
	}
	return 0, false
}

// Deprecated: use chainreader.MaybeRenameFields from chainlink-common/pkg/chainreader.
//
//go:fix inline
func MaybeRenameFields(jsonValue any, renames map[string]chainreader.RenamedField) error {
	return chainreader.MaybeRenameFields(jsonValue, renames)
}

// Deprecated: use chainreader.RenameMapFields from chainlink-common/pkg/chainreader.
//
//go:fix inline
func RenameMapFields(jsonData map[string]any, renames map[string]chainreader.RenamedField) error {
	return chainreader.RenameMapFields(jsonData, renames)
}

// Deprecated: use query.ApplyFieldRenames from chainlink-common/pkg/types/query.
//
//go:fix inline
func ApplyEventFilterRenames(exprs []query.Expression, renames map[string]string) []query.Expression {
	return query.ApplyFieldRenames(exprs, renames)
}

// BuildJsonPathExpr constructs a PostgreSQL JSON path expression for accessing nested fields
// Example: "Header.SourceChainSelector" becomes data->'Header'->>'SourceChainSelector'
//
// Deprecated: use jsonbquery.JSONPathExpr from chainlink-framework/chains/jsonbquery.
//
//go:fix inline
func BuildJsonPathExpr(baseField string, path string) (string, error) {
	return jsonbquery.JSONPathExpr(baseField, path)
}

// Deprecated: use jsonbquery.Builder from chainlink-framework/chains/jsonbquery, which casts uint64 values to numeric.
func IsNumeric(value any) bool {
	_, ok := value.(uint64)
	return ok
}

func ExtractEventCreationNum(resourceData map[string]any, eventFieldPath string) (string, error) {
	pathComponents := strings.Split(eventFieldPath, ".")

	current, ok := resourceData["data"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("resource data missing 'data' field or not a map")
	}

	for i, component := range pathComponents {
		nextLevel, ok := current[component].(map[string]any)
		if !ok {
			return "", fmt.Errorf("cannot navigate path at component %s (position %d): field missing or not a map",
				component, i)
		}
		current = nextLevel
	}

	guid, ok := current["guid"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("event field missing 'guid' structure")
	}

	id, ok := guid["id"].(map[string]any)
	if !ok {
		return "", fmt.Errorf("event field missing 'guid.id' structure")
	}

	creationNum, ok := id["creation_num"].(string)
	if !ok {
		return "", fmt.Errorf("event field missing 'guid.id.creation_num' value or not a string")
	}

	return creationNum, nil
}

// ExtractEventCounter returns the total number of events emitted to the event stream at
// the given field path (the Aptos EventHandle 'counter' field, a u64 serialized as a JSON
// string). It sits at the same nesting level as 'guid': data -> <fieldPath> -> counter.
// An error is returned if the field is missing or unparseable; callers should treat that
// as "cannot determine" and fall back to a fail-closed heuristic rather than assuming
// the handle is caught up.
func ExtractEventCounter(resourceData map[string]any, eventFieldPath string) (uint64, error) {
	pathComponents := strings.Split(eventFieldPath, ".")

	current, ok := resourceData["data"].(map[string]any)
	if !ok {
		return 0, fmt.Errorf("resource data missing 'data' field or not a map")
	}

	for i, component := range pathComponents {
		nextLevel, ok := current[component].(map[string]any)
		if !ok {
			return 0, fmt.Errorf("cannot navigate path at component %s (position %d): field missing or not a map",
				component, i)
		}
		current = nextLevel
	}

	counterStr, ok := current["counter"].(string)
	if !ok {
		return 0, fmt.Errorf("event field missing 'counter' value or not a string")
	}

	counter, err := strconv.ParseUint(counterStr, 10, 64)
	if err != nil {
		return 0, fmt.Errorf("event field 'counter' value %q not a uint64: %w", counterStr, err)
	}

	return counter, nil
}
