package cautils

import (
	"errors"
	"fmt"
	"testing"

	"github.com/stretchr/testify/assert"
)

func TestOnlySkippedEntries(t *testing.T) {
	entry := &skippedEntryError{err: errors.New("name is required")}
	schema := &manifestSchemaError{err: errors.New("replicas must be a number")}
	failure := errors.New("items must be an array")
	wrapped := fmt.Errorf("List.items[1]: %w", entry)

	for _, err := range []error{entry, schema, wrapped, errors.Join(entry, schema), fmt.Errorf("document 2: %w", errors.Join(schema, wrapped))} {
		assert.True(t, OnlySkippedEntries(err), err)
	}
	for _, err := range []error{nil, failure, errors.Join(entry, failure), fmt.Errorf("%w and %w", failure, schema), errors.Join(errors.Join(entry), fmt.Errorf("document 2: %w", failure))} {
		assert.False(t, OnlySkippedEntries(err), err)
	}

	assert.Equal(t, []SkippedManifest{{Path: "a.yaml", Reason: "parse error: List.items[1]: name is required"}}, ReportSkippedEntries("a.yaml", wrapped))
	assert.Empty(t, ReportSkippedEntries("a.yaml", schema))
}

func TestTakeSkippedEntries(t *testing.T) {
	entry := func(path, reason string) error {
		return &renderedManifestError{path: path, message: "failed to parse " + path + ": ", err: &skippedEntryError{err: errors.New(reason)}}
	}
	schema := &renderedManifestError{path: "c.yaml", err: &manifestSchemaError{err: errors.New("replicas must be a number")}}
	failure := &renderedManifestError{path: "d.yaml", err: errors.New("items must be an array")}
	render := errors.New("render")
	assert.EqualError(t, entry("a.yaml", "name is required"), "failed to parse a.yaml: name is required")

	skips, failures := takeSkippedEntries([]error{
		entry("b.yaml", "name is required"), render, schema, entry("a.yaml", "name is required"), failure, entry("b.yaml", "name is required"), entry("a.yaml", "label must be a mapping"),
	})
	assert.Equal(t, []SkippedManifest{
		{Path: "a.yaml", Reason: "parse error: label must be a mapping"},
		{Path: "a.yaml", Reason: "parse error: name is required"},
		{Path: "b.yaml", Reason: "parse error: name is required"},
	}, skips)
	assert.Equal(t, []error{render, failure}, failures)
}
