package cautils

import (
	"cmp"
	"errors"
	"slices"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
)

// skippedEntryError is the error of an entry that can't be read, in an object
// that holds other objects. Only that entry is left out of the scan, so it
// doesn't fail the file, Helm chart, Kustomize build or Terraform resource the
// object is in.
type skippedEntryError struct{ err error }

func (e *skippedEntryError) Error() string { return e.err.Error() }
func (e *skippedEntryError) Unwrap() error { return e.err }

// OnlySkippedEntries reports whether err, from ReadFile, leaves nothing but such
// entries out of the scan. It is also true for the findings of the schema check,
// which leave nothing out.
func OnlySkippedEntries(err error) bool {
	return everyError(err, func(err error) bool {
		switch err.(type) {
		case *skippedEntryError, *manifestSchemaError:
			return true
		}
		return false
	})
}

// everyError reports whether accept is true for err, or for each of the errors
// that are joined or wrapped in it. errors.As finds one among others.
func everyError(err error, accept func(error) bool) bool {
	if err == nil {
		return false
	}
	if accept(err) {
		return true
	}
	switch e := err.(type) {
	case interface{ Unwrap() []error }:
		return !slices.ContainsFunc(e.Unwrap(), func(err error) bool { return !everyError(err, accept) })
	case interface{ Unwrap() error }:
		return everyError(e.Unwrap(), accept)
	}
	return false
}

// ReportSkippedEntries logs err, from ReadFile with OnlySkippedEntries, and
// returns the manifest at path as a skipped one. It returns none for findings of
// the schema check alone.
func ReportSkippedEntries(path string, err error) []SkippedManifest {
	if onlySchemaErrors(err) {
		logger.L().Warning("manifest does not match the Kubernetes schema", helpers.String("path", path), helpers.Error(err))
		return nil
	}
	logger.L().Warning("scanning a manifest without the entries that can't be read", helpers.String("path", path), helpers.Error(err))
	return []SkippedManifest{{Path: path, Reason: "parse error: " + err.Error()}}
}

// renderedManifestError is an error of ReadFile for what Helm or Kustomize
// rendered from path. message goes before its text.
type renderedManifestError struct {
	path    string
	message string
	err     error
}

func (e *renderedManifestError) Error() string { return e.message + e.err.Error() }
func (e *renderedManifestError) Unwrap() error { return e.err }

// takeSkippedEntries takes the errors out of errs that leave only entries out of
// the scan, and returns them as skipped manifests in the order of their paths.
// The errors that are left fail the render.
func takeSkippedEntries(errs []error) (skips []SkippedManifest, failures []error) {
	for _, err := range errs {
		var manifest *renderedManifestError
		if errors.As(err, &manifest) && OnlySkippedEntries(manifest.err) {
			skips = append(skips, ReportSkippedEntries(manifest.path, manifest.err)...)
		} else {
			failures = append(failures, err)
		}
	}
	slices.SortFunc(skips, func(a, b SkippedManifest) int {
		return cmp.Or(cmp.Compare(a.Path, b.Path), cmp.Compare(a.Reason, b.Reason))
	})
	return DeduplicateSkippedManifests(skips), failures
}
