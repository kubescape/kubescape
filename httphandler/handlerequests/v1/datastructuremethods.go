package v1

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"

	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/cautils/getter"
	apisv1 "github.com/kubescape/opa-utils/httpserver/apis/v1"
	utilsmetav1 "github.com/kubescape/opa-utils/httpserver/meta/v1"
)

// errStageExceptions reports that the request carried exceptions the server
// could not write for the scan to read. The request must then fail: scanning
// without them would silently apply the default exceptions instead.
var errStageExceptions = errors.New("failed to stage scan exceptions")

// exceptionsStagingDirName is the OutputDir subdirectory request exceptions
// are staged in. OutputDir is writable wherever the server can store results,
// unlike the system temp dir, which is read-only in the operator deployment.
// removeResultDirs keeps this subdirectory: a request stages its file before
// it is admitted, so the file must survive a DELETE of all results.
const exceptionsStagingDirName = ".exceptions"

func ToScanInfo(scanRequest *utilsmetav1.PostScanRequest) (*cautils.ScanInfo, []cautils.PolicyIdentifier, error) {
	scanInfo := defaultScanInfo()
	scanInfo.ExcludeControls = append([]string(nil), scanRequest.ExcludeControls...)

	policyIdentifiers := setTargetInScanInfo(scanRequest, scanInfo)

	// scanRequest.Account/AccessKey are intentionally ignored: this endpoint has
	// no authentication, so honoring client-supplied values would let any caller
	// redirect scan results (which can include cluster secrets/RBAC data, see
	// Submit below) to an attacker-controlled Kubescape Cloud account. The
	// account/access key are only ever taken from this server's own trusted
	// config, set in defaultScanInfo from KS_ACCOUNT_ID/KS_ACCESS_KEY or the
	// credentials fetched at startup - never from the request body.
	if len(scanRequest.ExcludedNamespaces) > 0 {
		scanInfo.ExcludedNamespaces = strings.Join(scanRequest.ExcludedNamespaces, ",")
	}
	if len(scanRequest.IncludeNamespaces) > 0 {
		scanInfo.IncludeNamespaces = strings.Join(scanRequest.IncludeNamespaces, ",")
	}

	if scanRequest.Format != "" {
		scanInfo.Format = scanRequest.Format
	}

	// UseCachedArtifacts
	if scanRequest.UseCachedArtifacts != nil {
		if *scanRequest.UseCachedArtifacts {
			scanInfo.UseArtifactsFrom = getter.DefaultLocalStore // Load files from cache (this will prevent kubescape fom downloading the artifacts every time)
			scanInfo.ArtifactsFromCache = true
		} else {
			// defaultScanInfo uses the cache unless KS_DOWNLOAD_ARTIFACTS is set,
			// so an explicit false has to turn it off.
			scanInfo.UseArtifactsFrom = ""
			scanInfo.ArtifactsFromCache = false
		}
	}

	// KeepLocal
	if scanRequest.KeepLocal != nil {
		if keepLocal := cautils.NewBoolPtr(scanRequest.KeepLocal); keepLocal.Get() != nil {
			scanInfo.Local = *keepLocal.Get() // Load files from cache (this will prevent kubescape fom downloading the artifacts every time)
		}
	}

	// submit
	if scanRequest.Submit != nil {
		scanInfo.Submit = cautils.NewBoolPtr(scanRequest.Submit)
	}

	// host scanner
	if scanRequest.HostScanner != nil {
		scanInfo.HostSensorEnabled = cautils.NewBoolPtr(scanRequest.HostScanner)
	}

	// single resource scan
	if scanRequest.ScanObject != nil {
		scanInfo.ScanObject = scanRequest.ScanObject
	}

	if scanRequest.IsDeletedScanObject != nil {
		scanInfo.IsDeletedScanObject = *scanRequest.IsDeletedScanObject
	}

	if scanRequest.Exceptions != nil {
		path, err := saveExceptions(filepath.Join(OutputDir, exceptionsStagingDirName), scanRequest.Exceptions)
		if err != nil {
			return nil, nil, fmt.Errorf("%w: %w", errStageExceptions, err)
		}
		scanInfo.UseExceptions = path
		scanInfo.AddCleanup(func() { _ = os.Remove(path) })
	}

	return scanInfo, policyIdentifiers, nil
}

// selectsAllFrameworks reports whether a framework name in a scan request
// selects all frameworks: an empty name or the "all" keyword.
func selectsAllFrameworks(name string) bool {
	return name == "" || getter.IsAllFrameworks(name)
}

// namesFrameworksToScan reports whether targetNames sent without a targetType
// name the frameworks to scan. They do not when they select all frameworks,
// with the "all" keyword or an empty name, or when all of them are blank: such
// a request keeps scanning all frameworks, without looking up the other names.
func namesFrameworksToScan(targetNames []string) bool {
	hasName := false
	for _, name := range targetNames {
		if selectsAllFrameworks(name) {
			return false
		}
		if strings.TrimSpace(name) != "" {
			hasName = true
		}
	}
	return hasName
}

func setTargetInScanInfo(scanRequest *utilsmetav1.PostScanRequest, scanInfo *cautils.ScanInfo) []cautils.PolicyIdentifier {
	// targetType defaults to "framework", as the API documents, so that
	// targetNames sent without a targetType are scanned and not ignored.
	if scanRequest.TargetType == "" && namesFrameworksToScan(scanRequest.TargetNames) {
		scanRequest.TargetType = apisv1.KindFramework
	}
	if scanRequest.TargetType != "" && len(scanRequest.TargetNames) > 0 {
		if strings.EqualFold(string(scanRequest.TargetType), string(apisv1.KindFramework)) {
			scanRequest.TargetType = apisv1.KindFramework
			scanInfo.FrameworkScan = true
			scanInfo.ScanAll = slices.ContainsFunc(scanRequest.TargetNames, selectsAllFrameworks)
			scanRequest.TargetNames = slices.DeleteFunc(slices.Clone(scanRequest.TargetNames), selectsAllFrameworks)
		} else if strings.EqualFold(string(scanRequest.TargetType), string(apisv1.KindControl)) {
			scanRequest.TargetType = apisv1.KindControl
			scanInfo.ScanAll = false
		} else {
			// unknown policy kind - set scan all
			scanInfo.FrameworkScan = true
			scanInfo.ScanAll = true
			scanRequest.TargetNames = []string{}
		}
		return cautils.BuildPolicyIdentifiers(scanRequest.TargetNames, scanRequest.TargetType)
	}
	scanInfo.FrameworkScan = true
	scanInfo.ScanAll = true
	return nil
}

// saveExceptions writes exceptions to a new file in dir, creating dir if
// needed, and returns the file's path. On error no file is left behind.
func saveExceptions(dir string, exceptions []armotypes.PostureExceptionPolicy) (string, error) {
	exceptionsJSON, err := json.Marshal(exceptions)
	if err != nil {
		return "", fmt.Errorf("failed to marshal exceptions: %w", err)
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", fmt.Errorf("failed to create exceptions directory: %w", err)
	}
	f, err := os.CreateTemp(dir, "kubescape-exceptions-*.json")
	if err != nil {
		return "", fmt.Errorf("failed to create exceptions file: %w", err)
	}
	if _, err := f.Write(exceptionsJSON); err != nil {
		f.Close()
		os.Remove(f.Name())
		return "", fmt.Errorf("failed to write exceptions file to disk: %w", err)
	}
	if err := f.Close(); err != nil {
		os.Remove(f.Name())
		return "", fmt.Errorf("failed to close exceptions file: %w", err)
	}
	return f.Name(), nil
}
