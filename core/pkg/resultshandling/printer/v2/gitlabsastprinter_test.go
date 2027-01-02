package printer

import (
	"context"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/anchore/grype/grype/match"
	grypepkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/vulnerability"
	"github.com/armosec/armoapi-go/armotypes"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/locationresolver"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/imageprinter"
	"github.com/kubescape/opa-utils/objectsenvelopes/localworkload"
	"github.com/kubescape/opa-utils/reporthandling"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/resourcesresults"
	reporthandlingv2 "github.com/kubescape/opa-utils/reporthandling/v2"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// gitLabSessionFixture builds a session with one failed control on a real manifest, so the location resolver has a file to read
func gitLabSessionFixture(t *testing.T, controlID string, scoreFactor float32) *cautils.OPASessionObj {
	t.Helper()

	manifestDir := t.TempDir()
	manifestPath := filepath.Join(manifestDir, "deploy.yaml")
	manifest := `apiVersion: apps/v1
kind: Deployment
metadata: {name: demo, namespace: default}
spec:
  replicas: 1
  selector: {matchLabels: {app: demo}}
  template:
    metadata: {labels: {app: demo}}
    spec:
      containers:
      - name: app
        image: nginx:1.23
        securityContext: {privileged: true}
`
	require.NoError(t, os.WriteFile(manifestPath, []byte(manifest), 0600))

	resourceID := "apps/v1/Deployment/default/demo"
	obj := map[string]interface{}{
		"apiVersion": "apps/v1",
		"kind":       "Deployment",
		"metadata": map[string]interface{}{
			"name":      "demo",
			"namespace": "default",
		},
		"spec": map[string]interface{}{},
	}
	lw := localworkload.NewLocalWorkload(obj)
	lw.SetPath("deploy.yaml:0")

	ac := resourcesresults.ResourceAssociatedControl{
		ControlID: controlID,
		Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{
				Name:   "privileged-container",
				Status: apis.StatusFailed,
				Paths: []armotypes.PosturePaths{
					{
						FixPath: armotypes.FixPath{
							Path:  "spec.template.spec.containers[0].securityContext.privileged",
							Value: "false",
						},
					},
				},
			},
		},
	}

	session := cautils.NewOPASessionObjMock()
	session.Metadata = &reporthandlingv2.Metadata{
		ScanMetadata: reporthandlingv2.ScanMetadata{
			ScanningTarget: reporthandlingv2.File,
		},
		ContextMetadata: reporthandlingv2.ContextMetadata{
			FileContextMetadata: &reporthandlingv2.FileContextMetadata{
				FilePath: manifestPath,
			},
		},
	}
	session.ResourcesResult[resourceID] = resourcesresults.Result{
		ResourceID:         resourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{ac},
	}
	session.ResourceSource = map[string]reporthandling.Source{
		resourceID: {
			Path:         manifestDir,
			RelativePath: "deploy.yaml",
			FileType:     reporthandling.SourceTypeYaml,
		},
	}
	session.AllResources[resourceID] = lw
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{
				controlID: reportsummary.ControlSummary{
					ControlID:   controlID,
					Name:        "Privileged container",
					Description: "Do not run privileged containers",
					Remediation: "Set privileged to false",
					ScoreFactor: scoreFactor,
				},
			},
		},
	}
	return session
}

// gitLabReportFor runs the printer against a session and returns the decoded report
func gitLabReportFor(t *testing.T, session *cautils.OPASessionObj) gitLabSASTReport {
	t.Helper()

	tmp, err := os.CreateTemp("", "gitlab-sast-*.json")
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, tmp.Close())
		assert.NoError(t, os.Remove(tmp.Name()))
	})

	gp := NewGitLabSASTPrinter(false)
	gp.writer = tmp
	require.NoError(t, gp.printConfigurationScan(context.Background(), session))

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	var report gitLabSASTReport
	require.NoError(t, json.Unmarshal(raw, &report))
	return report
}

// TestGitLabSASTPrintConfigurationScan_MapsControlToVulnerability verifies the fields GitLab needs to render a finding are all populated
func TestGitLabSASTPrintConfigurationScan_MapsControlToVulnerability(t *testing.T) {
	const controlID = "C-0057"

	report := gitLabReportFor(t, gitLabSessionFixture(t, controlID, 8.0))

	assert.Equal(t, gitLabSASTReportVersion, report.Version)
	assert.Equal(t, "sast", report.Scan.Type)
	assert.Equal(t, "success", report.Scan.Status)
	assert.Equal(t, gitLabScannerID, report.Scan.Scanner.ID)
	assert.Equal(t, gitLabScannerName, report.Scan.Analyzer.Name)
	assert.Equal(t, gitLabScannerVendor, report.Scan.Scanner.Vendor.Name)
	assert.NotEmpty(t, report.Scan.Scanner.Version, "scanner version is required by the schema")

	require.Len(t, report.Vulnerabilities, 1)
	vuln := report.Vulnerabilities[0]

	assert.NotEmpty(t, vuln.ID)
	assert.Equal(t, "sast", vuln.Category)
	// the control ID is part of the name so the finding is identifiable from GitLab's title
	assert.Equal(t, "C-0057 - Privileged container", vuln.Name)
	assert.Equal(t, "Privileged container", vuln.Message)
	assert.Equal(t, "Do not run privileged containers", vuln.Description)
	// score factor 8.0 maps to High, which is a valid GitLab severity
	assert.Equal(t, "High", vuln.Severity)
	assert.Equal(t, "deploy.yaml", vuln.Location.File)

	require.Len(t, vuln.Identifiers, 1)
	assert.Equal(t, gitLabControlIDType, vuln.Identifiers[0].Type)
	assert.Equal(t, controlID, vuln.Identifiers[0].Name)
	assert.Equal(t, controlID, vuln.Identifiers[0].Value)
	assert.NotEmpty(t, vuln.Identifiers[0].URL)
}

// TestGitLabSASTPrintConfigurationScan_ResolvesLineNumbers is the point of reusing the SARIF resolver: findings must anchor at the offending line, not collapse to line 1
func TestGitLabSASTPrintConfigurationScan_ResolvesLineNumbers(t *testing.T) {
	const privilegedLine = 13

	origWD, err := os.Getwd()
	require.NoError(t, err)
	defer func() { _ = os.Chdir(origWD) }()
	require.NoError(t, os.Chdir(t.TempDir()))

	report := gitLabReportFor(t, gitLabSessionFixture(t, "C-0057", 8.0))

	require.Len(t, report.Vulnerabilities, 1)
	assert.Equal(t, privilegedLine, report.Vulnerabilities[0].Location.StartLine,
		"the privileged field must resolve to line %d", privilegedLine)
}

// TestGitLabSASTPrintConfigurationScan_ScanTimeFormat guards the schema's timestamp pattern, which rejects timezone offsets and fractional seconds
func TestGitLabSASTPrintConfigurationScan_ScanTimeFormat(t *testing.T) {
	session := gitLabSessionFixture(t, "C-0057", 8.0)
	preset := time.Date(2024, 3, 14, 9, 15, 26, 0, time.UTC)
	session.Report.ReportGenerationTime = preset

	report := gitLabReportFor(t, session)

	assert.Equal(t, "2024-03-14T09:15:26", report.Scan.StartTime,
		"start_time must use the report generation time in the schema's format")
	_, err := time.Parse(gitLabTimeFormat, report.Scan.EndTime)
	assert.NoError(t, err, "end_time must match the schema's timestamp format")
}

// TestGitLabSASTPrintConfigurationScan_MissingControl covers a failed control absent from the summary: skip it rather than panic
func TestGitLabSASTPrintConfigurationScan_MissingControl(t *testing.T) {
	resourceID := "apps/v1/Deployment/default/my-deployment"

	result := resourcesresults.Result{
		ResourceID: resourceID,
		AssociatedControls: []resourcesresults.ResourceAssociatedControl{
			{
				ControlID: "C-MISSING",
				Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
			},
		},
	}
	require.True(t, result.GetStatus(nil).IsFailed())

	session := cautils.NewOPASessionObjMock()
	session.ResourcesResult[resourceID] = result
	session.ResourceSource = map[string]reporthandling.Source{
		resourceID: {RelativePath: "deploy.yaml"},
	}
	session.Report = &reporthandlingv2.PostureReport{
		SummaryDetails: reportsummary.SummaryDetails{
			Controls: reportsummary.ControlSummaries{},
		},
	}

	report := gitLabReportFor(t, session)
	assert.Empty(t, report.Vulnerabilities)
}

// TestGitLabSASTPrintConfigurationScan_SkipsUnanchorablePaths covers resource paths GitLab cannot anchor to a repository file: filepath.Rel yields "../" paths for files outside the repo root, and Helm/Kustomize sources keep an absolute path when it fails
func TestGitLabSASTPrintConfigurationScan_SkipsUnanchorablePaths(t *testing.T) {
	const controlID = "C-0057"
	resourceID := "apps/v1/Deployment/default/demo"

	tests := []struct {
		name    string
		relPath string
	}{
		{name: "empty path", relPath: ""},
		{name: "path escaping the repository root", relPath: "../outside/deploy.yaml"},
		{name: "absolute path", relPath: "/etc/manifests/deploy.yaml"},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			session := cautils.NewOPASessionObjMock()
			session.Metadata = &reporthandlingv2.Metadata{
				ScanMetadata: reporthandlingv2.ScanMetadata{
					ScanningTarget: reporthandlingv2.Directory,
				},
				ContextMetadata: reporthandlingv2.ContextMetadata{
					DirectoryContextMetadata: &reporthandlingv2.DirectoryContextMetadata{
						BasePath: t.TempDir(),
					},
				},
			}
			session.ResourcesResult[resourceID] = resourcesresults.Result{
				ResourceID: resourceID,
				AssociatedControls: []resourcesresults.ResourceAssociatedControl{
					{
						ControlID: controlID,
						Status:    apis.StatusInfo{InnerStatus: apis.StatusFailed},
					},
				},
			}
			session.ResourceSource = map[string]reporthandling.Source{
				resourceID: {RelativePath: tt.relPath},
			}
			session.Report = &reporthandlingv2.PostureReport{
				SummaryDetails: reportsummary.SummaryDetails{
					Controls: reportsummary.ControlSummaries{
						controlID: reportsummary.ControlSummary{
							ControlID:   controlID,
							Name:        "Privileged container",
							Description: "Do not run privileged containers",
							ScoreFactor: 8.0,
						},
					},
				},
			}

			// the base path is non-empty, so only the path check can skip this finding
			require.NotEmpty(t, getBasePathFromMetadata(session))

			report := gitLabReportFor(t, session)
			assert.Empty(t, report.Vulnerabilities, "a finding GitLab cannot anchor to a repository file must not be emitted")
		})
	}
}

func TestIsRepositoryRelative(t *testing.T) {
	tests := []struct {
		path string
		want bool
	}{
		{path: "deploy.yaml", want: true},
		{path: "manifests/deploy.yaml", want: true},
		{path: "./manifests/deploy.yaml", want: true},
		{path: "manifests/../deploy.yaml", want: true},
		{path: "", want: false},
		{path: "..", want: false},
		{path: "../deploy.yaml", want: false},
		{path: "../../outside/deploy.yaml", want: false},
		{path: "manifests/../../deploy.yaml", want: false},
		{path: "/etc/manifests/deploy.yaml", want: false},
	}

	for _, tt := range tests {
		t.Run(tt.path, func(t *testing.T) {
			assert.Equal(t, tt.want, isRepositoryRelative(tt.path))
		})
	}
}

// TestGitLabSASTSeverityIsValid guards the score-factor mapping onto GitLab's severity enum: an unlisted value makes GitLab reject the whole report
func TestGitLabSASTSeverityIsValid(t *testing.T) {
	gitLabSeverities := []string{"Info", "Unknown", "Low", "Medium", "High", "Critical"}

	tests := []struct {
		scoreFactor float32
		want        string
	}{
		{scoreFactor: 9.5, want: "Critical"},
		{scoreFactor: 8.0, want: "High"},
		{scoreFactor: 5.0, want: "Medium"},
		{scoreFactor: 2.0, want: "Low"},
		{scoreFactor: 0, want: "Unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.want, func(t *testing.T) {
			report := gitLabReportFor(t, gitLabSessionFixture(t, "C-0057", tt.scoreFactor))
			require.Len(t, report.Vulnerabilities, 1)

			assert.Equal(t, tt.want, report.Vulnerabilities[0].Severity)
			assert.Contains(t, gitLabSeverities, report.Vulnerabilities[0].Severity)
		})
	}
}

func TestGitLabVulnerabilityID(t *testing.T) {
	first := gitLabVulnerabilityID("C-0057", "apps/v1/Deployment/default/demo", "deploy.yaml")

	assert.Equal(t, first, gitLabVulnerabilityID("C-0057", "apps/v1/Deployment/default/demo", "deploy.yaml"),
		"the same finding must keep a stable id so GitLab can track it across scans")
	assert.NotEqual(t, first, gitLabVulnerabilityID("C-0058", "apps/v1/Deployment/default/demo", "deploy.yaml"),
		"a different control must produce a different id")
	assert.NotEqual(t, first, gitLabVulnerabilityID("C-0057", "apps/v1/Deployment/default/other", "deploy.yaml"),
		"a different resource must produce a different id")
}

// TestToGitLabVulnerability_RedactsSecretFixPathValueUnlessShowSecrets is a
// regression test: GitLab SAST reports are committed as CI pipeline
// artifacts, so a Secret's plaintext fix-path value must be redacted in the
// Solution field by default, matching the pretty-printer and resource
// table, and only revealed when the caller explicitly opts in via
// --show-secrets.
func TestToGitLabVulnerability_RedactsSecretFixPathValueUnlessShowSecrets(t *testing.T) {
	control := &reportsummary.ControlSummary{
		ControlID:   "C-0012",
		Name:        "Credentials in env var",
		ScoreFactor: 8.0,
	}
	resource := &mockResource{kind: "Secret", obj: map[string]any{}}
	ac := &resourcesresults.ResourceAssociatedControl{
		ControlID: "C-0012",
		ResourceAssociatedRules: []resourcesresults.ResourceAssociatedRule{
			{Paths: []armotypes.PosturePaths{
				{FixPath: armotypes.FixPath{Path: "data.password", Value: "s3cr3t-plaintext-password"}},
			}},
		},
	}
	location := locationresolver.Location{Line: 1, Column: 1}

	redacted := toGitLabVulnerability(control, ac, resource, "v1/Secret/default/demo", "secret.yaml", location, false)
	assert.NotContains(t, redacted.Solution, "s3cr3t-plaintext-password")
	assert.Contains(t, redacted.Solution, "[redacted]")

	revealed := toGitLabVulnerability(control, ac, resource, "v1/Secret/default/demo", "secret.yaml", location, true)
	assert.Contains(t, revealed.Solution, "s3cr3t-plaintext-password")
}

func TestGitLabImageVulnerabilityID(t *testing.T) {
	const (
		image   = "docker.io/library/nginx:1.25"
		pkg     = "zlib1g"
		version = "1.2.13"
		cveID   = "CVE-2023-45853"
	)

	first := gitLabImageVulnerabilityID(image, pkg, version, cveID, "linux/amd64")

	assert.Equal(t, first, gitLabImageVulnerabilityID(image, pkg, version, cveID, "linux/amd64"),
		"the same finding must keep a stable id so GitLab can track it across scans")
	assert.NotEqual(t, first, gitLabImageVulnerabilityID(image, pkg, version, cveID, "linux/arm64"),
		"a different platform must produce a different id")
	assert.NotEqual(t, first, gitLabImageVulnerabilityID(image, pkg, version, cveID, ""),
		"a platform-specific scan must not collide with an unspecified one")
	assert.NotEqual(t, first, gitLabImageVulnerabilityID(image, "openssl", version, cveID, "linux/amd64"),
		"a different package must produce a different id")
	assert.NotEqual(t, first, gitLabImageVulnerabilityID(image, pkg, "1.3.0", cveID, "linux/amd64"),
		"a different version must produce a different id")
	assert.NotEqual(t, first, gitLabImageVulnerabilityID(image, pkg, version, "CVE-2024-0001", "linux/amd64"),
		"a different CVE must produce a different id")
}

// TestGitLabImageVulnerabilityID_UnspecifiedPlatformIsUnchanged pins the migration guarantee.
// Adding the platform to the id would otherwise renumber every existing finding and drop the
// dismissals GitLab has recorded against them. Appending it only when a platform was requested
// keeps ids identical for everyone who does not pass --platform.
func TestGitLabImageVulnerabilityID_UnspecifiedPlatformIsUnchanged(t *testing.T) {
	sum := sha256.Sum256([]byte("docker.io/library/nginx:1.25/zlib1g/1.2.13/CVE-2023-45853"))

	assert.Equal(t, fmt.Sprintf("%x", sum),
		gitLabImageVulnerabilityID("docker.io/library/nginx:1.25", "zlib1g", "1.2.13", "CVE-2023-45853", ""))
}

// Images, packages and versions can all contain the "/" that joins the parts of an id.
func TestGitLabImageVulnerabilityID_SlashInAPartDoesNotCollide(t *testing.T) {
	type finding struct{ image, pkg, version string }

	for name, pair := range map[string][2]finding{
		"image and package":       {{"example.com/a", "b/c", "1.0"}, {"example.com/a/b", "c", "1.0"}},
		"package and version":     {{"example.com/a", "b/c", "1.0"}, {"example.com/a", "b", "c/1.0"}},
		"package already escaped": {{"example.com/a", "b/c", "1.0"}, {"example.com/a", "b%2Fc", "1.0"}},
		"version already escaped": {{"example.com/a", "b", "c/1.0"}, {"example.com/a", "b", "c%2F1.0"}},
	} {
		t.Run(name, func(t *testing.T) {
			for _, platform := range []string{"", "linux/amd64"} {
				first := gitLabImageVulnerabilityID(pair[0].image, pair[0].pkg, pair[0].version, "CVE-2026-0001", platform)
				second := gitLabImageVulnerabilityID(pair[1].image, pair[1].pkg, pair[1].version, "CVE-2026-0001", platform)
				assert.NotEqual(t, first, second, "platform %q", platform)
			}
		})
	}
}

// TestGitLabImageVulnerability_PlatformIsPartOfIdentity checks the mapper passes the platform
// through to the id. It reports the platform in the description, so without this the same CVE
// on the same package and version across two platform scans of a multi-arch image produced one
// id, and dismissing it on one platform dismissed it on the other.
func TestGitLabImageVulnerability_PlatformIsPartOfIdentity(t *testing.T) {
	cve := imageprinter.CVE{
		ID:       "CVE-2023-45853",
		Package:  "zlib1g",
		Version:  "1.2.13",
		Severity: "High",
	}
	const image = "docker.io/library/nginx:1.25"

	amd64 := toGitLabImageVulnerability(image, "linux/amd64", cve)
	arm64 := toGitLabImageVulnerability(image, "linux/arm64", cve)

	assert.NotEqual(t, amd64.ID, arm64.ID,
		"two platform scans of the same image must not share a finding id")
	assert.Contains(t, amd64.Description, "linux/amd64")
	assert.Contains(t, arm64.Description, "linux/arm64")
}

// TestGitLabImageScan_PlatformVariantsGetDistinctIDs covers the case #3345 introduced when it
// scanned every observed platform for a workload that can run across a heterogeneous cluster.
// Both variants land in one report, so identifying them without the platform put two entries
// with the same id in a single document.
func TestGitLabImageScan_PlatformVariantsGetDistinctIDs(t *testing.T) {
	variant := func(platform string) cautils.ImageScanData {
		return cautils.ImageScanData{
			Image:    "nginx:1.25",
			Platform: platform,
			Matches: match.NewMatches(match.Match{
				Package: grypepkg.Package{ID: "pkg-1", Name: "openssl", Version: "3.0.0"},
				Vulnerability: vulnerability.Vulnerability{
					Metadata: &vulnerability.Metadata{ID: "CVE-2026-0001", Severity: "High"},
				},
			}),
		}
	}

	report := gitLabImageReportFor(t, []cautils.ImageScanData{variant("linux/amd64"), variant("linux/arm64")})
	require.Len(t, report.Vulnerabilities, 2)

	assert.NotEqual(t, report.Vulnerabilities[0].ID, report.Vulnerabilities[1].ID,
		"two platform variants of one image must not share an id within a single report")
}

func TestGitLabSASTImageScan_SuppressesVEXNotAffectedAndFixed(t *testing.T) {
	mkMatch := func(id, sev, pkg string) match.Match {
		return match.Match{
			Package: grypepkg.Package{ID: grypepkg.ID(pkg + "-1"), Name: pkg, Version: "1.0.0"},
			Vulnerability: vulnerability.Vulnerability{
				Metadata: &vulnerability.Metadata{ID: id, Severity: sev},
			},
		}
	}

	report := gitLabImageReportFor(t, []cautils.ImageScanData{{
		Image:    "nginx:1.25",
		Platform: "linux/amd64",
		Matches: match.NewMatches(
			mkMatch("CVE-2026-0001", "Critical", "openssl"),
			mkMatch("CVE-2026-0002", "High", "zlib1g"),
			mkMatch("CVE-2026-0003", "Medium", "curl"),
			mkMatch("CVE-2026-0004", "Low", "bash"),
		),
		VexStatuses: map[string]cautils.VexStatus{
			"CVE-2026-0001": {Status: "not_affected", Justification: "component_not_present"},
			"CVE-2026-0002": {Status: "fixed"},
			"CVE-2026-0003": {Status: "under_investigation"},
		},
	}})

	require.Len(t, report.Vulnerabilities, 2)
	assert.ElementsMatch(t, []string{
		"CVE-2026-0003 in curl 1.0.0",
		"CVE-2026-0004 in bash 1.0.0",
	}, []string{
		report.Vulnerabilities[0].Name,
		report.Vulnerabilities[1].Name,
	})
}

// gitLabImageReportFor runs the printer against image scan data and returns the decoded report
func gitLabImageReportFor(t *testing.T, imageScanData []cautils.ImageScanData) gitLabSASTReport {
	t.Helper()

	tmp, err := os.CreateTemp("", "gitlab-dependency-scan-*.json")
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, tmp.Close())
		assert.NoError(t, os.Remove(tmp.Name()))
	})

	gp := NewGitLabSASTPrinter(false)
	gp.writer = tmp
	require.NoError(t, gp.printImageScan(imageScanData))

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	var report gitLabSASTReport
	require.NoError(t, json.Unmarshal(raw, &report))
	return report
}

// Grype reports a package found at two locations of an image as two matches. They
// share an id, so the report must hold one finding, carrying the higher severity
// and every fix version whichever match comes first.
func TestGitLabImageScan_MergesPackageFoundAtSeveralLocations(t *testing.T) {
	at := func(pkgID, version, severity string, fixVersions ...string) match.Match {
		return match.Match{
			Package: grypepkg.Package{ID: grypepkg.ID(pkgID), Name: "stdlib", Version: version},
			Vulnerability: vulnerability.Vulnerability{
				Reference: vulnerability.Reference{ID: "CVE-2026-0001", Namespace: "namespace-" + pkgID},
				Metadata:  &vulnerability.Metadata{ID: "CVE-2026-0001", Severity: severity},
				Fix:       vulnerability.Fix{Versions: fixVersions, State: vulnerability.FixStateFixed},
			},
		}
	}
	const app, helper = "app-binary", "helper-binary"

	for name, matches := range map[string]match.Matches{
		"high first":         match.NewMatches(at(app, "go1.22.0", "High", "1.22.5"), at(helper, "go1.22.0", "Low", "1.22.5", "1.23.1")),
		"low first":          match.NewMatches(at(app, "go1.22.0", "Low", "1.22.5"), at(helper, "go1.22.0", "High", "1.22.5", "1.23.1")),
		"padded high first":  match.NewMatches(at(app, "go1.22.0", " High ", "1.22.5"), at(helper, "go1.22.0", "Low", "1.22.5", "1.23.1")),
		"padded high second": match.NewMatches(at(app, "go1.22.0", "Low", "1.22.5"), at(helper, "go1.22.0", " High ", "1.22.5", "1.23.1")),
	} {
		t.Run(name, func(t *testing.T) {
			require.Equal(t, 2, matches.Count())
			report := gitLabImageReportFor(t, []cautils.ImageScanData{{Image: "app:1.0", Matches: matches}})
			require.Len(t, report.Vulnerabilities, 1)
			assert.Equal(t, "High", report.Vulnerabilities[0].Severity)
			assert.Contains(t, report.Vulnerabilities[0].Description, "(severity: High)")
			assert.Contains(t, report.Vulnerabilities[0].Description, "Fix available in version(s): 1.22.5, 1.23.1.")
		})
	}

	t.Run("all fix versions first", func(t *testing.T) {
		matches := match.NewMatches(at(app, "go1.22.0", "High", "1.22.4", "1.22.5"), at(helper, "go1.22.0", "High", "1.22.5"))
		report := gitLabImageReportFor(t, []cautils.ImageScanData{{Image: "app:1.0", Matches: matches}})
		require.Len(t, report.Vulnerabilities, 1)
		assert.Contains(t, report.Vulnerabilities[0].Description, "Fix available in version(s): 1.22.4, 1.22.5.")
	})

	for _, severities := range [][2]string{{"Unknown", "Negligible"}, {"Negligible", "Unknown"}, {" Unknown ", "Negligible"}, {"Negligible", " Unknown "}} {
		t.Run(severities[0]+" then "+severities[1], func(t *testing.T) {
			matches := match.NewMatches(at(app, "go1.22.0", severities[0], "1.22.4"), at(helper, "go1.22.0", severities[1], "1.22.5"))
			report := gitLabImageReportFor(t, []cautils.ImageScanData{{Image: "app:1.0", Matches: matches}})
			require.Len(t, report.Vulnerabilities, 1)
			assert.Equal(t, "Info", report.Vulnerabilities[0].Severity)
		})
	}

	for name, withSignals := range map[string]string{"KEV and EPSS on the first": app, "KEV and EPSS on the second": helper} {
		t.Run(name, func(t *testing.T) {
			first, second := at(app, "go1.22.0", "High", "1.22.5"), at(helper, "go1.22.0", "High", "1.22.5")
			signals := first.Vulnerability.Metadata
			if withSignals == helper {
				signals = second.Vulnerability.Metadata
			}
			signals.KnownExploited = []vulnerability.KnownExploited{{CVE: "CVE-2026-0001"}}
			signals.EPSS = []vulnerability.EPSS{{CVE: "CVE-2026-0001", EPSS: 0.639, Percentile: 0.99}}
			report := gitLabImageReportFor(t, []cautils.ImageScanData{{Image: "app:1.0", Matches: match.NewMatches(first, second)}})
			require.Len(t, report.Vulnerabilities, 1)
			details := report.Vulnerabilities[0].Details
			assert.Equal(t, true, details["kev"].Value)
			assert.Equal(t, "63.9% (99th)", details["epss"].Value)
		})
	}

	t.Run("different versions stay apart", func(t *testing.T) {
		matches := match.NewMatches(at(app, "go1.22.0", "High"), at(helper, "go1.21.0", "High"))
		report := gitLabImageReportFor(t, []cautils.ImageScanData{{Image: "app:1.0", Matches: matches}})
		assert.Len(t, report.Vulnerabilities, 2)
	})
}

// Image references and Go package names contain "/", the separator of the id's
// parts. Findings that differ only in where it falls must not be merged or share an id.
func TestGitLabImageScan_KeepsFindingsWithSlashesInTheirNamesApart(t *testing.T) {
	scan := func(image, pkg, severity, fixVersion string) cautils.ImageScanData {
		return cautils.ImageScanData{Image: image, Matches: match.NewMatches(match.Match{
			Package: grypepkg.Package{ID: grypepkg.ID(pkg), Name: pkg, Version: "v1.0.0"},
			Vulnerability: vulnerability.Vulnerability{
				Reference: vulnerability.Reference{ID: "CVE-2026-0001", Namespace: "namespace"},
				Metadata:  &vulnerability.Metadata{ID: "CVE-2026-0001", Severity: severity},
				Fix:       vulnerability.Fix{Versions: []string{fixVersion}, State: vulnerability.FixStateFixed},
			},
		})}
	}
	first := scan("example.com/a", "b/c", "High", "v1.1.0")
	second := scan("example.com/a/b", "c", "Low", "v1.2.0")

	for name, data := range map[string][]cautils.ImageScanData{
		"first image first":  {first, second},
		"second image first": {second, first},
	} {
		t.Run(name, func(t *testing.T) {
			report := gitLabImageReportFor(t, data)
			require.Len(t, report.Vulnerabilities, 2)
			byImage := map[string]gitLabVulnerability{}
			for _, v := range report.Vulnerabilities {
				byImage[v.Location.File] = v
			}
			a, b := byImage["example.com/a"], byImage["example.com/a/b"]
			assert.NotEqual(t, a.ID, b.ID, "different findings must not share a published id")

			assert.Equal(t, "b/c", a.Location.Dependency.Package.Name)
			assert.Equal(t, "High", a.Severity)
			assert.Contains(t, a.Description, "Fix available in version(s): v1.1.0.")
			assert.Equal(t, "c", b.Location.Dependency.Package.Name)
			assert.Equal(t, "Low", b.Severity)
			assert.Contains(t, b.Description, "Fix available in version(s): v1.2.0.")
		})
	}
}

// TestGitLabImageScan_LocationHasFile guards against #2782's schema violation: the
// dependency_scanning schema requires location.file, but a container image has no
// source file path — the image reference itself is used instead.
func TestGitLabImageScan_LocationHasFile(t *testing.T) {
	imageScanData := []cautils.ImageScanData{
		{
			Image:    "nginx:1.25",
			Platform: "linux/arm64",
			Matches: match.NewMatches(match.Match{
				Package: grypepkg.Package{ID: "pkg-1", Name: "openssl", Version: "3.0.0"},
				Vulnerability: vulnerability.Vulnerability{
					Metadata: &vulnerability.Metadata{ID: "CVE-2026-0001", Severity: "High"},
					Fix:      vulnerability.Fix{Versions: []string{"3.0.1"}, State: "Fixed"},
				},
			}),
		},
	}

	report := gitLabImageReportFor(t, imageScanData)
	require.Len(t, report.Vulnerabilities, 1)

	assert.Equal(t, "dependency_scanning", report.Scan.Type)
	assert.NotEmpty(t, report.Vulnerabilities[0].Location.File,
		"location.file is required by the dependency_scanning schema")
	assert.Equal(t, "nginx:1.25", report.Vulnerabilities[0].Location.File)
	assert.Contains(t, report.Vulnerabilities[0].Description, "Scanned platform: linux/arm64.")

	withoutPlatform := imageScanData
	withoutPlatform[0].Platform = ""
	legacyReport := gitLabImageReportFor(t, withoutPlatform)
	require.Len(t, legacyReport.Vulnerabilities, 1)
	assert.NotEqual(t, legacyReport.Vulnerabilities[0].ID, report.Vulnerabilities[0].ID,
		"a platform-specific finding must not share an id with an unspecified one")
}

// A match without a CVE carries the GitHub or distro advisory ID instead. GitLab
// shows the identifier type and links its URL, so those must not be typed "cve"
// and linked to an NVD page that doesn't exist.
func TestGitLabImageScan_IdentifierFollowsAdvisoryType(t *testing.T) {
	withID := func(id string) match.Match {
		return match.Match{
			Package: grypepkg.Package{ID: grypepkg.ID("pkg-" + id), Name: "lib-" + id, Version: "1.0.0"},
			Vulnerability: vulnerability.Vulnerability{
				Metadata: &vulnerability.Metadata{ID: id, Severity: "High"},
			},
		}
	}
	imageScanData := []cautils.ImageScanData{{
		Image:   "nginx:1.25",
		Matches: match.NewMatches(withID("CVE-2026-0001"), withID("GHSA-abcd-efgh-ijkl"), withID("ALAS-2026-1234")),
	}}

	report := gitLabImageReportFor(t, imageScanData)
	require.Len(t, report.Vulnerabilities, 3)
	got := map[string]gitLabIdentifier{}
	for _, v := range report.Vulnerabilities {
		require.Len(t, v.Identifiers, 1)
		got[v.Identifiers[0].Value] = v.Identifiers[0]
	}

	assert.Equal(t, gitLabIdentifier{Type: "cve", Name: "CVE-2026-0001", Value: "CVE-2026-0001",
		URL: "https://nvd.nist.gov/vuln/detail/CVE-2026-0001"}, got["CVE-2026-0001"])
	assert.Equal(t, gitLabIdentifier{Type: "ghsa", Name: "GHSA-abcd-efgh-ijkl", Value: "GHSA-abcd-efgh-ijkl",
		URL: "https://github.com/advisories/GHSA-abcd-efgh-ijkl"}, got["GHSA-abcd-efgh-ijkl"])
	assert.Equal(t, gitLabIdentifier{Type: "alas", Name: "ALAS-2026-1234", Value: "ALAS-2026-1234"}, got["ALAS-2026-1234"])
}

// TestGitLabImageScan_VersionKeyAlwaysPresent guards against #2782's schema violation:
// location.dependency.version is required, but omitempty silently drops it when a
// package has no version string. Emitting "version": "" is valid; omitting the key isn't.
func TestGitLabImageScan_VersionKeyAlwaysPresent(t *testing.T) {
	imageScanData := []cautils.ImageScanData{
		{
			Image: "test-image:latest",
			Matches: match.NewMatches(match.Match{
				// Package with no version, as Grype can return
				Package: grypepkg.Package{ID: "pkg-2", Name: "some-lib", Version: ""},
				Vulnerability: vulnerability.Vulnerability{
					Metadata: &vulnerability.Metadata{ID: "CVE-2026-0002", Severity: "Medium"},
				},
			}),
		},
	}

	tmp, err := os.CreateTemp("", "gitlab-dependency-scan-*.json")
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, tmp.Close())
		assert.NoError(t, os.Remove(tmp.Name()))
	})

	gp := NewGitLabSASTPrinter(false)
	gp.writer = tmp
	require.NoError(t, gp.printImageScan(imageScanData))

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	// Assert on the raw JSON, not the decoded struct: unmarshalling would hide
	// whether the "version" key was actually present versus absent.
	var rawReport map[string]interface{}
	require.NoError(t, json.Unmarshal(raw, &rawReport))
	vulns := rawReport["vulnerabilities"].([]interface{})
	require.Len(t, vulns, 1)
	location := vulns[0].(map[string]interface{})["location"].(map[string]interface{})
	dependency := location["dependency"].(map[string]interface{})

	_, versionKeyPresent := dependency["version"]
	assert.True(t, versionKeyPresent, `"version" key must be present even when empty; the schema requires it`)
	assert.Equal(t, "", dependency["version"])
}

// TestGitLabImageScan_SeverityMapping guards against #2782's schema violation: GitLab's
// severity enum is Info/Unknown/Low/Medium/High/Critical. Grype's Negligible severity
// is not in that list — passed through unmapped, one Negligible CVE invalidates the
// entire report.
func TestGitLabImageScan_SeverityMapping(t *testing.T) {
	gitLabSeverities := []string{"Info", "Unknown", "Low", "Medium", "High", "Critical"}

	tests := []struct {
		grypeSeverity string
		want          string
	}{
		{grypeSeverity: "Critical", want: "Critical"},
		{grypeSeverity: "High", want: "High"},
		{grypeSeverity: "Medium", want: "Medium"},
		{grypeSeverity: "Low", want: "Low"},
		{grypeSeverity: "Negligible", want: "Info"},
		{grypeSeverity: "Unknown", want: "Unknown"},
		{grypeSeverity: "", want: "Unknown"},
	}

	for _, tt := range tests {
		t.Run(tt.grypeSeverity, func(t *testing.T) {
			imageScanData := []cautils.ImageScanData{
				{
					Image: "test-image:latest",
					Matches: match.NewMatches(match.Match{
						Package: grypepkg.Package{ID: "pkg-1", Name: "openssl", Version: "3.0.0"},
						Vulnerability: vulnerability.Vulnerability{
							Metadata: &vulnerability.Metadata{ID: "CVE-2026-0003", Severity: tt.grypeSeverity},
						},
					}),
				},
			}

			report := gitLabImageReportFor(t, imageScanData)
			require.Len(t, report.Vulnerabilities, 1)

			assert.Equal(t, tt.want, report.Vulnerabilities[0].Severity)
			assert.Contains(t, gitLabSeverities, report.Vulnerabilities[0].Severity,
				"severity must be one of GitLab's allowed values or the whole report is rejected")
		})
	}
}

// TestGitLabImageScan_NoData covers the case where ActionPrint is reached with no
// image scan data at all: it must error rather than write an empty/invalid file.
func TestGitLabImageScan_NoData(t *testing.T) {
	tmp, err := os.CreateTemp("", "gitlab-dependency-scan-*.json")
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, tmp.Close())
		assert.NoError(t, os.Remove(tmp.Name()))
	})

	gp := NewGitLabSASTPrinter(false)
	gp.writer = tmp

	gp.ActionPrint(context.Background(), nil, nil)
	// ActionPrint logs and returns on empty data rather than panicking; a
	// zero-byte file confirms nothing was (incorrectly) written.
	info, err := os.Stat(tmp.Name())
	require.NoError(t, err)
	assert.Zero(t, info.Size())
}

// TestGitLabSASTPrintConfigurationScan_SolutionFieldPopulated verifies that the Solution field
// is populated with fix paths when the resource is present in AllResources
func TestGitLabSASTPrintConfigurationScan_SolutionFieldPopulated(t *testing.T) {
	report := gitLabReportFor(t, gitLabSessionFixture(t, "C-0057", 8.0))

	require.Len(t, report.Vulnerabilities, 1)
	vuln := report.Vulnerabilities[0]
	// the fixture has a FixPath for spec.template.spec.containers[0].securityContext.privileged=false
	assert.NotEmpty(t, vuln.Solution, "Solution field must be populated when fix paths exist")
	assert.Contains(t, vuln.Solution, "spec.template.spec.containers[0].securityContext.privileged")
}

func TestGitLabSASTActionPrintNilReport(t *testing.T) {
	tmp, err := os.CreateTemp("", "gitlab-sast-nil-*.json")
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = tmp.Close()
		_ = os.Remove(tmp.Name())
	})

	gp := NewGitLabSASTPrinter(false)
	gp.writer = tmp

	session := &cautils.OPASessionObj{Report: nil}
	assert.NotPanics(t, func() {
		err := gp.ActionPrint(context.Background(), session, nil)
		assert.Error(t, err)
		assert.Equal(t, "failed to write results in GitLab SAST format: no data provided", err.Error())
	})
}

// TestGitLabSASTPrintConfigurationScan_NilResourceDoesNotPanic verifies that a resourceID
// present in ResourcesResult but absent from AllResources degrades gracefully.
// The vulnerability must still be emitted and the solution key must be absent
// from the serialized JSON entirely (omitempty), not just an empty string.
func TestGitLabSASTPrintConfigurationScan_NilResourceDoesNotPanic(t *testing.T) {
	const controlID = "C-0057"
	session := gitLabSessionFixture(t, controlID, 8.0)

	// remove the resource from AllResources to simulate the missing-key scenario
	for k := range session.AllResources {
		delete(session.AllResources, k)
	}

	tmp, err := os.CreateTemp("", "gitlab-sast-nil-*.json")
	require.NoError(t, err)
	t.Cleanup(func() {
		assert.NoError(t, tmp.Close())
		assert.NoError(t, os.Remove(tmp.Name()))
	})

	gp := NewGitLabSASTPrinter(false)
	gp.writer = tmp
	require.NotPanics(t, func() {
		_ = gp.printConfigurationScan(context.Background(), session)
	})

	raw, err := os.ReadFile(tmp.Name())
	require.NoError(t, err)

	var report gitLabSASTReport
	require.NoError(t, json.Unmarshal(raw, &report))
	require.Len(t, report.Vulnerabilities, 1)

	// solution key must be absent from JSON entirely when resource is missing
	assert.NotContains(t, string(raw), `"solution"`,
		"solution key must be omitted from JSON when resource is absent from AllResources")
}

func TestGitLabImageScan_ExploitDetails(t *testing.T) {
	exploited := match.Match{
		Package: grypepkg.Package{ID: "pkg-1", Name: "openssl", Version: "3.0.0"},
		Vulnerability: vulnerability.Vulnerability{
			Metadata: &vulnerability.Metadata{
				ID:             "CVE-2026-0001",
				Severity:       "Critical",
				KnownExploited: []vulnerability.KnownExploited{{CVE: "CVE-2026-0001"}},
				EPSS:           []vulnerability.EPSS{{CVE: "CVE-2026-0001", EPSS: 0.639, Percentile: 0.99}},
			},
		},
	}
	notExploited := match.Match{
		Package: grypepkg.Package{ID: "pkg-2", Name: "zlib", Version: "1.3"},
		Vulnerability: vulnerability.Vulnerability{
			Metadata: &vulnerability.Metadata{ID: "CVE-2026-0002", Severity: "Low"},
		},
	}
	withoutMetadata := match.Match{
		Package:       grypepkg.Package{ID: "pkg-3", Name: "musl", Version: "1.2"},
		Vulnerability: vulnerability.Vulnerability{Reference: vulnerability.Reference{ID: "GHSA-aaaa-bbbb-cccc"}},
	}

	report := gitLabImageReportFor(t, []cautils.ImageScanData{{
		Image:   "nginx:1.25",
		Matches: match.NewMatches(exploited, notExploited, withoutMetadata),
	}})
	require.Len(t, report.Vulnerabilities, 3)

	byID := map[string]gitLabVulnerability{}
	for _, v := range report.Vulnerabilities {
		byID[v.Identifiers[0].Value] = v
	}

	assert.Equal(t, map[string]gitLabDetail{
		"kev":  {Name: "Known exploited (CISA KEV)", Type: "value", Value: true},
		"epss": {Name: "EPSS exploit probability", Type: "text", Value: "63.9% (99th)"},
	}, byID["CVE-2026-0001"].Details)
	assert.Equal(t, map[string]gitLabDetail{
		"kev": {Name: "Known exploited (CISA KEV)", Type: "value", Value: false},
	}, byID["CVE-2026-0002"].Details)
	assert.Nil(t, byID["GHSA-aaaa-bbbb-cccc"].Details, "unknown KEV status must not be reported as false")
}

func TestGitLabSASTActionPrint_NilWriterReturnsError(t *testing.T) {
	ctx := context.Background()
	gp := NewGitLabSASTPrinter(false)
	require.Nil(t, gp.writer)

	// Posture scan data with nil writer returns descriptive error and does not panic
	session := gitLabSessionFixture(t, "C-0057", 8.0)
	err := gp.ActionPrint(ctx, session, nil)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "output writer is nil")

	// Image scan data with nil writer returns descriptive error and does not panic
	imageData := []cautils.ImageScanData{{Image: "alpine:latest"}}
	err = gp.ActionPrint(ctx, nil, imageData)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "output writer is nil")
}

func TestGitLabSAST_NilReceiverSafety(t *testing.T) {
	var gp *GitLabSASTPrinter

	assert.NotPanics(t, func() {
		err := gp.ActionPrint(context.Background(), nil, nil)
		assert.Error(t, err)
	})

	assert.NotPanics(t, func() {
		err := gp.CloseWriter()
		assert.NoError(t, err)
	})

	assert.NotPanics(t, func() {
		err := gp.SetWriter(context.Background(), "")
		assert.Error(t, err)
	})

	assert.NotPanics(t, func() {
		gp.Score(100)
		gp.PrintNextSteps()
	})
}

func TestGitLabAdvisoryIdentifier(t *testing.T) {
	tests := []struct {
		name     string
		input    string
		wantType string
		wantName string
		wantURL  string
	}{
		{
			name:     "clean CVE ID",
			input:    "CVE-2024-1234",
			wantType: "cve",
			wantName: "CVE-2024-1234",
			wantURL:  "https://nvd.nist.gov/vuln/detail/CVE-2024-1234",
		},
		{
			name:     "whitespace-padded CVE ID",
			input:    "  CVE-2024-1234  ",
			wantType: "cve",
			wantName: "CVE-2024-1234",
			wantURL:  "https://nvd.nist.gov/vuln/detail/CVE-2024-1234",
		},
		{
			name:     "whitespace-padded GHSA ID",
			input:    " GHSA-xxxx-yyyy-zzzz ",
			wantType: "ghsa",
			wantName: "GHSA-xxxx-yyyy-zzzz",
			wantURL:  "https://github.com/advisories/GHSA-xxxx-yyyy-zzzz",
		},
		{
			name:     "whitespace-padded distro advisory ID",
			input:    " ALAS2-2024-001 ",
			wantType: "alas2",
			wantName: "ALAS2-2024-001",
			wantURL:  "",
		},
		{
			name:     "whitespace-only ID",
			input:    "   ",
			wantType: "advisory",
			wantName: "unknown",
			wantURL:  "",
		},
		{
			name:     "empty ID",
			input:    "",
			wantType: "advisory",
			wantName: "unknown",
			wantURL:  "",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got := gitLabAdvisoryIdentifier(tt.input)
			assert.Equal(t, tt.wantType, got.Type)
			assert.Equal(t, tt.wantName, got.Name)
			assert.Equal(t, tt.wantName, got.Value)
			assert.Equal(t, tt.wantURL, got.URL)
		})
	}
}

func TestGitLabSASTActionPrint_PreservesExistingOutputOnError(t *testing.T) {
	const existing = `{"version":"15.0.0","sentinel":true}`
	ctx := context.Background()

	for _, tc := range []struct {
		name    string
		session *cautils.OPASessionObj
		images  []cautils.ImageScanData
	}{
		{
			name: "no data provided",
		},
		{
			name:    "combined scan rejected",
			session: gitLabSessionFixture(t, "C-0057", 8.0),
			images:  []cautils.ImageScanData{buildSeverityExceptionImageScanData()},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			outPath := filepath.Join(t.TempDir(), "gl-sast.json")
			require.NoError(t, os.WriteFile(outPath, []byte(existing), 0o600))

			gp := NewGitLabSASTPrinter(false)
			require.NoError(t, gp.SetWriter(ctx, outPath))
			err := gp.ActionPrint(ctx, tc.session, tc.images)
			require.Error(t, err)
			require.NoError(t, gp.CloseWriter())

			got, err := os.ReadFile(outPath)
			require.NoError(t, err)
			assert.Equal(t, existing, string(got), "error path must not truncate existing output file")
		})
	}
}

func TestToGitLabImageVulnerability_NormalizedSeverityInDescription(t *testing.T) {
	tests := []struct {
		name         string
		rawSeverity  string
		wantSeverity string
	}{
		{
			name:         "lowercase high",
			rawSeverity:  "high",
			wantSeverity: "High",
		},
		{
			name:         "empty severity maps to Unknown",
			rawSeverity:  "",
			wantSeverity: "Unknown",
		},
		{
			name:         "negligible maps to Info",
			rawSeverity:  "Negligible",
			wantSeverity: "Info",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vuln := toGitLabImageVulnerability("nginx:1.25", "linux/amd64", imageprinter.CVE{
				ID:       "CVE-2026-1001",
				Package:  "openssl",
				Version:  "3.0.0",
				Severity: tt.rawSeverity,
			})
			b, err := json.MarshalIndent(struct {
				Severity    string `json:"severity"`
				Description string `json:"description"`
			}{
				Severity:    vuln.Severity,
				Description: vuln.Description,
			}, "", "  ")
			require.NoError(t, err)
			t.Logf("generated JSON fields:\n%s", b)

			assert.Equal(t, tt.wantSeverity, vuln.Severity)
			assert.Equal(t,
				fmt.Sprintf("Package openssl version 3.0.0 is affected by CVE-2026-1001 (severity: %s). Scanned platform: linux/amd64. No fix is currently available.", tt.wantSeverity),
				vuln.Description,
			)
		})
	}
}
