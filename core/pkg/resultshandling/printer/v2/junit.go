package printer

import (
	"context"
	"encoding/xml"
	"fmt"
	"os"
	"slices"
	"sort"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/k8s-interface/workloadinterface"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/v2/prettyprinter/tableprinter/imageprinter"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/xmlsafe"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/reportsummary"
)

const (
	junitOutputFile = "report"
)

var _ printer.IPrinter = &JunitPrinter{}

type JunitPrinter struct {
	writer  *os.File
	verbose bool
}

// https://llg.cubic.org/docs/junit/

type JUnitXML struct {
	TestSuites JUnitTestSuites `xml:"testsuites"`
}

// JUnitTestSuites represents the test summary
type JUnitTestSuites struct {
	XMLName  xml.Name         `xml:"testsuites"`
	Suites   []JUnitTestSuite `xml:"testsuite"`           // list of controls
	Errors   int              `xml:"errors,attr"`         // total number of tests with error result from all testsuites
	Failures int              `xml:"failures,attr"`       // total number of failed tests from all testsuites
	Skipped  int              `xml:"skipped,attr"`        // total number of skipped tests from all testsuites
	Tests    int              `xml:"tests,attr"`          // total number of tests from all testsuites. Some software may expect to only see the number of successful tests from all testsuites though
	Time     string           `xml:"time,attr,omitempty"` // time in seconds to execute all test suites
	Name     string           `xml:"name,attr,omitempty"` // ? Add framework names ?
}

// JUnitTestSuite represents a single control
type JUnitTestSuite struct {
	XMLName    xml.Name        `xml:"testsuite"`
	Tests      int             `xml:"tests,attr"`               // total number of tests from this testsuite. Some software may expect to only see the number of successful tests though
	Name       string          `xml:"name,attr"`                // Full (class) name of the test for non-aggregated testsuite documents. Class name without the package for aggregated testsuites documents. Required
	Errors     int             `xml:"errors,attr"`              // The total number of tests in the suite that errors
	Failures   int             `xml:"failures,attr"`            // The total number of tests in the suite that failed
	Hostname   string          `xml:"hostname,attr,omitempty"`  // Host on which the tests were executed ? cluster name ?
	ID         int             `xml:"id,attr"`                  // Starts at 0 for the first testsuite and is incremented by 1 for each following testsuite
	Skipped    int             `xml:"skipped,attr"`             // The total number of skipped tests
	Time       string          `xml:"time,attr,omitempty"`      // Time taken (in seconds) to execute the tests in the suite
	Timestamp  string          `xml:"timestamp,attr,omitempty"` // when the test was executed in ISO 8601 format (2014-01-21T16:17:18)
	Properties []JUnitProperty `xml:"properties>property,omitempty"`
	TestCases  []JUnitTestCase `xml:"testcase"`
}

// JUnitTestCase represents a single resource
type JUnitTestCase struct {
	XMLName     xml.Name          `xml:"testcase"`
	Classname   string            `xml:"classname,attr"`      // Full class name for the class the test method is in. required
	Name        string            `xml:"name,attr"`           // Name of the test method, required
	Time        string            `xml:"time,attr,omitempty"` // Time taken (in seconds) to execute the test. optional
	SkipMessage *JUnitSkipMessage `xml:"skipped,omitempty"`
	Failure     *JUnitFailure     `xml:"failure,omitempty"`
	controlID   string            `xml:"-"`
}

// JUnitSkipMessage contains the reason why a testcase was skipped.
type JUnitSkipMessage struct {
	Message string `xml:"message,attr"`
}

// JUnitProperty represents a key/value pair used to define properties.
type JUnitProperty struct {
	Name  string `xml:"name,attr"`
	Value string `xml:"value,attr"`
}

// JUnitFailure contains data related to a failed test.
type JUnitFailure struct {
	Message  string `xml:"message,attr"`
	Type     string `xml:"type,attr"`
	Contents string `xml:",chardata"`
}

func NewJunitPrinter(verbose bool) *JunitPrinter {
	return &JunitPrinter{
		verbose: verbose,
	}
}

func (jp *JunitPrinter) SetWriter(ctx context.Context, outputFile string) error {
	if jp == nil {
		return fmt.Errorf("failed to set writer: printer is nil")
	}
	outputFile, explicitOutput := printer.ResolveOutputFile(printer.JunitResultFormat, outputFile, junitOutputFile)
	if explicitOutput {
		var err error
		jp.writer, err = printer.GetPrinterWriterNoFallback(outputFile)
		return err
	}
	jp.writer = printer.GetWriter(ctx, outputFile)
	return nil
}

func (jp *JunitPrinter) Score(score float32) {
	if jp == nil {
		return
	}
	// Handle invalid scores
	if score > 100 {
		score = 100
	} else if score < 0 {
		score = 0
	}

	fmt.Fprintf(os.Stderr, "\nOverall compliance-score (100- Excellent, 0- All failed): %d\n", cautils.ComplianceScoreToInt(score))
}

func (jp *JunitPrinter) PrintNextSteps() {

}

func (jp *JunitPrinter) ActionPrint(ctx context.Context, opaSessionObj *cautils.OPASessionObj, imageScanData []cautils.ImageScanData) error {
	if jp == nil {
		return fmt.Errorf("failed to write junit results: printer is nil")
	}
	if jp.writer == nil {
		return fmt.Errorf("failed to write junit results: output writer is nil")
	}
	if err := printer.PrepareOutput(jp.writer); err != nil {
		return err
	}
	var junitResult *JUnitTestSuites

	if opaSessionObj != nil && opaSessionObj.Report != nil {
		junitResult = testsSuites(opaSessionObj)
		if len(imageScanData) > 0 {
			imageResult := imageTestsSuites(imageScanData)
			suiteIDOffset := len(junitResult.Suites)
			for i := range imageResult.Suites {
				imageResult.Suites[i].ID += suiteIDOffset
			}
			junitResult.Suites = append(junitResult.Suites, imageResult.Suites...)
			junitResult.Tests, junitResult.Failures, junitResult.Errors, junitResult.Skipped = aggregateSuiteCounts(junitResult.Suites)
		}
	} else if len(imageScanData) > 0 {
		junitResult = imageTestsSuites(imageScanData)
	} else {
		return fmt.Errorf("failed to print results, missing data")
	}

	postureReportStr, err := xml.MarshalIndent(junitResult, "", "  ")
	if err != nil {
		return fmt.Errorf("failed to marshal xml result object: %w", err)
	}

	if _, err := jp.writer.Write([]byte(xml.Header)); err != nil {
		logger.L().Ctx(ctx).Error("failed to write results", helpers.Error(err))
		return fmt.Errorf("failed to write xml header: %w", err)
	}
	if _, err := jp.writer.Write(postureReportStr); err != nil {
		logger.L().Ctx(ctx).Error("failed to write results", helpers.Error(err))
		return fmt.Errorf("failed to write results: %w", err)
	}
	printer.LogOutputFile(jp.writer.Name())
	return nil
}

// iso8601Timestamp returns the report generation time in ISO 8601 format,
// falling back to the current time when ReportGenerationTime is the zero value.
func iso8601Timestamp(t time.Time) string {
	if t.IsZero() {
		t = time.Now().UTC()
	}
	return t.UTC().Format("2006-01-02T15:04:05Z")
}

// aggregateSuiteCounts sums the Tests/Failures/Errors/Skipped counters across child
// testsuites. Extracted so the aggregation can be unit-tested directly,
// independent of the production code path (which never populates child Errors).
func aggregateSuiteCounts(suites []JUnitTestSuite) (tests, failures, errors, skipped int) {
	for _, s := range suites {
		tests += s.Tests
		failures += s.Failures
		errors += s.Errors
		skipped += s.Skipped
	}
	return
}

// testsSuites builds the root JUnitTestSuites document aggregating child suites.
func testsSuites(results *cautils.OPASessionObj) *JUnitTestSuites {
	if results == nil || results.Report == nil {
		return &JUnitTestSuites{Name: "Kubescape Scanning"}
	}
	suites := listTestsSuite(results)
	tests, failures, errs, skipped := aggregateSuiteCounts(suites)
	return &JUnitTestSuites{
		Suites:   suites,
		Tests:    tests,
		Failures: failures,
		Errors:   errs,
		Skipped:  skipped,
		Name:     "Kubescape Scanning",
	}
}

// listTestsSuite generates JUnit test suites for framework or control scans.
func listTestsSuite(results *cautils.OPASessionObj) []JUnitTestSuite {
	if results == nil || results.Report == nil {
		return nil
	}
	var testSuites []JUnitTestSuite
	timestamp := iso8601Timestamp(results.Report.ReportGenerationTime)
	skippedControls := collectSkippedControls(results)

	// control scan
	if len(results.Report.SummaryDetails.ListFrameworks()) == 0 {
		testSuite := JUnitTestSuite{}
		testSuite.Timestamp = timestamp
		testSuite.ID = 0
		testSuite.Name = "kubescape"
		props := properties(results.Report.SummaryDetails.ComplianceScore)
		props = append(props, coverageProperties(results.ScanCoverage)...)
		testSuite.Properties = props
		cases := testsCases(results, &results.Report.SummaryDetails.Controls, "Kubescape")
		testSuite.TestCases = appendSkippedControls(results, cases, skippedControls, "Kubescape", nil)
		updateSuiteCounts(&testSuite)
		testSuites = append(testSuites, testSuite)
		return testSuites
	}

	// The scan lists the controls of each framework in the same order. Unlike the
	// policies, which are searched by name, this tells apart two frameworks with
	// the same name, and still matches the summary after --hide or --encrypt.
	var frameworkControls [][]string
	if n := len(results.Report.SummaryDetails.Frameworks); n > 1 && len(results.ScanCoverage.FrameworkControls) == n {
		frameworkControls = results.ScanCoverage.FrameworkControls
	}

	assigned := make(map[string]struct{})
	for i, f := range results.Report.SummaryDetails.Frameworks {
		testSuite := JUnitTestSuite{}
		testSuite.Timestamp = timestamp
		testSuite.ID = i
		testSuite.Name = xmlsafe.Sanitize(f.Name)
		testSuite.Properties = properties(f.GetComplianceScore())
		cases := testsCases(results, f.GetControls(), f.GetName())
		testSuite.TestCases = appendSkippedControls(results, cases, skippedControls, f.GetName(), func(controlID string) bool {
			if frameworkControls != nil {
				return slices.Contains(frameworkControls[i], controlID)
			}
			return frameworkContainsControl(results, f.GetName(), controlID)
		})
		for _, tc := range testSuite.TestCases {
			if id := getControlIDFromCase(tc); id != "" {
				assigned[id] = struct{}{}
			}
		}
		updateSuiteCounts(&testSuite)
		testSuites = append(testSuites, testSuite)
	}

	// If there are skipped/unevaluated controls that were not matched to any framework
	// in multi-framework scans (e.g. Policies metadata was not populated), assign them
	// to the first suite so no unevaluated control is dropped from the report.
	if len(testSuites) > 0 {
		var unassigned []skippedControlInfo
		for _, sc := range skippedControls {
			if _, ok := assigned[sc.controlID]; !ok {
				unassigned = append(unassigned, sc)
			}
		}
		if len(unassigned) > 0 {
			fallbackFrameworkName := "Kubescape"
			if len(results.Report.SummaryDetails.Frameworks) > 0 {
				fallbackFrameworkName = results.Report.SummaryDetails.Frameworks[0].GetName()
			}
			testSuites[0].TestCases = appendSkippedControls(results, testSuites[0].TestCases, unassigned, fallbackFrameworkName, nil)
			updateSuiteCounts(&testSuites[0])
		}
	}

	// Coverage comes last, so that it includes the controls assigned above.
	for i, coverage := range suiteCoverages(results.ScanCoverage, testSuites, frameworkControls) {
		testSuites[i].Properties = append(testSuites[i].Properties, coverageProperties(coverage)...)
	}

	return testSuites
}

// appendSkippedControls appends any skipped or unevaluated controls from skippedControls
// that have not already been emitted in existingCases.
func appendSkippedControls(results *cautils.OPASessionObj, existingCases []JUnitTestCase, skippedControls []skippedControlInfo, classname string, shouldInclude func(controlID string) bool) []JUnitTestCase {
	emitted := make(map[string]struct{}, len(existingCases))
	for _, tc := range existingCases {
		if id := getControlIDFromCase(tc); id != "" {
			emitted[id] = struct{}{}
		}
	}

	for _, sc := range skippedControls {
		if shouldInclude != nil && !shouldInclude(sc.controlID) {
			continue
		}
		if _, ok := emitted[sc.controlID]; ok {
			continue
		}
		reason := sc.reason
		if reason == "" {
			reason = "not evaluated"
		}
		name := sc.name
		if (name == "" || name == sc.controlID) && results != nil {
			if ctrlName := controlNameFromPolicies(results, sc.controlID); ctrlName != "" {
				name = ctrlName
			}
		}
		if name == "" {
			name = sc.controlID
		}
		existingCases = append(existingCases, JUnitTestCase{
			Classname: xmlSanitizeID(classname) + "/" + xmlSanitizeID(sc.controlID),
			Name:      xmlsafe.Sanitize(name),
			SkipMessage: &JUnitSkipMessage{
				Message: xmlsafe.Sanitize(reason),
			},
			controlID: sc.controlID,
		})
		emitted[sc.controlID] = struct{}{}
	}

	return existingCases
}

// controlNameFromPolicies resolves a human-readable control name from session policies if available.
func controlNameFromPolicies(results *cautils.OPASessionObj, controlID string) string {
	if results == nil {
		return ""
	}
	for _, p := range results.Policies {
		for _, c := range p.Controls {
			if c.ControlID == controlID && c.Name != "" {
				return c.Name
			}
		}
	}
	if results.AllPolicies != nil {
		if c, ok := results.AllPolicies.Controls[controlID]; ok && c.Name != "" {
			return c.Name
		}
	}
	return ""
}

// updateSuiteCounts syncs the suite Tests, Failures, and Skipped counters with its TestCases.
func updateSuiteCounts(suite *JUnitTestSuite) {
	suite.Tests = len(suite.TestCases)
	var failures, skipped int
	for _, tc := range suite.TestCases {
		if tc.Failure != nil {
			failures++
		} else if tc.SkipMessage != nil {
			skipped++
		}
	}
	suite.Failures = failures
	suite.Skipped = skipped
}

// frameworkContainsControl checks if a framework policy includes the given control ID.
func frameworkContainsControl(results *cautils.OPASessionObj, fwName, controlID string) bool {
	if results == nil {
		return false
	}
	if results.Report != nil && len(results.Report.SummaryDetails.Frameworks) == 1 {
		return true
	}
	for _, p := range results.Policies {
		if strings.EqualFold(p.Name, fwName) {
			for _, c := range p.Controls {
				if c.ControlID == controlID {
					return true
				}
			}
		}
	}
	return false
}

// suiteCoverages returns the coverage of each suite. With several frameworks,
// that is the coverage of the controls the suite reports, and of the ones a
// severity filter removed from it.
func suiteCoverages(scan cautils.ScanCoverage, suites []JUnitTestSuite, frameworkControls [][]string) []cautils.ScanCoverage {
	if len(suites) < 2 || scan.TotalControls == 0 {
		return slices.Repeat([]cautils.ScanCoverage{scan}, len(suites))
	}
	controls := make([]map[string]struct{}, len(suites))
	for i := range suites {
		controls[i] = make(map[string]struct{}, len(suites[i].TestCases))
		for _, tc := range suites[i].TestCases {
			if id := getControlIDFromCase(tc); id != "" {
				controls[i][id] = struct{}{}
			}
		}
		if frameworkControls != nil {
			for _, id := range frameworkControls[i] {
				controls[i][id] = struct{}{}
			}
		}
	}
	return scan.SplitByControls(controls)
}

// imageTestsSuites builds a JUnitTestSuites document for an image scan, one testsuite
// per scanned image and one failed testcase per CVE found in that image (#2782).
func imageTestsSuites(imageScanData []cautils.ImageScanData) *JUnitTestSuites {
	timestamp := iso8601Timestamp(time.Now())

	suites := make([]JUnitTestSuite, 0, len(imageScanData))
	for i := range imageScanData {
		image := imageScanData[i].Target()
		cves := extractCVEs(imageScanData[i].Matches, image, imageScanData[i].VexStatuses)
		suite := JUnitTestSuite{
			ID:        i,
			Name:      xmlsafe.Sanitize(image),
			Tests:     len(cves),
			Failures:  len(cves),
			Timestamp: timestamp,
			TestCases: imageTestCases(cves, imageScanData[i].Platform),
		}
		props := []JUnitProperty{
			{Name: "image", Value: xmlsafe.Sanitize(imageScanData[i].Image)},
		}
		if imageScanData[i].Platform != "" {
			props = append(props, JUnitProperty{Name: "platform", Value: xmlsafe.Sanitize(imageScanData[i].Platform)})
		}
		suite.Properties = props
		suites = append(suites, suite)
	}

	tests, failures, errs, skipped := aggregateSuiteCounts(suites)
	return &JUnitTestSuites{
		Suites:   suites,
		Tests:    tests,
		Failures: failures,
		Errors:   errs,
		Skipped:  skipped,
		Name:     "Kubescape Image Scanning",
	}
}

// junitKEV renders whether a CVE is on the CISA Known Exploited
// Vulnerabilities catalog. Unlike the table marker it spells out "no", so the
// line reads on its own in a failure message, and says "unknown" when the
// match had no metadata to check against.
func junitKEV(cve imageprinter.CVE) string {
	switch {
	case cve.KEV:
		return "yes"
	case cve.KEVKnown:
		return "no"
	default:
		return "unknown"
	}
}

// imageTestCases converts a set of CVEs into failed JUnit test cases, one per CVE.
func imageTestCases(cves []imageprinter.CVE, platform string) []JUnitTestCase {
	testCases := make([]JUnitTestCase, 0, len(cves))
	for _, cve := range cves {
		fixMsg := "no fix available"
		if len(cve.FixVersions) > 0 {
			fixMsg = fmt.Sprintf("fixed in: %s", strings.Join(cve.FixVersions, ", "))
		}

		contents := fmt.Sprintf("CVE: %s\nPackage: %s\nVersion: %s\nSeverity: %s\nKEV: %s\nEPSS: %s\n%s",
			cve.ID, cve.Package, cve.Version, cve.Severity, junitKEV(cve), imageprinter.FormatEPSS(cve.EPSS), fixMsg)
		if cve.VexStatus != "" {
			contents += "\nVEX Status: " + cve.VexStatus
		}
		if cve.VexJustification != "" {
			contents += "\nVEX Justification: " + cve.VexJustification
		}
		if platform != "" {
			contents += "\nPlatform: " + platform
		}

		name := xmlsafe.Sanitize(fmt.Sprintf("%s (%s)", cve.ID, cve.Package))
		if cve.Version != "" {
			name += " [" + xmlSanitizeID(cve.Version) + "]"
		}
		testCases = append(testCases, JUnitTestCase{
			Classname: xmlsafe.Sanitize(cve.Image),
			Name:      name,
			Failure: &JUnitFailure{
				Type:     "Vulnerability",
				Message:  xmlsafe.Sanitize(fmt.Sprintf("%s severity vulnerability found in package %s", cve.Severity, cve.Package)),
				Contents: xmlsafe.Sanitize(contents),
			},
		})
	}
	return testCases
}
func testsCases(results *cautils.OPASessionObj, controls reportsummary.IControlsSummaries, classname string) []JUnitTestCase {
	if controls == nil {
		return nil
	}
	var testCases []JUnitTestCase

	var sortedIDs []string
	if list := controls.ListControlsIDs(nil); list != nil {
		controlIDs := list.All()
		sortedIDs = make([]string, 0, len(controlIDs))
		for cID := range controlIDs {
			sortedIDs = append(sortedIDs, cID)
		}
		sort.Strings(sortedIDs)
	}

	for _, cID := range sortedIDs {
		testCase := JUnitTestCase{}
		control := controls.GetControl(reportsummary.EControlCriteriaID, cID)
		if control == nil {
			continue
		}
		testCase.controlID = cID
		testCase.Name = xmlsafe.Sanitize(control.GetName())
		// JUnit consumers identify a test by (classname, name); several controls
		// share a display name, so fold the unique control ID into the classname
		// to keep findings from colliding in CI reporters.
		testCase.Classname = xmlSanitizeID(classname) + "/" + xmlSanitizeID(cID)

		status := control.GetStatus()
		if status != nil && status.IsFailed() {
			// One entry per failed resource: distinct resources can share the
			// same text, such as two documents of a file with the same kind,
			// namespace and name.
			var resources []string
			if resList := control.ListResourcesIDs(nil); resList != nil {
				for rId, s := range resList.All() {
					if s != apis.StatusFailed {
						continue
					}

					var resource workloadinterface.IMetadata
					if results != nil {
						resource, _ = results.GetResource(rId)
					}
					if resource == nil {
						logger.L().Debug("resource missing from AllResources, reporting by ID",
							helpers.String("resourceID", rId))
						resources = append(resources, fmt.Sprintf("resourceID: %s", rId))
						continue
					}
					sourcePath := ""
					if results != nil && results.ResourceSource != nil {
						ResourceSourcePath := reportedSource(results, rId)
						sourcePath = BestSourcePath(ResourceSourcePath)
					}
					resources = append(resources, resourceToString(resource, sourcePath))
				}
			}
			sort.Strings(resources)
			testCaseFailure := JUnitFailure{}
			testCaseFailure.Type = "Control"
			testCaseFailure.Message = xmlsafe.Sanitize(fmt.Sprintf("%s failed on %d resource(s)", control.GetName(), len(resources)))
			testCaseFailure.Contents = xmlsafe.Sanitize(fmt.Sprintf("Remediation: %s\nMore details: %s\n\n%s", control.GetRemediation(), cautils.GetControlLink(control.GetID()), strings.Join(resources, "\n")))

			testCase.Failure = &testCaseFailure
		} else if status != nil && status.IsSkipped() {
			testCase.SkipMessage = &JUnitSkipMessage{
				Message: xmlsafe.Sanitize(buildSkipMessage(status)),
			}
		}
		testCases = append(testCases, testCase)
	}
	return testCases
}

func resourceToString(resource workloadinterface.IMetadata, sourcePath string) string {
	if resource == nil {
		return ""
	}
	sep := "; "
	s := ""
	s += fmt.Sprintf("apiVersion: %s", resource.GetApiVersion()) + sep
	s += fmt.Sprintf("kind: %s", resource.GetKind()) + sep
	if resource.GetNamespace() != "" {
		s += fmt.Sprintf("namespace: %s", resource.GetNamespace()) + sep
	}
	s += fmt.Sprintf("name: %s", resource.GetName())
	if sourcePath != "" {
		s += sep + fmt.Sprintf("sourcePath: %s", sourcePath)
	}
	return s
}

func properties(complianceScore float32) []JUnitProperty {
	return []JUnitProperty{
		{
			Name:  "complianceScore",
			Value: xmlsafe.Sanitize(cautils.ComplianceScoreToString(complianceScore, 2)),
		},
	}
}

func coverageProperties(coverage cautils.ScanCoverage) []JUnitProperty {
	if coverage.TotalControls == 0 {
		return nil
	}
	return []JUnitProperty{
		{
			Name:  "coverageScore",
			Value: xmlsafe.Sanitize(cautils.ComplianceScoreToString(coverage.CoverageScore, 2)),
		},
		{
			Name:  "evaluatedControls",
			Value: strconv.Itoa(coverage.EvaluatedControls),
		},
		{
			Name:  "totalControls",
			Value: strconv.Itoa(coverage.TotalControls),
		},
		{
			Name:  "degraded",
			Value: strconv.FormatBool(coverage.Degraded),
		},
	}
}

// xmlSanitizeID sanitizes an identifier (such as a control ID) while preserving
// uniqueness: illegal XML 1.0 characters are percent-encoded rather than stripped,
// preventing distinct custom controls from colliding in JUnit (classname, name) pairs.
func xmlSanitizeID(id string) string {
	if id == "" {
		return id
	}
	hasIllegal := false
	for _, r := range id {
		if xmlsafe.IsIllegalChar(r) || r == '%' {
			hasIllegal = true
			break
		}
	}
	if !hasIllegal {
		return id
	}
	var b strings.Builder
	b.Grow(len(id) + 4)
	for _, r := range id {
		if xmlsafe.IsIllegalChar(r) {
			if r <= 0xff {
				fmt.Fprintf(&b, "%%%02X", r)
			} else {
				fmt.Fprintf(&b, "%%u%04X", r)
			}
		} else if r == '%' {
			b.WriteString("%25")
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// xmlUnsanitizeID restores raw control IDs from percent-encoded identifiers produced by xmlSanitizeID.
func xmlUnsanitizeID(s string) string {
	if !strings.Contains(s, "%") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		if s[i] == '%' {
			if i+5 < len(s) && s[i+1] == 'u' {
				if val, err := strconv.ParseUint(s[i+2:i+6], 16, 32); err == nil && val <= unicode.MaxRune {
					b.WriteRune(rune(val))
					i += 6
					continue
				}
			} else if i+2 < len(s) {
				if val, err := strconv.ParseUint(s[i+1:i+3], 16, 8); err == nil && val <= 0xff {
					b.WriteByte(byte(val))
					i += 3
					continue
				}
			}
		}
		b.WriteByte(s[i])
		i++
	}
	return b.String()
}

// getControlIDFromCase retrieves the raw control ID from a testcase, either from
// its unexported controlID field or by decoding the classname suffix.
func getControlIDFromCase(tc JUnitTestCase) string {
	if tc.controlID != "" {
		return tc.controlID
	}
	parts := strings.Split(tc.Classname, "/")
	if len(parts) >= 2 {
		return xmlUnsanitizeID(parts[len(parts)-1])
	}
	return ""
}

// CloseWriter closes the JUnit output writer, returning any error from flushing or closing.
func (p *JunitPrinter) CloseWriter() error {
	if p != nil && p.writer != nil && p.writer != os.Stdout {
		return printer.CloseOutput(p.writer)
	}
	return nil
}
