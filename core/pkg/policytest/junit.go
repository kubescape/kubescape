package policytest

import (
	"bytes"
	"encoding/xml"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/printer/xmlsafe"
)

// junitReportName is the name of the <testsuites> root element. CI systems
// show it as the title of the report.
const junitReportName = "kubescape policy test"

type junitTestSuites struct {
	XMLName  xml.Name         `xml:"testsuites"`
	Name     string           `xml:"name,attr"`
	Tests    int              `xml:"tests,attr"`
	Failures int              `xml:"failures,attr"`
	Errors   int              `xml:"errors,attr"`
	Time     string           `xml:"time,attr"`
	Suites   []junitTestSuite `xml:"testsuite"`
}

type junitTestSuite struct {
	Name     string          `xml:"name,attr"`
	Tests    int             `xml:"tests,attr"`
	Failures int             `xml:"failures,attr"`
	Errors   int             `xml:"errors,attr"`
	Time     string          `xml:"time,attr"`
	Cases    []junitTestCase `xml:"testcase"`
}

type junitTestCase struct {
	Name      string        `xml:"name,attr"`
	ClassName string        `xml:"classname,attr"`
	Time      string        `xml:"time,attr"`
	Failure   *junitProblem `xml:"failure,omitempty"`
	Error     *junitProblem `xml:"error,omitempty"`
}

// junitProblem is the body of a <failure> or <error> element.
type junitProblem struct {
	Message string `xml:"message,attr"`
	Type    string `xml:"type,attr"`
	Text    string `xml:",chardata"`
}

// JUnitReport renders results as a JUnit XML report, the format CI systems
// such as GitLab, Jenkins and Azure Pipelines read test results from.
//
// Each rule becomes a <testsuite> and each of its cases a <testcase> named
// after the case, with the rule as its classname, so the report names a case
// the way policy test prints it. XML-forbidden characters in those labels are
// percent-encoded so distinct fixture names remain distinct (and "%" itself is
// encoded to keep the mapping unambiguous). A case whose output differs from
// its expected.json is a <failure> carrying the diff; a case that could not be
// loaded or evaluated is an <error>, the same distinction CaseResult makes
// between Diff and Err. Suites appear in the order their rules first appear in
// results, and a rule without results has no suite.
func JUnitReport(results []CaseResult) ([]byte, error) {
	report := junitTestSuites{Name: junitReportName}
	suiteIndex := map[string]int{}
	// suiteDurations[i] is the summed time of report.Suites[i]'s cases.
	var suiteDurations []time.Duration
	var total time.Duration

	for _, result := range results {
		ruleLabel := junitLabel(result.RuleName)
		i, ok := suiteIndex[result.RuleName]
		if !ok {
			i = len(report.Suites)
			suiteIndex[result.RuleName] = i
			report.Suites = append(report.Suites, junitTestSuite{Name: ruleLabel})
			suiteDurations = append(suiteDurations, 0)
		}
		suite := &report.Suites[i]

		testCase := junitTestCase{
			Name:      junitLabel(result.CaseName),
			ClassName: ruleLabel,
			Time:      junitSeconds(result.Duration),
		}
		switch {
		case result.Err != nil:
			errMsg := xmlsafe.Sanitize(result.Err.Error())
			testCase.Error = &junitProblem{
				Message: errMsg,
				Type:    "error",
				Text:    errMsg,
			}
			suite.Errors++
			report.Errors++
		case !result.Passed:
			testCase.Failure = &junitProblem{
				Message: "rule output does not match " + expectedFileName,
				Type:    "mismatch",
				Text:    xmlsafe.Sanitize(result.Diff),
			}
			suite.Failures++
			report.Failures++
		}

		suite.Cases = append(suite.Cases, testCase)
		suite.Tests++
		suiteDurations[i] += result.Duration
		report.Tests++
		total += result.Duration
	}

	for i := range report.Suites {
		report.Suites[i].Time = junitSeconds(suiteDurations[i])
	}
	report.Time = junitSeconds(total)

	var buf bytes.Buffer
	buf.WriteString(xml.Header)
	enc := xml.NewEncoder(&buf)
	enc.Indent("", "  ")
	if err := enc.Encode(report); err != nil {
		return nil, fmt.Errorf("encode JUnit report: %w", err)
	}
	buf.WriteByte('\n')
	return buf.Bytes(), nil
}

// junitSeconds formats d as the decimal seconds JUnit's time attributes hold.
func junitSeconds(d time.Duration) string {
	return fmt.Sprintf("%.3f", d.Seconds())
}

// junitLabel encodes a fixture name as an XML-compatible, injective label.
// Illegal XML runes and invalid UTF-8 bytes are percent-encoded as their UTF-8
// bytes, and "%" is percent-encoded too so an already-encoded-looking name
// cannot collide with an encoded one.
func junitLabel(s string) string {
	if s == "" {
		return s
	}
	const hex = "0123456789ABCDEF"
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); {
		r, size := utf8.DecodeRuneInString(s[i:])
		if (r == utf8.RuneError && size == 1) || r == '%' || xmlsafe.IsIllegalChar(r) {
			for _, c := range []byte(s[i : i+size]) {
				b.WriteByte('%')
				b.WriteByte(hex[c>>4])
				b.WriteByte(hex[c&0x0f])
			}
		} else {
			b.WriteString(s[i : i+size])
		}
		i += size
	}
	return b.String()
}
