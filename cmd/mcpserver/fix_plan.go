package mcpserver

import (
	"cmp"
	"context"
	"encoding/json"
	"fmt"
	"maps"
	"net/url"
	"slices"
	"strconv"
	"strings"

	grypepkg "github.com/anchore/grype/grype/pkg"
	"github.com/anchore/grype/grype/version"
	syftpkg "github.com/anchore/syft/syft/pkg"
	"github.com/google/go-containerregistry/pkg/name"
	"github.com/kubescape/kubescape/v4/core/pkg/prioritize"
	"github.com/kubescape/kubescape/v4/core/pkg/vulnexposure"
	storagev1beta1 "github.com/kubescape/storage/pkg/apis/softwarecomposition/v1beta1"
	"github.com/mark3labs/mcp-go/mcp"
)

// manifestImageTagAnnotation names the image a report was made for.
const manifestImageTagAnnotation = "kubescape.io/image-tag"

const (
	fixPlanDefaultLimit       = 10
	fixPlanMaxLimit           = 50
	fixPlanDefaultTopPackages = 5
	fixPlanMaxTopPackages     = 50
	// How many CVE IDs one package lists; cves_total counts all.
	fixPlanListedCVEs = 5
)

const fixPlanNote = "Each action upgrades the packages of one image to versions that fix their vulnerabilities (Fix What Matters proposal, section 7.10). " +
	"score_cleared adds up, over the workloads that run the image, the score of the most urgent finding the action clears in each (scores as in what_to_fix_first); " +
	"actions are ordered by it, then by how many loaded Critical and High findings they clear, then by how many findings they clear. " +
	"Each workload also gives its score now and after the action, which is that of its most urgent finding the action does not clear. fix_version is the lowest version known to fix every listed CVE: for each CVE, one of its fixed versions above the installed one, a version at or above all of them, or a version on the release line of its nearest fix below it (it shares more leading numbers with that fix than with the nearest fix above it); a version on a line whose fix is still above it is not counted. A workload that runs the image but has nothing cleared is still listed, with score_after equal to score_before; the installed version is the one grype matched the CVE on, which matched_as gives when it is another package, such as a Debian source package. " +
	"An action is a suggestion for a person to review: nothing is applied, and the image tag that contains the fixed packages is for the image's maintainer to provide. " +
	"Findings without a fixed version are not in the plan; not_fixable counts them. " +
	"A finding whose fixed versions are all at or below the installed one, or cannot be compared, has no known upgrade: it is not cleared, stays in score_after, and is listed under the action's unresolved; counts.unresolved counts them. " +
	"Each finding belongs to the image whose report lists it, with the fixed versions that report gives. After a rollout, a container can have reports for two images until storage removes the old one; a finding in both is listed under each image's action but cleared by neither alone, counts.in_several_images counts them, and warnings names the containers."

func createFixPlanTool(ksServer *KubescapeMcpserver) {
	tool := mcp.NewTool("fix_plan",
		mcp.WithDescription("Answer \"which few changes remove the most risk?\" for the vulnerabilities Kubescape has already stored. "+
			"Turns findings into actions: upgrade the packages of one image, which clears those findings in every workload that runs the image. "+
			"Actions are ranked by the what_to_fix_first scores of the most urgent findings they clear, over the workloads that run the image. Each action names the image, the packages and the versions that fix them, the workloads it touches with their score before and after, and what it clears. "+
			"Read-only; it never starts a scan and never applies anything. Use namespace, min_severity, exposure and loaded_only to narrow the answer rather than raising limit."),
		mcp.WithReadOnlyHintAnnotation(true),
		mcp.WithDestructiveHintAnnotation(false),
		mcp.WithString("namespace", mcp.Description("Only plan for workloads in this namespace (optional; omit for the whole cluster)")),
		mcp.WithString("min_severity", mcp.Description("Lowest vulnerability severity to consider: Critical, High, Medium, Low, Negligible (default High, as in what_to_fix_first)")),
		mcp.WithString("exposure", mcp.Description("Only plan for workloads with these exposure values, comma-separated: external, open, unknown, isolated, as in what_to_fix_first (optional)")),
		mcp.WithBoolean("loaded_only", mcp.Description("Only count findings whose package is loaded at runtime; \"unknown\" is kept because it is not proof the package is unused, as in what_to_fix_first (optional)")),
		mcp.WithNumber("limit", mcp.Description(fmt.Sprintf("How many actions to return, 1 to %d (default %d)", fixPlanMaxLimit, fixPlanDefaultLimit))),
		mcp.WithNumber("top_packages", mcp.Description(fmt.Sprintf("How many packages to list per action, 1 to %d (default %d). packages_total counts all.", fixPlanMaxTopPackages, fixPlanDefaultTopPackages))),
	)

	ksServer.s.AddTool(tool, func(ctx context.Context, request mcp.CallToolRequest) (*mcp.CallToolResult, error) {
		args, ok := request.Params.Arguments.(map[string]any)
		if !ok && request.Params.Arguments != nil {
			// Treating another JSON shape as no arguments would drop the
			// caller's filters and widen the query.
			return mcpToolError(ErrCodeInvalidArgument, "arguments must be a JSON object", nil), nil
		}
		if args == nil {
			args = map[string]any{}
		}
		namespace, toolErr := mcpStringArg(args, "namespace")
		if toolErr != nil {
			return toolErr, nil
		}
		minSeverity := vulnexposure.SeverityHigh
		rawSeverity, toolErr := mcpStringArg(args, "min_severity")
		if toolErr != nil {
			return toolErr, nil
		}
		if rawSeverity != "" {
			minSeverity = vulnexposure.ParseSeverity(rawSeverity)
			if minSeverity == vulnexposure.SeverityUnknown {
				return mcpToolError(ErrCodeInvalidArgument, fmt.Sprintf("min_severity must be one of Critical, High, Medium, Low, Negligible (got %q)", rawSeverity), map[string]any{"argument": "min_severity", "supported_values": []string{"Critical", "High", "Medium", "Low", "Negligible"}}), nil
			}
		}
		exposureFilter, toolErr := exposureFilterArg(args)
		if toolErr != nil {
			return toolErr, nil
		}
		loadedOnly, toolErr := mcpBoolArg(args, "loaded_only")
		if toolErr != nil {
			return toolErr, nil
		}
		limit, toolErr := boundedIntArg(args, "limit", fixPlanDefaultLimit, 1, fixPlanMaxLimit)
		if toolErr != nil {
			return toolErr, nil
		}
		topPackages, toolErr := boundedIntArg(args, "top_packages", fixPlanDefaultTopPackages, 1, fixPlanMaxTopPackages)
		if toolErr != nil {
			return toolErr, nil
		}

		params := url.Values{
			"namespace":    {namespace},
			"min_severity": {fmt.Sprint(minSeverity)},
			"exposure":     {strings.Join(exposureFilter, ",")},
			"loaded_only":  {strconv.FormatBool(loadedOnly)},
			"limit":        {strconv.Itoa(limit)},
			"top_packages": {strconv.Itoa(topPackages)},
		}
		filters := rankingFilters{exposure: exposureFilter, loadedOnly: loadedOnly}
		return ksServer.doAnalysis(ctx, "fix_plan", params, func(ctx context.Context) *mcp.CallToolResult {
			return ksServer.fixPlan(ctx, namespace, minSeverity, filters, limit, topPackages)
		}), nil
	})
}

// fixPlanPackage is one package of an image to upgrade, and the CVEs the
// upgrade fixes.
type fixPlanPackage struct {
	Name       string `json:"name"`
	Version    string `json:"version"`
	Type       string `json:"type,omitempty"`
	PURL       string `json:"purl,omitempty"`
	FixVersion string `json:"fix_version"`
	// MatchedAs is the package grype matched the CVEs on, when it is not
	// this one: a Debian binary package is matched on its source package,
	// whose version the fixed version is for.
	MatchedAs *matchedPackage `json:"matched_as,omitempty"`
	CVEs      []string        `json:"cves"`
	CVEsTotal int             `json:"cves_total"`

	cves  map[string]vulnexposure.Severity
	worst vulnexposure.Severity
}

// matchedPackage is the package grype searched the vulnerability database
// with (its match's searchedBy).
type matchedPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
}

// fixPlanUnresolved is a package whose fixed versions do not give an upgrade
// for some of its CVEs: they stay in the workloads' score_after.
type fixPlanUnresolved struct {
	Name      string   `json:"name"`
	Version   string   `json:"version"`
	Type      string   `json:"type,omitempty"`
	PURL      string   `json:"purl,omitempty"`
	FixedIn   []string `json:"fixed_in"`
	CVEs      []string `json:"cves"`
	CVEsTotal int      `json:"cves_total"`
	Reason    string   `json:"reason"`

	cves  map[string]vulnexposure.Severity
	worst vulnexposure.Severity
}

// Why a package's fixed versions give no upgrade.
const (
	unresolvedNoneAbove    = "none of the fixed versions is above the installed version, so no upgrade is known to fix these CVEs"
	unresolvedUncomparable = "the fixed versions could not be compared with the installed version or with each other, so no single upgrade is known to fix these CVEs"
)

// fixPlanWorkload is one workload an action touches.
type fixPlanWorkload struct {
	Namespace   string   `json:"namespace"`
	Kind        string   `json:"kind"`
	Name        string   `json:"name"`
	Containers  []string `json:"containers"`
	ScoreBefore int      `json:"score_before"`
	ScoreAfter  int      `json:"score_after"`
	// RunsNow gives, per container, the image the live workload runs now
	// when it is not the image the report was made for.
	RunsNow map[string]string `json:"runs_now,omitempty"`
	// ImageUnverified names the containers whose image comes from the live
	// workload because their report gives no tag, and could not be checked
	// against the report's digest.
	ImageUnverified []string `json:"image_unverified,omitempty"`
}

// fixPlanAction upgrades the packages of one image.
type fixPlanAction struct {
	Rank   int    `json:"rank"`
	Action string `json:"action"`
	Image  string `json:"image"`
	// ImageID is the digest the report was made for, when the report
	// gives it: one tag can name images with different packages over time.
	ImageID string `json:"image_id,omitempty"`
	// ScoreCleared adds up, over the workloads, the score of the most
	// urgent finding the action clears in each.
	ScoreCleared int               `json:"score_cleared"`
	Clears       fixPlanClears     `json:"clears"`
	Workloads    []fixPlanWorkload `json:"workloads"`
	Packages     []*fixPlanPackage `json:"packages"`
	PackagesTot  int               `json:"packages_total"`
	// Unresolved lists the packages whose fixed versions give no upgrade.
	Unresolved    []*fixPlanUnresolved `json:"unresolved,omitempty"`
	UnresolvedTot int                  `json:"unresolved_total,omitempty"`

	// findings holds, per package, the findings of this image.
	findings map[[4]string][]fixPlanFinding
	// cleared holds, per workload, the findings the action clears.
	cleared map[vulnexposure.Workload]map[*prioritize.ScoredFinding]bool
	// touched holds, per workload the action names, the containers that
	// run the image, also those it clears nothing in.
	touched         map[vulnexposure.Workload]map[string]bool
	runsNow         map[vulnexposure.Workload]map[string]string
	imageUnverified map[vulnexposure.Workload]map[string]bool
	unresolved      int
	worst           vulnexposure.Severity
}

// fixPlanFinding is one finding of an action, with its fixed versions above
// the installed version, when any is known.
type fixPlanFinding struct {
	workload vulnexposure.Workload
	finding  *prioritize.ScoredFinding
	fixes    []*version.Version
	reason   string
	matched  *matchedPackage
	// several is set when another image of the container has the finding
	// too: upgrading this image alone does not clear it.
	several bool
	// fixedIn is the finding's fixed versions in this image's report, which
	// can differ from another image's (see reportFix).
	fixedIn string
}

// fixPlanClears counts the findings an action clears over every workload it
// touches: one per CVE, package and container.
type fixPlanClears struct {
	Findings int `json:"findings"`
	Loaded   int `json:"loaded"`
	// LoadedCriticalHigh counts the cleared findings that are loaded and
	// Critical or High.
	LoadedCriticalHigh int            `json:"loaded_critical_high"`
	BySeverity         map[string]int `json:"by_severity"`
}

func (ksServer *KubescapeMcpserver) fixPlan(ctx context.Context, namespace string, minSeverity vulnexposure.Severity, filters rankingFilters, limit, topPackages int) *mcp.CallToolResult {
	// Every finding is kept, so a workload's score after an action can be
	// worked out from the findings the action leaves.
	r, toolErr := ksServer.rankStoredVulnerabilities(ctx, namespace, minSeverity, filters, int(^uint(0)>>1))
	if toolErr != nil {
		return toolErr
	}
	warnings := append([]string(nil), r.notes...)
	warnings = append(warnings, r.warnings...)

	result := rankingPreamble(namespace, minSeverity, filters)
	result["note"] = fixPlanNote

	reports := reportImages(r, namespace)
	inReport := reportMatches(r.manifests)
	searched := searchedPackages(r.manifests)
	actions := map[string]*fixPlanAction{}
	notFixable, inSeveral := 0, 0
	var noImage, conflicting, changed, unverified, severalImages []string
	for i := range r.ranked {
		rw := &r.ranked[i]
		var obj map[string]any
		if r.c != nil {
			obj = r.c.workloadObjects[rw.Workload]
		}
		for j := range rw.TopFindings {
			f := &rw.TopFindings[j]
			where := fmt.Sprintf("%s/%s/%s (%s)", rw.Workload.Namespace, rw.Workload.Name, f.Container, rw.Workload.Kind)
			live := ""
			if obj != nil {
				live, _ = profileTarget(obj, rw.Workload.Kind, f.Container)
			}
			all := reports[fixPlanContainer{rw.Workload, f.Container}]
			// The finding belongs to the images whose report has it. After a
			// rollout, a container can have a report for the old image and
			// one for the new one until storage removes the old one, and the
			// ranking counts the findings of both.
			from := inReport.of(all, f.Finding)
			several := len(from) > 1
			if len(all) > 1 {
				names := make([]string, 0, len(all))
				for _, rep := range all {
					names = append(names, rep.String())
				}
				severalImages = append(severalImages, fmt.Sprintf("%s: %s", where, strings.Join(names, ", ")))
			}
			// Each image's report says whether it has a fix, and which.
			fixable := false
			for _, rep := range from {
				if inReport.fixIn(rep, *f).Fixable {
					fixable = true
				}
			}
			if !fixable {
				notFixable++
			} else if several {
				inSeveral++
			}
			for _, rep := range from {
				rf := inReport.fixIn(rep, *f)
				if !rf.Fixable {
					// No upgrade is known for it in this image, but the
					// container still runs the image: the workload is
					// listed in the image's action, with the score the
					// finding keeps. The warnings are for fixable findings
					// only.
					if target := resolveFixPlanImage(rep.img, live); target.image != "" && !target.conflict {
						actionFor(actions, target).member(rw.Workload, f.Container, target)
					}
					continue
				}
				target := resolveFixPlanImage(rep.img, live)
				switch {
				case target.image == "":
					noImage = append(noImage, where)
					continue
				case target.conflict:
					conflicting = append(conflicting, fmt.Sprintf("%s runs %s, its report is for %s", where, fixPlanImage(live), target.id))
					continue
				case target.runsNow != "":
					changed = append(changed, fmt.Sprintf("%s runs %s, its report is for %s", where, target.runsNow, target.image))
				case target.unverified:
					unverified = append(unverified, where)
				}
				a := actionFor(actions, target)
				a.add(rw.Workload, f, rf.FixedIn, searched.lookup([]string{rep.scope}, f.Finding), several)
				a.member(rw.Workload, f.Container, target)
			}
		}
	}

	// The workloads are looked up once, for their score and containers.
	byWorkload := make(map[vulnexposure.Workload]*prioritize.RankedWorkload, len(r.ranked))
	for i := range r.ranked {
		byWorkload[r.ranked[i].Workload] = &r.ranked[i]
	}
	list := make([]*fixPlanAction, 0, len(actions))
	unresolved := 0
	var noUpgrade []string
	for _, a := range actions {
		a.finish(byWorkload, topPackages)
		unresolved += a.unresolved
		if a.PackagesTot == 0 {
			// No package of the image has a known upgrade: it is not an
			// action, but it is not hidden either. An image with no fixed
			// version at all is counted in not_fixable instead.
			if a.unresolved > 0 {
				noUpgrade = append(noUpgrade, a.Image)
			}
			continue
		}
		list = append(list, a)
	}
	sortFixPlanActions(list)
	for i, a := range list {
		a.Rank = i + 1
	}

	byNamespace := map[string]int{}
	fixable := 0
	for _, a := range list {
		fixable += a.Clears.Findings
		seen := map[string]bool{}
		for _, w := range a.Workloads {
			if !seen[w.Namespace] {
				seen[w.Namespace] = true
				byNamespace[w.Namespace]++
			}
		}
	}
	result["counts"] = map[string]any{"actions": len(list), "workloads": len(r.ranked), "fixable_findings": fixable, "unresolved": unresolved, "not_fixable": notFixable, "in_several_images": inSeveral}
	result["total"] = len(list)
	shown := list
	if len(shown) > limit {
		shown = shown[:limit]
		if namespace == "" && len(byNamespace) > 1 {
			result["narrow_with"] = map[string]any{"namespace": byNamespace}
		}
	}
	result["returned"] = len(shown)
	result["truncated"] = len(shown) < len(list)
	result["items"] = shown

	for _, w := range []struct {
		items  []string
		format string
	}{
		{noImage, "neither the report nor the live workload gives the image of %d container(s), so their fixable findings are not in the plan: %s"},
		{conflicting, "%d container(s) run another image than the digest their report was made for, and the report names no tag, so their findings are not in the plan; a new scan of the workload will update the report: %s"},
		{changed, "%d container(s) run another image than the one their report was made for, so the report may be out of date; a new scan of the workload will update it: %s"},
		{unverified, "the report of %d container(s) names no image tag, so the image is the one the live workload names and could not be checked against the report's digest (image_unverified): %s"},
		{severalImages, "%d container(s) have reports for more than one image, as a rollout leaves the old image's report until storage removes it; the ranking counts the findings of each, so a finding in more than one is listed under each image's action and is cleared only when all of them are upgraded (counts.in_several_images): %s"},
		{noUpgrade, "%d image(s) have fixed versions, but none that is an upgrade known to fix them, so they are not actions (counts.unresolved includes their findings): %s"},
	} {
		if len(w.items) > 0 {
			u := slices.Compact(slices.Sorted(slices.Values(w.items)))
			warnings = append(warnings, fmt.Sprintf(w.format, len(u), strings.Join(u, "; ")))
		}
	}
	if len(warnings) > 0 {
		result["warnings"] = warnings
	}
	return marshalToolResult(result)
}

// fixPlanTarget is the image a container's findings are planned for.
type fixPlanTarget struct {
	image, id string
	// runsNow is the image the live workload names, when it is not the
	// report's.
	runsNow string
	// conflict is set when the report names only a digest and the live
	// workload pins another one.
	conflict bool
	// unverified is set when the image comes from the live workload and
	// could not be checked against the report's digest.
	unverified bool
}

// resolveFixPlanImage picks the image a container's findings belong to. The
// packages were found in the image the report was made for, so its tag
// comes first. A report without a tag falls back to the live workload's
// image, only when that cannot be the wrong one: a live image that pins
// another digest than the report's is a conflict, and a live tag, which
// cannot be checked against the digest, is unverified.
func resolveFixPlanImage(reported reportedImage, live string) fixPlanTarget {
	t := fixPlanTarget{id: reported.id}
	if reported.tag != "" {
		t.image = fixPlanImage(reported.tag)
		if live != "" && !sameImage(live, t.image, reported.id) {
			t.runsNow = fixPlanImage(live)
		}
		return t
	}
	if live == "" {
		return t
	}
	t.image = fixPlanImage(live)
	liveDigest := ""
	if ref, err := name.ParseReference(live); err == nil {
		if d, ok := ref.(name.Digest); ok {
			liveDigest = d.DigestStr()
		}
	}
	_, reportDigest, hasReportDigest := strings.Cut(reported.id, "@")
	switch {
	case liveDigest != "" && hasReportDigest && liveDigest != reportDigest:
		t.conflict = true
	case liveDigest != "" && hasReportDigest:
		// The live workload pins the report's own digest.
	default:
		t.unverified = true
	}
	return t
}

// fixPlanContainer is one container of a workload.
type fixPlanContainer struct {
	workload  vulnexposure.Workload
	container string
}

// reportedImage is the image a report was made for: its tag and digest.
type reportedImage struct{ tag, id string }

// containerReport is one image report of a container: the image it was made
// for and its scope (see reportScope).
type containerReport struct {
	img   reportedImage
	scope string
}

// String names the report's image: its tag and digest, as far as it gives them.
func (c containerReport) String() string {
	switch {
	case c.img.tag != "" && c.img.id != "":
		return c.img.tag + " (" + c.img.id + ")"
	case c.img.tag != "":
		return c.img.tag
	case c.img.id != "":
		return c.img.id
	}
	return "a report that names no image"
}

// reportImages gives, for each workload container, the image reports the
// ranking read for it: its own reports, or the image report its
// VulnerabilityManifestSummary names. A container has more than one after a
// rollout, until storage removes the old image's report. Reports of the same
// image are one entry, with the tag any of them gives; a report without a
// tag still gives its digest, and the tag then comes from the live workload.
func reportImages(r *storedRanking, namespace string) map[fixPlanContainer][]containerReport {
	out := map[fixPlanContainer][]containerReport{}
	add := func(key fixPlanContainer, m *storagev1beta1.VulnerabilityManifest) {
		rep := containerReport{reportedImage{m.Annotations[manifestImageTagAnnotation], m.Annotations[manifestImageIDAnnotation]}, reportScope(m)}
		for i := range out[key] {
			if out[key][i].scope == rep.scope {
				if out[key][i].img.tag == "" {
					out[key][i].img.tag = rep.img.tag
				}
				return
			}
		}
		out[key] = append(out[key], rep)
	}
	own := map[fixPlanContainer]bool{}
	for i := range r.manifests {
		m := &r.manifests[i]
		w, ok := workloadFromManifest(m)
		if !ok || (namespace != "" && w.Namespace != namespace) {
			continue
		}
		key := fixPlanContainer{w, m.Annotations[manifestContainerAnnotation]}
		own[key] = true
		add(key, m)
	}
	found, _ := imageReportsFromSummaries(r.manifests, r.summaries, namespace, func(w vulnexposure.Workload, container string) bool {
		return own[fixPlanContainer{w, container}]
	})
	for _, f := range found {
		add(fixPlanContainer{f.workload, f.container}, f.report)
	}
	for key := range out {
		// The order of the reports in storage does not change the answer.
		slices.SortFunc(out[key], func(x, y containerReport) int { return cmp.Compare(x.scope, y.scope) })
	}
	return out
}

// matchesByScope holds, per image (reportScope), the CVEs and packages its
// reports list, with the fix each image's reports give for them.
type matchesByScope map[string]map[[5]string]*reportFix

// reportFix is what the reports of one image say about a finding's fix. Two
// images can list the same CVE and package with different fixes, or with a
// fix in one of them only (their grype databases differ).
type reportFix struct {
	fixable bool
	fixedIn []string
}

// reportMatches reads the matches of every report, per image. A filtered
// report and the full report of the same image share a scope, as the ranking
// pairs them by digest.
func reportMatches(manifests []storagev1beta1.VulnerabilityManifest) matchesByScope {
	out := matchesByScope{}
	for i := range manifests {
		scope := reportScope(&manifests[i])
		if out[scope] == nil {
			out[scope] = map[[5]string]*reportFix{}
		}
		for _, m := range manifests[i].Spec.Payload.Matches {
			key := [5]string{m.Vulnerability.ID, m.Artifact.Name, m.Artifact.Version, string(m.Artifact.Type), m.Artifact.PURL}
			fix := out[scope][key]
			if fix == nil {
				fix = &reportFix{}
				out[scope][key] = fix
			}
			if !vulnexposure.FixAvailable(m.Vulnerability) {
				continue
			}
			fix.fixable = true
			for _, v := range m.Vulnerability.Fix.Versions {
				if !slices.Contains(fix.fixedIn, v) {
					fix.fixedIn = append(fix.fixedIn, v)
				}
			}
			// The order of the reports in storage does not change the answer.
			slices.Sort(fix.fixedIn)
		}
	}
	return out
}

// fixIn gives the finding as the report of one image has it: whether that
// image's report has a fix for it, and which versions. A report that does not
// list the finding (see of) leaves the finding as the ranking has it.
func (s matchesByScope) fixIn(rep containerReport, f prioritize.ScoredFinding) prioritize.ScoredFinding {
	fix := s[rep.scope][findingMatchKey(f.Finding)]
	if fix == nil {
		return f
	}
	f.Fixable = fix.fixable
	f.FixedIn = strings.Join(fix.fixedIn, ", ")
	return f
}

// of gives the reports of a container that list the finding. A container
// without a report (none is stored, or the finding is in none of them) gives
// one empty report, so the image comes from the live workload alone.
func (s matchesByScope) of(reports []containerReport, f prioritize.Finding) []containerReport {
	key := findingMatchKey(f)
	var out []containerReport
	for _, rep := range reports {
		if s[rep.scope][key] != nil {
			out = append(out, rep)
		}
	}
	if len(out) == 0 && len(reports) == 1 {
		return reports
	}
	if len(out) == 0 {
		return []containerReport{{}}
	}
	return out
}

// reportScope names the image a report was made for: its digest, which the
// ranking also pairs reports by, or the report itself when it gives none.
func reportScope(m *storagev1beta1.VulnerabilityManifest) string {
	if id := m.Annotations[manifestImageIDAnnotation]; id != "" {
		return id
	}
	return "report\x00" + m.Namespace + "/" + m.Name
}

// fixPlanImage writes an image reference with its registry, as
// normalizedImage does, and the registry in lower case, since host names are
// not case-sensitive.
func fixPlanImage(image string) string {
	n := normalizedImage(lowerRegistry(image))
	if i := strings.Index(n, "/"); i > 0 {
		return strings.ToLower(n[:i]) + n[i:]
	}
	return n
}

// lowerRegistry writes the registry host of an image reference in lower
// case, before the reference is read, so that INDEX.DOCKER.IO is read as
// Docker Hub too. The first part is a host when it has a dot or a port, or is
// localhost, as in the reference grammar; the repository is left as it is.
func lowerRegistry(image string) string {
	host, rest, ok := strings.Cut(image, "/")
	if ok && (strings.ContainsAny(host, ".:") || strings.EqualFold(host, "localhost")) {
		return strings.ToLower(host) + "/" + rest
	}
	return image
}

// sameImage tells whether the live workload's image reference names the
// image the report was made for: the same tag, or the same repository with a
// digest equal to the report's (a pod template can pin
// nginx:1.25@sha256:...).
func sameImage(live, reportTag, reportID string) bool {
	if fixPlanImage(live) == fixPlanImage(reportTag) {
		return true
	}
	liveRef, err := name.ParseReference(lowerRegistry(live))
	if err != nil {
		return false
	}
	digest, ok := liveRef.(name.Digest)
	if !ok {
		return false
	}
	reportRef, err := name.ParseReference(lowerRegistry(reportTag))
	if err != nil {
		return false
	}
	_, reportDigest, found := strings.Cut(reportID, "@")
	return found && digest.DigestStr() == reportDigest && repositoryOf(liveRef) == repositoryOf(reportRef)
}

// repositoryOf is a reference's registry, in lower case and docker.io for
// Docker Hub, and repository.
func repositoryOf(ref name.Reference) string {
	registry := strings.ToLower(ref.Context().RegistryStr())
	if registry == name.DefaultRegistry {
		registry = "docker.io"
	}
	return registry + "/" + ref.Context().RepositoryStr()
}

// actionFor gives the action of an image, made on first use. The digest keeps
// apart two images that had the same tag at different times, as the ranking
// pairs reports by digest.
func actionFor(actions map[string]*fixPlanAction, target fixPlanTarget) *fixPlanAction {
	key := target.image + "\x00" + target.id
	a := actions[key]
	if a == nil {
		a = &fixPlanAction{
			Action: "upgrade_image", Image: target.image, ImageID: target.id,
			findings:        map[[4]string][]fixPlanFinding{},
			cleared:         map[vulnexposure.Workload]map[*prioritize.ScoredFinding]bool{},
			touched:         map[vulnexposure.Workload]map[string]bool{},
			runsNow:         map[vulnexposure.Workload]map[string]string{},
			imageUnverified: map[vulnexposure.Workload]map[string]bool{},
		}
		actions[key] = a
	}
	return a
}

// member records that a container of w runs the action's image, with what
// the live workload says about it.
func (a *fixPlanAction) member(w vulnexposure.Workload, container string, target fixPlanTarget) {
	if a.touched[w] == nil {
		a.touched[w] = map[string]bool{}
	}
	a.touched[w][container] = true
	if target.runsNow != "" {
		if a.runsNow[w] == nil {
			a.runsNow[w] = map[string]string{}
		}
		a.runsNow[w][container] = target.runsNow
	}
	if target.unverified {
		if a.imageUnverified[w] == nil {
			a.imageUnverified[w] = map[string]bool{}
		}
		a.imageUnverified[w][container] = true
	}
}

// sortFixPlanActions orders actions by score_cleared, then by the loaded
// Critical and High findings they clear, then by all the findings they clear,
// then by their worst severity and image, so the order is the same on every
// call.
func sortFixPlanActions(list []*fixPlanAction) {
	slices.SortFunc(list, func(a, b *fixPlanAction) int {
		return cmp.Or(
			cmp.Compare(b.ScoreCleared, a.ScoreCleared),
			cmp.Compare(b.Clears.LoadedCriticalHigh, a.Clears.LoadedCriticalHigh),
			cmp.Compare(b.Clears.Findings, a.Clears.Findings),
			cmp.Compare(b.worst, a.worst),
			cmp.Compare(a.Image, b.Image),
			cmp.Compare(a.ImageID, b.ImageID),
		)
	})
}

// add records the finding as one the upgrade of its package in this image
// may clear in workload w; finish decides whether a known upgrade does.
//
// A fixed version is compared with the version grype matched the CVE on: for
// a Debian binary package that is often its source package, without the
// binary's epoch or rebuild suffix (bsdutils 1:2.38.1-5+b1 is matched as
// util-linux 2.38.1-5). matched holds those packages, if the reports name
// any; without them the package's own version is used.
func (a *fixPlanAction) add(w vulnexposure.Workload, f *prioritize.ScoredFinding, fixedIn string, matched []matchedPackage, several bool) {
	key := [4]string{f.Package, f.Version, f.Type, f.PURL}
	installed := []string{f.Version}
	var as *matchedPackage
	if len(matched) > 0 {
		installed = installed[:0]
		for _, m := range matched {
			installed = append(installed, m.Version)
		}
		if len(matched) == 1 && (matched[0].Name != f.Package || matched[0].Version != f.Version) {
			as = &matched[0]
		}
	}
	fixes, reason := fixesAbove(installed, fixedIn, f.Type)
	a.findings[key] = append(a.findings[key], fixPlanFinding{workload: w, finding: f, fixes: fixes, reason: reason, matched: as, several: several, fixedIn: fixedIn})
}

// findingMatchKey identifies a match within a report: its CVE and package.
func findingMatchKey(f prioritize.Finding) [5]string {
	return [5]string{f.ID, f.Package, f.Version, f.Type, f.PURL}
}

// searchedByScope holds, per image (reportScope) and per CVE and package, the
// packages grype searched the database with, from the matches' searchedBy.
type searchedByScope map[string]map[[5]string][]matchedPackage

// searchedPackages reads the searchedBy of every match of the reports. It is
// kept per image, since two images can have the same package matched on
// different source versions.
func searchedPackages(manifests []storagev1beta1.VulnerabilityManifest) searchedByScope {
	out := searchedByScope{}
	for i := range manifests {
		scope := reportScope(&manifests[i])
		for _, m := range manifests[i].Spec.Payload.Matches {
			key := [5]string{m.Vulnerability.ID, m.Artifact.Name, m.Artifact.Version, string(m.Artifact.Type), m.Artifact.PURL}
			for _, d := range m.MatchDetails {
				var by struct {
					Package matchedPackage `json:"package"`
				}
				if json.Unmarshal(d.SearchedBy, &by) != nil || by.Package.Version == "" {
					continue
				}
				if out[scope] == nil {
					out[scope] = map[[5]string][]matchedPackage{}
				}
				if !slices.Contains(out[scope][key], by.Package) {
					out[scope][key] = append(out[scope][key], by.Package)
				}
			}
		}
	}
	return out
}

// lookup gives the searched packages of a finding, from the reports of its
// container (scopes) only.
func (s searchedByScope) lookup(scopes []string, f prioritize.Finding) []matchedPackage {
	key := findingMatchKey(f)
	var out []matchedPackage
	for _, scope := range slices.Compact(slices.Sorted(slices.Values(scopes))) {
		for _, p := range s[scope][key] {
			if !slices.Contains(out, p) {
				out = append(out, p)
			}
		}
	}
	return out
}

// fixesAbove gives a finding's fixed versions (FixedIn joins them with ", ")
// that are above the installed version, lowest first: a finding can list
// fixes for several release lines, and a version at or below the installed
// one is not an upgrade. With several installed versions (the versions grype
// matched the CVE on), a fix must be above each of them. Without one, it says
// why.
func fixesAbove(installed []string, fixedIn, pkgType string) ([]*version.Version, string) {
	format := grypepkg.VersionFormat(grypepkg.Package{Type: syftpkg.Type(pkgType)})
	var out []*version.Version
fixes:
	for _, raw := range strings.Split(fixedIn, ", ") {
		if raw == "" {
			continue
		}
		v := version.New(raw, format)
		for _, in := range installed {
			above, err := v.Compare(version.New(in, format))
			if err != nil {
				return nil, unresolvedUncomparable
			}
			if above <= 0 {
				continue fixes
			}
		}
		out = append(out, v)
	}
	if len(out) == 0 {
		return nil, unresolvedNoneAbove
	}
	var cmpErr error
	slices.SortStableFunc(out, func(x, y *version.Version) int {
		c, err := x.Compare(y)
		if err != nil {
			cmpErr = err
		}
		return c
	})
	if cmpErr != nil {
		return nil, unresolvedUncomparable
	}
	return slices.CompactFunc(out, func(x, y *version.Version) bool { return x.Raw == y.Raw }), ""
}

// fixesFinding tells whether upgrading to v is known to fix a finding whose
// fixed versions above the installed one are fixes (lowest first), one per
// release line. v fixes it when v is one of them, is at or above all of
// them, or is on the release line of the nearest fix below it: v shares more
// leading numbers with that fix than with the nearest fix above it. So with
// fixes 1.26.10 and 1.27.3, 1.26.11 is fixed; with fixes 20.20.2, 22.22.2 and
// 24.14.1, 22.23.5 is fixed (node's release lines are its major versions);
// with fixes 1.2.5 and 1.3.1, 1.3.0 is not, since it is on the 1.3 line, which
// 1.3.1 fixes. When v is as close to both, or its numbers cannot be read, it
// is not known to be fixed.
func fixesFinding(v *version.Version, fixes []*version.Version) (bool, error) {
	var below, above *version.Version
	for _, f := range fixes {
		if f.Raw == v.Raw {
			return true, nil
		}
		c, err := f.Compare(v)
		if err != nil {
			return false, err
		}
		if c > 0 {
			above = f
			break
		}
		below = f
	}
	switch {
	case above == nil:
		return true, nil
	case below == nil:
		return false, nil
	}
	parts := versionNumbers(v.Raw)
	return sharedNumbers(parts, versionNumbers(below.Raw)) > sharedNumbers(parts, versionNumbers(above.Raw)), nil
}

// versionNumbers gives the numbers of a version, in order, as versionReleaseLine
// reads it (without a Debian epoch or a leading v or go): 3.0.22-1~deb12u2 is
// 3 0 22 1 12 2.
func versionNumbers(raw string) []string {
	return strings.FieldsFunc(versionReleaseLine(raw), func(r rune) bool { return r < '0' || r > '9' })
}

// sharedNumbers counts the leading numbers two versions have in common.
func sharedNumbers(a, b []string) int {
	n := 0
	for n < len(a) && n < len(b) && strings.TrimLeft(a[n], "0") == strings.TrimLeft(b[n], "0") {
		n++
	}
	return n
}

// pickFix is the lowest of the findings' fixed versions that is known to fix
// every one of them (fixesFinding); ok is false when the versions cannot be
// compared. The highest fix of all always qualifies, so with comparable
// versions there is one.
func pickFix(findings []fixPlanFinding) (*version.Version, bool) {
	// Workloads share findings of an image, so a version is a candidate once.
	var candidates []*version.Version
	seen := map[string]bool{}
	for _, pf := range findings {
		for _, v := range pf.fixes {
			if !seen[v.Raw] {
				seen[v.Raw] = true
				candidates = append(candidates, v)
			}
		}
	}
	var cmpErr error
	slices.SortStableFunc(candidates, func(x, y *version.Version) int {
		c, err := x.Compare(y)
		if err != nil {
			cmpErr = err
		}
		return c
	})
	if cmpErr != nil {
		return nil, false
	}
candidates:
	for _, v := range candidates {
		for _, pf := range findings {
			ok, err := fixesFinding(v, pf.fixes)
			if err != nil {
				return nil, false
			}
			if !ok {
				continue candidates
			}
		}
		return v, true
	}
	return nil, false
}

// finish decides, per package, which findings a known upgrade clears, works
// out what the action removes, and lists its packages and workloads in a
// fixed order.
func (a *fixPlanAction) finish(byWorkload map[vulnexposure.Workload]*prioritize.RankedWorkload, topPackages int) {
	var packages []*fixPlanPackage
	var unresolved []*fixPlanUnresolved
	for key, fs := range a.findings {
		var resolved, left []fixPlanFinding
		for _, pf := range fs {
			if len(pf.fixes) > 0 {
				resolved = append(resolved, pf)
			} else {
				left = append(left, pf)
			}
		}
		if len(resolved) > 0 {
			if best, ok := pickFix(resolved); ok {
				p := &fixPlanPackage{Name: key[0], Version: key[1], Type: key[2], PURL: key[3], FixVersion: best.Raw, MatchedAs: resolved[0].matched, cves: map[string]vulnexposure.Severity{}}
				for _, pf := range resolved {
					if pf.matched == nil || p.MatchedAs == nil || *pf.matched != *p.MatchedAs {
						// The CVEs were matched on different packages:
						// name none rather than one.
						p.MatchedAs = nil
					}
					sev := vulnexposure.ParseSeverity(pf.finding.Severity)
					p.cves[pf.finding.ID] = max(p.cves[pf.finding.ID], sev)
					p.worst = max(p.worst, sev)
					a.worst = max(a.worst, sev)
					if pf.several {
						continue
					}
					if a.cleared[pf.workload] == nil {
						a.cleared[pf.workload] = map[*prioritize.ScoredFinding]bool{}
					}
					a.cleared[pf.workload][pf.finding] = true
				}
				p.CVEs, p.CVEsTotal = listCVEs(p.cves)
				packages = append(packages, p)
			} else {
				for i := range resolved {
					resolved[i].reason = unresolvedUncomparable
				}
				left = append(left, resolved...)
			}
		}
		// The findings without a known upgrade, one entry per reason.
		byReason := map[string]*fixPlanUnresolved{}
		for _, pf := range left {
			a.unresolved++
			u := byReason[pf.reason]
			if u == nil {
				u = &fixPlanUnresolved{Name: key[0], Version: key[1], Type: key[2], PURL: key[3], Reason: pf.reason, cves: map[string]vulnexposure.Severity{}}
				byReason[pf.reason] = u
				unresolved = append(unresolved, u)
			}
			sev := vulnexposure.ParseSeverity(pf.finding.Severity)
			u.cves[pf.finding.ID] = max(u.cves[pf.finding.ID], sev)
			u.worst = max(u.worst, sev)
			for _, v := range strings.Split(pf.fixedIn, ", ") {
				if v != "" && !slices.Contains(u.FixedIn, v) {
					u.FixedIn = append(u.FixedIn, v)
				}
			}
		}
	}
	for _, u := range unresolved {
		slices.Sort(u.FixedIn)
		u.CVEs, u.CVEsTotal = listCVEs(u.cves)
	}

	a.Clears.BySeverity = map[string]int{}
	for w, runs := range a.touched {
		cleared := a.cleared[w]
		rw := byWorkload[w]
		after, best := 0, 0
		for j := range rw.TopFindings {
			f := &rw.TopFindings[j]
			if cleared[f] {
				best = max(best, f.Score)
				sev := vulnexposure.ParseSeverity(f.Severity)
				a.Clears.Findings++
				a.Clears.BySeverity[sev.String()]++
				if f.Loaded == prioritize.LoadedYes {
					a.Clears.Loaded++
					if sev >= vulnexposure.SeverityHigh {
						a.Clears.LoadedCriticalHigh++
					}
				}
				continue
			}
			after = max(after, f.Score)
		}
		// A workload that runs the image stays listed when nothing of it is
		// cleared: its score_after then equals its score_before.
		containers := runs
		names := slices.Sorted(maps.Keys(containers))
		var unverifiedNames []string
		for c := range a.imageUnverified[w] {
			if containers[c] {
				unverifiedNames = append(unverifiedNames, c)
			}
		}
		slices.Sort(unverifiedNames)
		var runsNow map[string]string
		for c, img := range a.runsNow[w] {
			if containers[c] {
				if runsNow == nil {
					runsNow = map[string]string{}
				}
				runsNow[c] = img
			}
		}
		a.Workloads = append(a.Workloads, fixPlanWorkload{Namespace: w.Namespace, Kind: w.Kind, Name: w.Name, Containers: names, ScoreBefore: rw.Score, ScoreAfter: after, RunsNow: runsNow, ImageUnverified: unverifiedNames})
		a.ScoreCleared += best
	}
	slices.SortFunc(a.Workloads, func(x, y fixPlanWorkload) int {
		return cmp.Or(cmp.Compare(y.ScoreBefore, x.ScoreBefore), cmp.Compare(x.Namespace, y.Namespace), cmp.Compare(x.Kind, y.Kind), cmp.Compare(x.Name, y.Name))
	})

	slices.SortFunc(packages, func(x, y *fixPlanPackage) int {
		return cmp.Or(
			cmp.Compare(y.worst, x.worst),
			cmp.Compare(y.CVEsTotal, x.CVEsTotal),
			cmp.Compare(x.Name, y.Name), cmp.Compare(x.Version, y.Version), cmp.Compare(x.Type, y.Type), cmp.Compare(x.PURL, y.PURL),
		)
	})
	a.PackagesTot = len(packages)
	a.Packages = packages[:min(len(packages), topPackages)]
	slices.SortFunc(unresolved, func(x, y *fixPlanUnresolved) int {
		return cmp.Or(
			cmp.Compare(y.worst, x.worst),
			cmp.Compare(y.CVEsTotal, x.CVEsTotal),
			cmp.Compare(x.Name, y.Name), cmp.Compare(x.Version, y.Version), cmp.Compare(x.Type, y.Type), cmp.Compare(x.PURL, y.PURL),
			cmp.Compare(x.Reason, y.Reason),
		)
	})
	a.UnresolvedTot = len(unresolved)
	a.Unresolved = unresolved[:min(len(unresolved), topPackages)]
}

// listCVEs lists up to fixPlanListedCVEs of the IDs, most severe first, then
// by ID, and counts them all.
func listCVEs(cves map[string]vulnexposure.Severity) ([]string, int) {
	ids := slices.Collect(maps.Keys(cves))
	slices.SortFunc(ids, func(x, y string) int {
		return cmp.Or(cmp.Compare(cves[y], cves[x]), cmp.Compare(x, y))
	})
	return ids[:min(len(ids), fixPlanListedCVEs)], len(ids)
}
