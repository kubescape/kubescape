package printer

import (
	"fmt"
	"sort"
	"strings"

	"github.com/jwalton/gchalk"
	"github.com/kubescape/go-logger"
	"github.com/kubescape/go-logger/helpers"
	"github.com/kubescape/kubescape/v4/core/cautils"
	"github.com/kubescape/kubescape/v4/core/pkg/resultshandling/gotree"
	"github.com/kubescape/opa-utils/reporthandling/apis"
	"github.com/kubescape/opa-utils/reporthandling/attacktrack/v1alpha1"
	"github.com/kubescape/opa-utils/reporthandling/results/v1/prioritization"
)

const TOP_RESOURCE_COUNT = 15
const TOP_VECTOR_COUNT = 10

/* unused for now
func (prettyPrinter *PrettyPrinter) printAttackTreeNode(node v1alpha1.IAttackTrackStep, depth int) {
	prefix := strings.Repeat("\t", depth)
	text := prefix + node.GetName() + "\n"
	if len(node.GetControls()) > 0 {
		color.Red(text)
	} else {
		color.Green(text)
	}

	for i := 0; i < node.Length(); i++ {
		prettyPrinter.printAttackTreeNode(node.SubStepAt(i), depth+1)
	}
}
*/

func (prettyPrinter *PrettyPrinter) createFailedControlList(node v1alpha1.IAttackTrackStep) string {
	var r string
	for i, control := range node.GetControls() {
		if i == 0 {
			r = control.GetControlId()
		} else {
			r = fmt.Sprintf("%s, %s", r, control.GetControlId())
		}
	}
	return r
}

func (prettyPrinter *PrettyPrinter) buildTreeFromAttackTrackStep(tree gotree.Tree, node v1alpha1.IAttackTrackStep) gotree.Tree {
	nodeName := node.GetName()
	if len(node.GetControls()) > 0 {
		nodeName = gchalk.WithRed().Bold(nodeName)
	}

	controlText := prettyPrinter.createFailedControlList(node)
	if len(controlText) > 0 {
		controlText = gchalk.WithWhite().Dim(fmt.Sprintf(" (%s)", controlText))
	}

	subTree := gotree.New(nodeName + controlText)
	for i := 0; i < node.Length(); i++ {
		subTree.AddTree(prettyPrinter.buildTreeFromAttackTrackStep(tree, node.SubStepAt(i)))
	}

	if tree == nil {
		return subTree
	}

	tree.AddTree(subTree)
	return tree
}

func (prettyPrinter *PrettyPrinter) printResourceAttackGraph(attackTrack v1alpha1.IAttackTrack) {
	fmt.Fprintf(prettyPrinter.writer, "Attack Track: %s\n", attackTrack.GetName())
	tree := prettyPrinter.buildTreeFromAttackTrackStep(nil, attackTrack.GetData())
	fmt.Fprintln(prettyPrinter.writer, tree.Print())
}

func (prettyPrinter *PrettyPrinter) printAttackTracks(opaSessionObj *cautils.OPASessionObj) {
	if !prettyPrinter.printAttackTree || opaSessionObj.ResourceAttackTracks == nil {
		return
	}

	// check if counters are set in env vars and use them, otherwise use default values
	topResourceCount, _ := cautils.ParseIntEnvVar("ATTACK_TREE_TOP_RESOURCES", TOP_RESOURCE_COUNT)
	topVectorCount, _ := cautils.ParseIntEnvVar("ATTACK_TREE_TOP_VECTORS", TOP_VECTOR_COUNT)

	prioritizedResources := opaSessionObj.ResourcesPrioritized
	resourceToAttackTrack := opaSessionObj.ResourceAttackTracks

	resources := make([]prioritization.PrioritizedResource, 0, len(prioritizedResources))
	for _, value := range prioritizedResources {
		resources = append(resources, value)
	}

	// ResourcesPrioritized is a map, so the slice above starts in random order
	// and the score sort below is not stable. Break score ties on the resource
	// ID, as SetTopWorkloads does, so equal-scoring resources keep the same
	// order - and are the same top-N resources - on every run.
	sort.Slice(resources, func(i, j int) bool {
		if resources[i].Score == resources[j].Score {
			return resources[i].ResourceID < resources[j].ResourceID
		}
		return resources[i].Score > resources[j].Score
	})

	printedCount := 0
	for _, resource := range resources {
		if printedCount >= topResourceCount {
			break
		}

		resourceObj, ok := opaSessionObj.GetResource(resource.ResourceID)
		if !ok || resourceObj == nil {
			logger.L().Debug("resource missing from AllResources, skipping",
				helpers.String("resourceID", resource.ResourceID))
			continue
		}

		fmt.Fprintf(prettyPrinter.writer, "\n%s\n", getSeparator("^"))
		fmt.Fprintf(prettyPrinter.writer, "Name: %s\n", sanitizeText(resourceDisplayName(resourceObj)))
		fmt.Fprintf(prettyPrinter.writer, "Kind: %s\n", sanitizeText(resourceObj.GetKind()))
		fmt.Fprintf(prettyPrinter.writer, "Namespace: %s\n\n", sanitizeText(resourceObj.GetNamespace()))

		fmt.Fprintf(prettyPrinter.writer, "Score: %.2f\n", resource.Score)
		fmt.Fprintf(prettyPrinter.writer, "Severity: %s\n", apis.SeverityNumberToString(resource.Severity))
		fmt.Fprintf(prettyPrinter.writer, "Total vectors: %v\n\n", len(resource.PriorityVector))

		for _, attackTrack := range resourceToAttackTrack[resource.ResourceID] {
			prettyPrinter.printResourceAttackGraph(attackTrack)
		}

		vectors := make([]prioritization.ControlsVector, len(resource.PriorityVector))
		copy(vectors, resource.PriorityVector)
		sort.Slice(vectors, func(x, y int) bool {
			if vectors[x].Score != vectors[y].Score {
				return vectors[x].Score > vectors[y].Score
			}
			if vectors[x].Severity != vectors[y].Severity {
				return vectors[x].Severity > vectors[y].Severity
			}
			if vectors[x].AttackTrackName != vectors[y].AttackTrackName {
				return vectors[x].AttackTrackName < vectors[y].AttackTrackName
			}
			return formatPriorityVectorControls(vectors[x].ListControls()) < formatPriorityVectorControls(vectors[y].ListControls())
		})

		for j := 0; j < topVectorCount && j < len(vectors); j++ {
			priorityVector := vectors[j]

			fmt.Fprintf(prettyPrinter.writer, "%v) [%.2f] [Severity: %v] [Attack Track: %v]: %v \n", j+1, priorityVector.Score, apis.SeverityNumberToString(priorityVector.Severity), priorityVector.AttackTrackName, formatPriorityVectorControls(priorityVector.ListControls()))
		}
		printedCount++
	}
}

func formatPriorityVectorControls(controls []prioritization.PriorityVectorControl) string {
	vectorStrings := make([]string, 0, len(controls))
	for _, controlId := range controls {
		vectorStrings = append(vectorStrings, fmt.Sprintf("%s (%s)", controlId.Category, controlId.ControlID))
	}
	return strings.Join(vectorStrings, " -> ")
}
