package attackscenario

import (
	"strings"
	"testing"
)

func TestBuiltinCatalogFactsAndBindingsAreWiredToRuntime(t *testing.T) {
	definitions, err := Load()
	if err != nil {
		t.Fatal(err)
	}
	if len(definitions) != 29 {
		t.Fatalf("built-in definitions = %d, want 29", len(definitions))
	}
	runtime := newFullRuntime(testSession())
	for _, definition := range definitions {
		t.Run(definition.Name, func(t *testing.T) {
			facts := map[string]struct{}{}
			for _, step := range definition.Steps {
				collectCatalogFacts(step.Require, facts)
			}
			for _, exclude := range definition.Exclude {
				collectCatalogFacts(exclude, facts)
			}
			for fact := range facts {
				if strings.HasPrefix(fact, "external.") || strings.HasPrefix(fact, "heuristic.") {
					continue
				}
				result := runtime.Evaluate(fact, map[string]any{})
				if result.Reason == "fact_unsupported" {
					t.Fatalf("fact %q has no runtime provider", fact)
				}
			}
			for binding, specification := range definition.Bind {
				if specification.From == "" {
					continue
				}
				domain := runtime.Domain(specification.From, 1)
				if domain.Reason == "binding_source_unsupported:"+specification.From {
					t.Fatalf("binding %q source %q has no runtime domain", binding, specification.From)
				}
			}
		})
	}
}

func collectCatalogFacts(value any, facts map[string]struct{}) {
	switch value := value.(type) {
	case map[string]any:
		if fact, ok := value["fact"].(string); ok && fact != "" {
			facts[fact] = struct{}{}
		}
		for _, child := range value {
			collectCatalogFacts(child, facts)
		}
	case []any:
		for _, child := range value {
			collectCatalogFacts(child, facts)
		}
	}
}
