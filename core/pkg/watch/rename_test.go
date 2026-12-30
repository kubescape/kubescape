package watch

import (
	"encoding/json"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestObjectKeyString(t *testing.T) {
	key := objectKey{
		apiVersion: "apps/v1",
		namespace:  "prod",
		kind:       "Deployment",
		name:       "web",
	}
	assert.Equal(t, "apps/v1/prod/Deployment/web", key.String())
}

func TestKeyOfObject(t *testing.T) {
	tests := []struct {
		name   string
		object map[string]any
		want   objectKey
	}{
		{
			name: "namespaced Kubernetes object",
			object: map[string]any{
				"apiVersion": "apps/v1",
				"kind":       "Deployment",
				"metadata": map[string]any{
					"name":      "web",
					"namespace": "prod",
				},
			},
			want: objectKey{apiVersion: "apps/v1", namespace: "prod", kind: "Deployment", name: "web"},
		},
		{
			name: "cluster-scoped object uses emptyNamespace placeholder",
			object: map[string]any{
				"apiVersion": "rbac.authorization.k8s.io/v1",
				"kind":       "ClusterRole",
				"metadata": map[string]any{
					"name": "reader",
				},
			},
			want: objectKey{apiVersion: "rbac.authorization.k8s.io/v1", namespace: emptyNamespace, kind: "ClusterRole", name: "reader"},
		},
		{
			name: "synthetic object without metadata reads top-level name and namespace",
			object: map[string]any{
				"kind":      "User",
				"name":      "alice",
				"namespace": "team-a",
			},
			want: objectKey{apiVersion: "", namespace: "team-a", kind: "User", name: "alice"},
		},
		{
			name: "synthetic object without namespace uses emptyNamespace placeholder",
			object: map[string]any{
				"kind": "User",
				"name": "bob",
			},
			want: objectKey{apiVersion: "", namespace: emptyNamespace, kind: "User", name: "bob"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, keyOfObject(tt.object))
		})
	}
}

func TestKeyOfIdentity(t *testing.T) {
	tests := []struct {
		name     string
		identity string
		wantKey  objectKey
		wantOK   bool
	}{
		{
			name:     "standard file-backed identity",
			identity: "deploy/app.yaml::apps/v1::prod::Deployment::web",
			wantKey:  objectKey{apiVersion: "apps/v1", namespace: "prod", kind: "Deployment", name: "web"},
			wantOK:   true,
		},
		{
			name:     "file path containing separator still parses trailing four segments",
			identity: "dir::v1/app.yaml::apps/v1::default::Deployment::api",
			wantKey:  objectKey{apiVersion: "apps/v1", namespace: "default", kind: "Deployment", name: "api"},
			wantOK:   true,
		},
		{
			name:     "related object identity",
			identity: relatedPrefix + "prod::RoleBinding::editors::deploy/rbac.yaml",
			wantKey:  objectKey{namespace: "prod", kind: "RoleBinding", name: "editors"},
			wantOK:   true,
		},
		{
			name:     "malformed standard identity with too few segments",
			identity: "apps/v1::prod::Deployment::web",
			wantOK:   false,
		},
		{
			name:     "malformed related identity with too few segments",
			identity: relatedPrefix + "prod::RoleBinding::editors",
			wantOK:   false,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := keyOfIdentity(tt.identity)
			assert.Equal(t, tt.wantOK, ok)
			assert.Equal(t, tt.wantKey, got)
		})
	}
}

func TestWithoutSourcePath(t *testing.T) {
	original := map[string]any{
		"apiVersion": "v1",
		"kind":       "ConfigMap",
		"sourcePath": "old/cm.yaml:1",
		"data":       map[string]any{"k": "v"},
	}

	stripped := withoutSourcePath(original)
	assert.NotContains(t, stripped, "sourcePath")
	assert.Equal(t, "ConfigMap", stripped["kind"])
	assert.Equal(t, "old/cm.yaml:1", original["sourcePath"], "original map must not be mutated")
}

func TestContentFingerprint(t *testing.T) {
	t.Run("ignores top-level sourcePath", func(t *testing.T) {
		a := map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"sourcePath": "a.yaml:1",
			"metadata":   map[string]any{"name": "cfg", "namespace": "default"},
			"data":       map[string]any{"mode": "strict"},
		}
		b := map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"sourcePath": "moved/b.yaml:12",
			"metadata":   map[string]any{"name": "cfg", "namespace": "default"},
			"data":       map[string]any{"mode": "strict"},
		}

		fpA, err := contentFingerprint(a)
		require.NoError(t, err)
		fpB, err := contentFingerprint(b)
		require.NoError(t, err)
		assert.Len(t, fpA, 64)
		assert.Equal(t, fpA, fpB)
	})

	t.Run("differs when content changes", func(t *testing.T) {
		a := map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata":   map[string]any{"name": "cfg"},
			"data":       map[string]any{"k": "v1"},
		}
		b := map[string]any{
			"apiVersion": "v1",
			"kind":       "ConfigMap",
			"metadata":   map[string]any{"name": "cfg"},
			"data":       map[string]any{"k": "v2"},
		}

		fpA, err := contentFingerprint(a)
		require.NoError(t, err)
		fpB, err := contentFingerprint(b)
		require.NoError(t, err)
		assert.NotEqual(t, fpA, fpB)
	})

	t.Run("strips sourcePath inside relatedObjects slice and map for synthetic objects", func(t *testing.T) {
		sliceA := map[string]any{
			"kind": "User",
			"name": "alice",
			"relatedObjects": []any{
				map[string]any{"kind": "RoleBinding", "sourcePath": "a/rbac.yaml:1", "name": "rb"},
			},
		}
		sliceB := map[string]any{
			"kind": "User",
			"name": "alice",
			"relatedObjects": []any{
				map[string]any{"kind": "RoleBinding", "sourcePath": "b/rbac.yaml:9", "name": "rb"},
			},
		}
		fpA, err := contentFingerprint(sliceA)
		require.NoError(t, err)
		fpB, err := contentFingerprint(sliceB)
		require.NoError(t, err)
		assert.Equal(t, fpA, fpB)

		mapA := map[string]any{
			"kind":           "User",
			"name":           "alice",
			"relatedObjects": map[string]any{"kind": "RoleBinding", "sourcePath": "a.yaml:1"},
		}
		mapB := map[string]any{
			"kind":           "User",
			"name":           "alice",
			"relatedObjects": map[string]any{"kind": "RoleBinding", "sourcePath": "b.yaml:2"},
		}
		fpMapA, err := contentFingerprint(mapA)
		require.NoError(t, err)
		fpMapB, err := contentFingerprint(mapB)
		require.NoError(t, err)
		assert.Equal(t, fpMapA, fpMapB)
	})

	t.Run("returns error for unmarshalable value", func(t *testing.T) {
		_, err := contentFingerprint(map[string]any{
			"bad": func() {},
		})
		require.Error(t, err)
		assert.Contains(t, err.Error(), "encode the resource")
	})
}

func TestDetectRenames(t *testing.T) {
	webKey := objectKey{apiVersion: "apps/v1", namespace: "default", kind: "Deployment", name: "web"}
	apiKey := objectKey{apiVersion: "apps/v1", namespace: "default", kind: "Deployment", name: "api"}

	t.Run("skips detection when base or head has unidentified resources", func(t *testing.T) {
		for _, tc := range []struct {
			name             string
			baseUnid, headUn bool
		}{
			{name: "base unidentified", baseUnid: true},
			{name: "head unidentified", headUn: true},
		} {
			t.Run(tc.name, func(t *testing.T) {
				base := &snapshot{unidentified: tc.baseUnid, infos: map[string]resourceInfo{"old/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-web"}}, keys: map[objectKey]int{webKey: 1}}
				head := &snapshot{unidentified: tc.headUn, infos: map[string]resourceInfo{"new/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-web"}}, keys: map[objectKey]int{webKey: 1}}

				renames, warnings := detectRenames(base, head)
				assert.Nil(t, renames)
				require.Len(t, warnings, 1)
				assert.Contains(t, warnings[0], "could not be identified")
			})
		}
	})

	t.Run("skips detection when manifests were skipped", func(t *testing.T) {
		for _, tc := range []struct {
			name                  string
			baseSkipped, headSkip bool
			wantPhrase            string
		}{
			{name: "base only", baseSkipped: true, wantPhrase: "in the base scan"},
			{name: "head only", headSkip: true, wantPhrase: "in the head scan"},
			{name: "both scans", baseSkipped: true, headSkip: true, wantPhrase: "in the base and head scan"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				base := &snapshot{skippedManifests: tc.baseSkipped, infos: map[string]resourceInfo{"old/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-web"}}, keys: map[objectKey]int{webKey: 1}}
				head := &snapshot{skippedManifests: tc.headSkip, infos: map[string]resourceInfo{"new/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-web"}}, keys: map[objectKey]int{webKey: 1}}

				renames, warnings := detectRenames(base, head)
				assert.Nil(t, renames)
				require.Len(t, warnings, 1)
				assert.Contains(t, warnings[0], tc.wantPhrase)
			})
		}
	})

	t.Run("detects clean unique renames sorted by From identity", func(t *testing.T) {
		base := &snapshot{
			infos: map[string]resourceInfo{
				"old/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-web"},
				"old/api.yaml::apps/v1::default::Deployment::api": {key: apiKey, fingerprint: "fp-api"},
			},
			keys: map[objectKey]int{webKey: 1, apiKey: 1},
		}
		head := &snapshot{
			infos: map[string]resourceInfo{
				"new/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-web"},
				"new/api.yaml::apps/v1::default::Deployment::api": {key: apiKey, fingerprint: "fp-api"},
			},
			keys: map[objectKey]int{webKey: 1, apiKey: 1},
		}

		renames, warnings := detectRenames(base, head)
		assert.Empty(t, warnings)
		assert.Equal(t, []Rename{
			{From: "old/api.yaml::apps/v1::default::Deployment::api", To: "new/api.yaml::apps/v1::default::Deployment::api"},
			{From: "old/web.yaml::apps/v1::default::Deployment::web", To: "new/web.yaml::apps/v1::default::Deployment::web"},
		}, renames)
	})

	t.Run("does not pair when content changed along with file move", func(t *testing.T) {
		base := &snapshot{
			infos: map[string]resourceInfo{
				"old/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-v1"},
			},
			keys: map[objectKey]int{webKey: 1},
		}
		head := &snapshot{
			infos: map[string]resourceInfo{
				"new/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-v2"},
			},
			keys: map[objectKey]int{webKey: 1},
		}

		renames, warnings := detectRenames(base, head)
		assert.Empty(t, renames)
		assert.Empty(t, warnings)
	})

	t.Run("warns and refuses rename when multiple matching candidates appear", func(t *testing.T) {
		base := &snapshot{
			infos: map[string]resourceInfo{
				"old/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-web"},
			},
			keys: map[objectKey]int{webKey: 1},
		}
		head := &snapshot{
			infos: map[string]resourceInfo{
				"b/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-web"},
				"a/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-web"},
			},
			keys: map[objectKey]int{webKey: 2},
		}

		renames, warnings := detectRenames(base, head)
		assert.Empty(t, renames)
		require.Len(t, warnings, 1)
		assert.Contains(t, warnings[0], "2 resource(s) with the same name and content appear")
		assert.Contains(t, warnings[0], "a/web.yaml::apps/v1::default::Deployment::web, b/web.yaml::apps/v1::default::Deployment::web")
	})

	t.Run("warns and refuses rename when head has multiple resources with same key", func(t *testing.T) {
		existingID := "keep/web.yaml::apps/v1::default::Deployment::web"
		base := &snapshot{
			infos: map[string]resourceInfo{
				"old/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-web"},
			},
			keys: map[objectKey]int{webKey: 1},
		}
		head := &snapshot{
			infos: map[string]resourceInfo{
				existingID: {key: webKey, fingerprint: "fp-other"},
				"new/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-web"},
			},
			keys: map[objectKey]int{webKey: 2},
		}

		renames, warnings := detectRenames(base, head)
		assert.Empty(t, renames)
		require.Len(t, warnings, 1)
		assert.Contains(t, warnings[0], "among 1 and 2 resources of that name")
	})

	t.Run("warns and refuses rename when base has multiple resources with same key", func(t *testing.T) {
		base := &snapshot{
			infos: map[string]resourceInfo{
				"old/web.yaml::apps/v1::default::Deployment::web":  {key: webKey, fingerprint: "fp-web"},
				"keep/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-other"},
			},
			keys: map[objectKey]int{webKey: 2},
		}
		head := &snapshot{
			infos: map[string]resourceInfo{
				"new/web.yaml::apps/v1::default::Deployment::web": {key: webKey, fingerprint: "fp-web"},
			},
			keys: map[objectKey]int{webKey: 1},
		}

		renames, warnings := detectRenames(base, head)
		assert.Empty(t, renames)
		require.Len(t, warnings, 1)
		assert.Contains(t, warnings[0], "among 2 and 1 resources of that name")
	})
}

func TestNewSnapshot(t *testing.T) {
	t.Run("populates infos, keys, and onlyPolicyFallback from valid report", func(t *testing.T) {
		report, err := json.Marshal(map[string]any{
			"scanCoverage": map[string]any{
				"policyDegradations": []any{
					map[string]any{"component": "controlInputs", "reason": "loaded from cache"},
				},
			},
			"resources": []any{
				map[string]any{
					"resourceID": "path=1/web",
					"source":     map[string]any{"relativePath": "deploy/web.yaml"},
					"object": map[string]any{
						"apiVersion": "apps/v1",
						"kind":       "Deployment",
						"metadata":   map[string]any{"name": "web", "namespace": "default"},
					},
				},
			},
			"results": []any{},
		})
		require.NoError(t, err)

		snap, err := newSnapshot(report)
		require.NoError(t, err)
		assert.True(t, snap.onlyPolicyFallback)
		assert.False(t, snap.skippedManifests)
		assert.False(t, snap.unidentified)

		wantID := "deploy/web.yaml::apps/v1::default::Deployment::web"
		wantKey := objectKey{apiVersion: "apps/v1", namespace: "default", kind: "Deployment", name: "web"}
		require.Contains(t, snap.infos, wantID)
		assert.Equal(t, wantKey, snap.infos[wantID].key)
		assert.Equal(t, 1, snap.keys[wantKey])
	})

	t.Run("marks skippedManifests and clears onlyPolicyFallback when manifests were skipped", func(t *testing.T) {
		report, err := json.Marshal(map[string]any{
			"scanCoverage": map[string]any{
				"policyDegradations": []any{
					map[string]any{"component": "controlInputs", "reason": "loaded from cache"},
				},
				"skippedManifests": []any{
					map[string]any{"path": "broken.yaml", "reason": "yaml parse error"},
				},
			},
			"resources": []any{},
			"results":   []any{},
		})
		require.NoError(t, err)

		snap, err := newSnapshot(report)
		require.NoError(t, err)
		assert.True(t, snap.skippedManifests)
		assert.False(t, snap.onlyPolicyFallback)
	})

	t.Run("marks unidentified when an original resource cannot be given a stable identity", func(t *testing.T) {
		report, err := json.Marshal(map[string]any{
			"resources": []any{
				map[string]any{
					"resourceID": "opaque-1",
					"object":     map[string]any{"foo": "bar"},
				},
			},
			"results": []any{},
		})
		require.NoError(t, err)

		snap, err := newSnapshot(report)
		require.NoError(t, err)
		assert.True(t, snap.unidentified)
	})

	t.Run("returns error for invalid JSON", func(t *testing.T) {
		_, err := newSnapshot([]byte("{not valid json"))
		require.Error(t, err)
	})
}
