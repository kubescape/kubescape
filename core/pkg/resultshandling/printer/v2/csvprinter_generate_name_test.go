package printer

import (
	"context"
	"encoding/csv"
	"os"
	"path/filepath"
	"sort"
	"testing"

	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// csvResourceNames prints session as CSV and returns the Resource Name of
// every row, sorted.
func csvResourceNames(t *testing.T, files map[string]string) []string {
	t.Helper()
	session := loadedFileScanSession(t, files)

	path := filepath.Join(t.TempDir(), "report.csv")
	out, err := os.Create(path)
	require.NoError(t, err)
	cp := NewCsvPrinter(false)
	cp.writer = out
	require.NoError(t, cp.ActionPrint(context.Background(), session, nil))
	cp.CloseWriter()

	in, err := os.Open(path)
	require.NoError(t, err)
	defer in.Close()
	records, err := csv.NewReader(in).ReadAll()
	require.NoError(t, err)
	require.NotEmpty(t, records)
	require.Equal(t, "Resource Name", records[0][4])

	names := make([]string, 0, len(records)-1)
	for _, row := range records[1:] {
		names = append(names, row[4])
	}
	sort.Strings(names)
	return names
}

func generateNameJob(metadata string) string {
	return `apiVersion: batch/v1
kind: Job
metadata:
` + metadata + `
spec:
  template:
    spec:
      restartPolicy: Never
      containers:
        - {name: c, image: busybox, securityContext: {privileged: true}}
`
}

// A resource with only a generateName is named by it, as in the other reports,
// so two such Jobs are not two identical rows.
func TestActionPrint_Csv_GenerateNameOnly(t *testing.T) {
	migrate := generateNameJob("  generateName: migrate-\n  namespace: dev")
	seed := generateNameJob("  generateName: seed-\n  namespace: dev")

	tests := []struct {
		name  string
		files map[string]string
		want  []string
	}{
		{
			name:  "two documents",
			files: map[string]string{"jobs.yaml": migrate + "---\n" + seed},
			want:  []string{"migrate-*", "seed-*"},
		},
		{
			name:  "two documents in the other order",
			files: map[string]string{"jobs.yaml": seed + "---\n" + migrate},
			want:  []string{"migrate-*", "seed-*"},
		},
		{
			name: "items of a List",
			files: map[string]string{"list.yaml": `apiVersion: v1
kind: List
items:
  - apiVersion: batch/v1
    kind: Job
    metadata: {generateName: migrate-, namespace: dev}
    spec: {template: {spec: {restartPolicy: Never, containers: [{name: c, image: busybox}]}}}
  - apiVersion: batch/v1
    kind: Job
    metadata: {generateName: seed-, namespace: dev}
    spec: {template: {spec: {restartPolicy: Never, containers: [{name: c, image: busybox}]}}}
`},
			want: []string{"migrate-*", "seed-*"},
		},
		{
			name:  "a name is used over a generateName",
			files: map[string]string{"job.yaml": generateNameJob("  name: migrate\n  generateName: job-\n  namespace: dev")},
			want:  []string{"migrate"},
		},
		{
			name:  "null name",
			files: map[string]string{"job.yaml": generateNameJob("  name: null\n  generateName: migrate-\n  namespace: dev")},
			want:  []string{"migrate-*"},
		},
		{
			name:  "null metadata",
			files: map[string]string{"job.yaml": generateNameJob("  null")},
			want:  []string{""},
		},
		{
			// The cell is still neutralized against spreadsheet formulas.
			name:  "a generateName that starts like a formula",
			files: map[string]string{"job.yaml": generateNameJob("  generateName: \"=cmd-\"\n  namespace: dev")},
			want:  []string{"text: =cmd-*"},
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			assert.Equal(t, tt.want, csvResourceNames(t, tt.files))
		})
	}
}
