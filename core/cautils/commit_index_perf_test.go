package cautils

import (
	"fmt"
	"testing"
	"time"

	"github.com/matthyx/go-gitlog"
)

type commitIndexHistory []*gitlog.Commit

func (h commitIndexHistory) Log(gitlog.RevArgs, *gitlog.Params) ([]*gitlog.Commit, error) {
	return h, nil
}

func commitIndexFixture(seconds int64, files ...string) *gitlog.Commit {
	return &gitlog.Commit{Author: &gitlog.Author{Date: time.Unix(seconds, 0)}, Files: files}
}

func TestBuildCommitMapAuthorDateSelection(t *testing.T) {
	first := commitIndexFixture(20, "tie.yaml", "out-of-order.yaml", "first.yaml")
	newer := commitIndexFixture(30, "out-of-order.yaml", "newer.yaml")
	tie := commitIndexFixture(20, "tie.yaml")
	older := commitIndexFixture(10, "tie.yaml", "out-of-order.yaml")
	repo := gitRepository{gitRepo: commitIndexHistory{first, newer, tie, older}}
	repo.buildCommitMap()
	expected := map[string]*gitlog.Commit{
		"tie.yaml": first, "out-of-order.yaml": newer, "first.yaml": first, "newer.yaml": newer,
	}
	if len(repo.fileToLastCommit) != len(expected) {
		t.Fatalf("got %d indexed paths, want %d", len(repo.fileToLastCommit), len(expected))
	}
	for file, want := range expected {
		if got := repo.fileToLastCommit[file]; got != want {
			t.Errorf("unexpected selected commit for %s", file)
		}
	}
}

func BenchmarkCommitIndexConstruction(b *testing.B) {
	for _, count := range []int{100, 1000, 10000} {
		files := make([]string, count)
		for i := range files {
			files[i] = fmt.Sprintf("deploy/team-%02d/workload-%05d.yaml", i%30, i)
		}
		newer := commitIndexFixture(30, files...)
		history := commitIndexHistory{commitIndexFixture(10, files...), newer, commitIndexFixture(20, files...)}
		b.Run(fmt.Sprintf("files=%d", count), func(b *testing.B) {
			b.ReportAllocs()
			repo := gitRepository{gitRepo: history}
			for b.Loop() {
				repo.buildCommitMap()
				if len(repo.fileToLastCommit) != count || repo.fileToLastCommit[files[count-1]] != newer {
					b.Fatal("unexpected commit index")
				}
			}
		})
	}
}
