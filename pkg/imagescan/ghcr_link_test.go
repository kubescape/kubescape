package imagescan

import (
	"testing"

	"github.com/stretchr/testify/assert"
)

// TestNextLinkURL_RFC8288 covers the Link header cases from #7040.
func TestNextLinkURL_RFC8288(t *testing.T) {
	const next = "https://api.github.com/orgs/o/packages/container/p/versions?page=2"
	tests := []struct {
		name   string
		header string
		want   string
	}{
		{
			name:   "quoted rel with quoted-pairs",
			header: `<` + next + `>; rel="\n\ext"`,
			want:   next,
		},
		{
			name:   "quoted rel with an escaped quote around next",
			header: `<` + next + `>; rel="prev \"next\""`,
			want:   "",
		},
		{
			name:   "only the first rel counts",
			header: `<` + next + `>; rel="prev"; rel="next"`,
			want:   "",
		},
		{
			name:   "first rel is next, later rel ignored",
			header: `<` + next + `>; rel="next"; rel="prev"`,
			want:   next,
		},
		{
			name:   "anchor to another resource is not pagination",
			header: `<` + next + `>; anchor="https://example.com/other"; rel="next"`,
			want:   "",
		},
		{
			name:   "empty anchor keeps the current context",
			header: `<` + next + `>; anchor=""; rel="next"`,
			want:   next,
		},
		{
			name:   "anchored link skipped, next link without anchor used",
			header: `<https://example.com/x>; anchor="#a"; rel="next", <` + next + `>; rel="next"`,
			want:   next,
		},
		{
			name:   "plain rel=next unchanged",
			header: `<` + next + `>; rel=next`,
			want:   next,
		},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, ok := nextLinkURL([]string{tt.header})
			assert.Equal(t, tt.want, got)
			assert.Equal(t, tt.want != "", ok)
		})
	}
}
