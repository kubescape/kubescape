package cautils

import (
	"testing"
)

// Returns a kubescape.io documentation URL when given a Kubescape control ID.
func TestGetControlLink_ValidControlID(t *testing.T) {
	controlID := "C-0001"
	expectedURL := "https://kubescape.io/docs/controls/c-0001/"

	result := GetControlLink(controlID)

	if result != expectedURL {
		t.Errorf("Expected URL: %s, but got: %s", expectedURL, result)
	}
}

// Returns a lowercase URL.
func TestGetControlLink_LowercaseURL(t *testing.T) {
	controlID := "C-0001"
	expectedURL := "https://kubescape.io/docs/controls/c-0001/"

	result := GetControlLink(controlID)

	if result != expectedURL {
		t.Errorf("Expected URL: %s, but got: %s", expectedURL, result)
	}
}

// Returns the control library index when given an empty control ID.
func TestGetControlLink_EmptyControlID(t *testing.T) {
	controlID := ""
	expectedURL := "https://kubescape.io/docs/controls/"

	result := GetControlLink(controlID)

	if result != expectedURL {
		t.Errorf("Expected URL: %s, but got: %s", expectedURL, result)
	}
}

// Controls added after the first documentation pages link to their own page.
func TestGetControlLink_PublishedPages(t *testing.T) {
	for controlID, expectedURL := range map[string]string{
		"C-0285": "https://kubescape.io/docs/controls/c-0285/",
		"C-0306": "https://kubescape.io/docs/controls/c-0306/",
		"C-0327": "https://kubescape.io/docs/controls/c-0327/",
	} {
		if result := GetControlLink(controlID); result != expectedURL {
			t.Errorf("GetControlLink(%q) = %q; want %q", controlID, result, expectedURL)
		}
	}
}

// Returns the control library index for controls that do not have a kubescape.io page yet.
func TestGetControlLink_ControlWithoutPageFallsBackToIndex(t *testing.T) {
	controlID := "C-0323"
	expectedURL := "https://kubescape.io/docs/controls/"

	result := GetControlLink(controlID)

	if result != expectedURL {
		t.Errorf("Expected URL: %s, but got: %s", expectedURL, result)
	}
}

// Returns the control library index for IDs that are not Kubescape control IDs,
// including CIS benchmark sections and synthetic diff-only identifiers.
func TestGetControlLink_NonControlIDFallsBackToIndex(t *testing.T) {
	tests := []struct {
		name        string
		controlID   string
		expectedURL string
	}{
		{
			name:        "CIS control",
			controlID:   "cis-1.1.3",
			expectedURL: "https://kubescape.io/docs/controls/",
		},
		{
			name:        "dotted CIS control",
			controlID:   "cis.1.1.3",
			expectedURL: "https://kubescape.io/docs/controls/",
		},
		{
			name:        "uppercase CIS control",
			controlID:   "CIS-1.1.3",
			expectedURL: "https://kubescape.io/docs/controls/",
		},
		{
			name:        "synthetic diff control",
			controlID:   "C-INCOMPARABLE",
			expectedURL: "https://kubescape.io/docs/controls/",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GetControlLink(tt.controlID)
			if result != tt.expectedURL {
				t.Errorf("GetControlLink(%q) = %q; want %q", tt.controlID, result, tt.expectedURL)
			}
		})
	}
}

// Trims surrounding whitespace from control IDs and falls back to the index for whitespace-only IDs.
func TestGetControlLink_WhitespaceHandling(t *testing.T) {
	tests := []struct {
		name        string
		controlID   string
		expectedURL string
	}{
		{
			name:        "padded Kubescape control",
			controlID:   "\tC-0001 \n",
			expectedURL: "https://kubescape.io/docs/controls/c-0001/",
		},
		{
			name:        "padded CIS control",
			controlID:   "  cis-1.1.3  ",
			expectedURL: "https://kubescape.io/docs/controls/",
		},
		{
			name:        "whitespace only",
			controlID:   "   ",
			expectedURL: "https://kubescape.io/docs/controls/",
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			result := GetControlLink(tt.controlID)
			if result != tt.expectedURL {
				t.Errorf("GetControlLink(%q) = %q; want %q", tt.controlID, result, tt.expectedURL)
			}
		})
	}
}
