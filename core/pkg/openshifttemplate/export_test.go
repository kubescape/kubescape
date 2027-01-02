package openshifttemplate

// SetMaxSubstitutedBytes changes how much the parameters and labels of a
// Template can add to its objects, and returns a function that changes it back.
func SetMaxSubstitutedBytes(limit int) func() {
	original := maxSubstitutedBytes
	maxSubstitutedBytes = limit
	return func() { maxSubstitutedBytes = original }
}
