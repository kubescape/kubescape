package v1

type ImageScanInfo struct {
	Authority          string
	Username           string
	Password           string
	Token              string
	Images             []string
	Platform           string
	Exceptions         string
	UseDefaultMatchers bool
	// IncompleteListing is set when a registry listing stopped early, so Images
	// is not everything that was asked for. No report or notification is
	// written for such a run, and it is returned after the findings are shown.
	IncompleteListing error
}
