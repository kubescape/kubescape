package cel

import "github.com/google/cel-go/cel"

// NewObjectEnv returns the admission environment scans use, for trying a single
// expression against "object". JSON numbers decoded as json.Number keep being
// integers, as they are at admission.
func NewObjectEnv() (*cel.Env, error) {
	return newEnv()
}
