package cel

import "fmt"

// CheckSyntax parses the expressions of a policy without type checking them, so
// that a typo is reported when the policy is loaded rather than as a skipped
// control. messageExpression is left out: a broken one only loses the message.
func CheckSyntax(vap *VAP) error {
	env, err := newEnv()
	if err != nil {
		return err
	}
	var expressions []string
	for _, c := range vap.matchConditions {
		expressions = append(expressions, c.Expression)
	}
	for _, v := range vap.Variables {
		expressions = append(expressions, v.Expression)
	}
	for _, v := range vap.Validations {
		expressions = append(expressions, v.Expression)
	}
	for _, expression := range expressions {
		if _, issues := env.Parse(expression); issues != nil && issues.Err() != nil {
			return fmt.Errorf("policy %q: %w", vap.PolicyName, issues.Err())
		}
	}
	return nil
}
