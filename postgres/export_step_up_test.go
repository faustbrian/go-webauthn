package postgres

import identity "github.com/faustbrian/go-identity"

// SecurityKeyStepUpFieldsForTest returns the scope field a parent command
// carries for s, so an external test can bind a command to another scope.
func SecurityKeyStepUpFieldsForTest(s SecurityKeyStepUpScope) (identity.FeatureField, error) {
	fields, err := securityKeyStepUpFields([32]byte{1}, s)
	if err != nil {
		return identity.FeatureField{}, err
	}
	return fields[1], nil
}
