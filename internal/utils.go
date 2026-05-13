package internal

import (
	"fmt"
	"strings"
)

// Checks if provided error matches expected, mismatches reported in err.
// Matches is true when gotError contains expectedError
func MatchErrorString(gotError error, expectedError string) (matches bool, err error) {
	if gotError != nil {
		if expectedError == "" {
			err = fmt.Errorf("expected no error, but got '%v'", gotError)
		} else if strings.Contains(gotError.Error(), expectedError) {
			matches = true
		} else {
			err = fmt.Errorf("expected error '%s', but got error '%v'", expectedError, gotError)
		}
	} else {
		if expectedError != "" {
			err = fmt.Errorf("expected error '%s', but got none", expectedError)
		}
	}
	return
}
