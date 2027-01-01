package models

import "errors"

// notice is a limit that is expected and that nobody can lift, for
// example data that this macOS version no longer offers.
type notice string

func (n notice) Error() string { return string(n) }

// Notice returns an error that tells the reader what is missing but
// does not make the collection a failure.
func Notice(text string) error { return notice(text) }

// IsNotice reports whether err consists of notices only.
func IsNotice(err error) bool {
	if err == nil {
		return false
	}
	if many, ok := err.(interface{ Unwrap() []error }); ok {
		for _, e := range many.Unwrap() {
			if !IsNotice(e) {
				return false
			}
		}
		return true
	}
	var n notice
	return errors.As(err, &n)
}
