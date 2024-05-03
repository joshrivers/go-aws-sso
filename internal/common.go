package internal

import (
	"go.uber.org/zap"
)

// TODO: Needs to go on a reciever, use a logger, and see if the pattern can be improved
func check(err error) {
	if err != nil {
		zap.S().Fatalf("Something went wrong: %q", err)
	}
}
