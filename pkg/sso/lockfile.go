package sso

import (
	"encoding/json"
	"errors"
	"go.uber.org/zap"
	"os"
	"time"
)

type lockfile struct {
	LockTime time.Time `json:"lockTime"`
}

func unlockAuthorizationFlow() {
	_ = os.Remove(os.TempDir() + "/go-aws-sso.lock")
}

func lockAuthorizationFlow() {
	lf := lockfile{LockTime: time.Now()}
	lockBytes, err := json.Marshal(lf)
	if err != nil {
		zap.S().Error("Something went wrong while marshalling the temporary lock file", err)
	}

	err = os.WriteFile(os.TempDir()+"/go-aws-sso.lock", lockBytes, 0644)
	if err != nil {
		zap.S().Error("Something went wrong writing the temporary lock file", err)
	}
}

// TODO: this could be better with PID contents
// see https://pkg.go.dev/github.com/nightlyone/lockfile
// ErrDeadOwner is interesting
// Alternatively, the code could just be smarter about killing the lockfile on exit
// Handling sigint/ctrl-c would help!
// May need a whole lockfile wrapper struct
func isAuthorizationFlowLocked() bool {
	lockBytes, err := os.ReadFile(os.TempDir() + "/go-aws-sso.lock")
	var pathError *os.PathError
	if err != nil {
		if errors.As(err, &pathError) {
			zap.S().Debug("No lock file found")
			return false
		}
		zap.S().Error("Something went wrong while reading the temporary lock file", err)
	}
	lf := lockfile{}
	err = json.Unmarshal(lockBytes, &lf)
	if err != nil {
		zap.S().Error("Something went wrong while unmarshalling the temporary lock file", err)
		return false
	}

	return time.Now().Before(lf.LockTime.Add(time.Minute))
}
