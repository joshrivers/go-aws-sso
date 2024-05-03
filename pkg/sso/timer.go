package sso

import "time"

type Timer interface {
	Now() time.Time
}

// TODO: check this for injection
type Time struct {
}

func (i Time) Now() time.Time {
	return time.Now()
}
