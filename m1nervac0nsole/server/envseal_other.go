//go:build !linux

package server

// reexecSealed has no portable form: the environment block is only replaceable
// through a same-image exec, which only Linux offers here.
func reexecSealed([]string, []byte) error { return errSealUnsupported }
