//go:build !linux

package dial

import (
	"errors"
	"syscall"
)

// PMTUMode is defined on every platform so callers compile everywhere, but
// only Linux implements the controls the MTU checks need.
type PMTUMode int

const (
	PMTUDefault PMTUMode = iota
	PMTUDo
	PMTUProbe
)

// ErrUnsupported reports a socket control this platform does not expose.
var ErrUnsupported = errors.New("dial: socket control not supported on this platform")

func SetPMTUMode(syscall.RawConn, string, PMTUMode) error { return ErrUnsupported }
func KernelPathMTU(syscall.RawConn, string) (int, error)  { return 0, ErrUnsupported }
func SetMaxSeg(syscall.RawConn, int) error                { return ErrUnsupported }
func BindToDevice(syscall.RawConn, string) error          { return ErrUnsupported }
func IsMsgSize(error) bool                                { return false }
