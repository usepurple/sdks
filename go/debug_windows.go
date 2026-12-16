//go:build windows

package purple

import (
	"syscall"
	"unsafe"
)

func nativeDebugger() bool {
	k := syscall.NewLazyDLL("kernel32.dll")
	if r, _, _ := k.NewProc("IsDebuggerPresent").Call(); r != 0 {
		return true
	}
	h, err := syscall.GetCurrentProcess()
	if err != nil {
		return false
	}
	var present int32
	r, _, _ := k.NewProc("CheckRemoteDebuggerPresent").Call(uintptr(h), uintptr(unsafe.Pointer(&present)))
	return r != 0 && present != 0
}
