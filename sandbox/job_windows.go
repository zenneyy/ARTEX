//go:build windows

package sandbox

import (
	"os/exec"
	"syscall"
	"unsafe"
)

var (
	modKernel32                 = syscall.NewLazyDLL("kernel32.dll")
	procCreateJobObjectW        = modKernel32.NewProc("CreateJobObjectW")
	procSetInformationJobObject = modKernel32.NewProc("SetInformationJobObject")
	procAssignProcessToJobObj   = modKernel32.NewProc("AssignProcessToJobObject")
)

const (
	jobObjectExtendedLimitInfo  = 9
	jobObjectLimitKillOnClose   = 0x00002000
	processAllAccessRights      = 0x001F0FFF
)

type ioCounters struct {
	ReadOperationCount  uint64
	WriteOperationCount uint64
	OtherOperationCount uint64
	ReadTransferCount   uint64
	WriteTransferCount  uint64
	OtherTransferCount  uint64
}

type jobObjectBasicLimitInfo struct {
	PerProcessUserTimeLimit int64
	PerJobUserTimeLimit     int64
	LimitFlags              uint32
	MinimumWorkingSetSize   uintptr
	MaximumWorkingSetSize   uintptr
	ActiveProcessLimit      uint32
	Affinity                uintptr
	PriorityClass           uint32
	SchedulingClass         uint32
}

type jobObjectExtendedLimitInfoStruct struct {
	BasicLimitInformation jobObjectBasicLimitInfo
	IoInfo                ioCounters
	ProcessMemoryLimit    uintptr
	JobMemoryLimit        uintptr
	PeakProcessMemoryUsed uintptr
	PeakJobMemoryUsed     uintptr
}

// attachProcessGroup assigns cmd's started process to a Windows JobObject with
// JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE so closing the returned handle guarantees
// process-tree termination on timeout or cancellation.
func configureProcessGroup(_ *exec.Cmd) {}

func attachProcessGroup(cmd *exec.Cmd) func() {
	if cmd == nil || cmd.Process == nil || cmd.Process.Pid <= 0 {
		return func() {}
	}
	jobHandle, _, _ := procCreateJobObjectW.Call(0, 0)
	if jobHandle == 0 {
		return func() {}
	}
	info := jobObjectExtendedLimitInfoStruct{}
	info.BasicLimitInformation.LimitFlags = jobObjectLimitKillOnClose
	ok, _, _ := procSetInformationJobObject.Call(
		jobHandle,
		uintptr(jobObjectExtendedLimitInfo),
		uintptr(unsafe.Pointer(&info)),
		unsafe.Sizeof(info),
	)
	if ok == 0 {
		_ = syscall.CloseHandle(syscall.Handle(jobHandle))
		return func() {}
	}
	procHandle, err := syscall.OpenProcess(processAllAccessRights, false, uint32(cmd.Process.Pid))
	if err != nil {
		_ = syscall.CloseHandle(syscall.Handle(jobHandle))
		return func() {}
	}
	defer syscall.CloseHandle(procHandle)
	assigned, _, _ := procAssignProcessToJobObj.Call(jobHandle, uintptr(procHandle))
	if assigned == 0 {
		_ = syscall.CloseHandle(syscall.Handle(jobHandle))
		return func() {}
	}
	return func() {
		_ = syscall.CloseHandle(syscall.Handle(jobHandle))
	}
}
