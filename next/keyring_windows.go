//go:build windows

// Windows 密钥库：Credential Manager（advapi32 CredRead/CredWrite/
// CredDelete），凭据由 DPAPI 按用户加密存储（V4.0 9.1 Windows DPAPI）。
// 作者：火柴(huocai250)，AGPL-3.0。无 cgo，syscall 直调系统 API。
package next

import (
	"context"
	"fmt"
	"syscall"
	"unsafe"
)

const (
	credTypeGeneric         = 1 // CRED_TYPE_GENERIC
	credPersistLocalMachine = 2 // CRED_PERSIST_LOCAL_MACHINE
	errorNotFound           = 1168
)

// credentialW 对应 Win32 CREDENTIALW 结构。
type credentialW struct {
	Flags              uint32
	Type               uint32
	TargetName         *uint16
	Comment            *uint16
	LastWrittenLow     uint32
	LastWrittenHigh    uint32
	CredentialBlobSize uint32
	CredentialBlob     *byte
	Persist            uint32
	AttributeCount     uint32
	Attributes         uintptr
	TargetAlias        *uint16
	UserName           *uint16
}

var (
	advapi32        = syscall.NewLazyDLL("advapi32.dll")
	procCredReadW   = advapi32.NewProc("CredReadW")
	procCredWriteW  = advapi32.NewProc("CredWriteW")
	procCredDeleteW = advapi32.NewProc("CredDeleteW")
	procCredFree    = advapi32.NewProc("CredFree")
)

func credTarget(service, account string) string { return service + "/" + account }

func keyringGet(_ context.Context, service, account string) (string, error) {
	target, err := syscall.UTF16PtrFromString(credTarget(service, account))
	if err != nil {
		return "", err
	}
	var cred *credentialW
	r, _, errno := procCredReadW.Call(
		uintptr(unsafe.Pointer(target)), credTypeGeneric, 0,
		uintptr(unsafe.Pointer(&cred)))
	if r == 0 {
		if errno == syscall.Errno(errorNotFound) {
			return "", fmt.Errorf("%w: %s", ErrSecretNotFound, account)
		}
		return "", fmt.Errorf("%w: CredRead 失败: %v", ErrKeyringUnavailable, errno)
	}
	defer procCredFree.Call(uintptr(unsafe.Pointer(cred)))
	if cred.CredentialBlobSize == 0 || cred.CredentialBlob == nil {
		return "", fmt.Errorf("%w: %s", ErrSecretNotFound, account)
	}
	blob := unsafe.Slice(cred.CredentialBlob, cred.CredentialBlobSize)
	return string(blob), nil
}

func keyringSet(_ context.Context, service, account, secret string) error {
	target, err := syscall.UTF16PtrFromString(credTarget(service, account))
	if err != nil {
		return err
	}
	user, err := syscall.UTF16PtrFromString(account)
	if err != nil {
		return err
	}
	blob := []byte(secret)
	cred := credentialW{
		Type:               credTypeGeneric,
		TargetName:         target,
		CredentialBlobSize: uint32(len(blob)),
		CredentialBlob:     &blob[0],
		Persist:            credPersistLocalMachine,
		UserName:           user,
	}
	r, _, errno := procCredWriteW.Call(uintptr(unsafe.Pointer(&cred)), 0)
	if r == 0 {
		return fmt.Errorf("%w: CredWrite 失败: %v", ErrKeyringUnavailable, errno)
	}
	return nil
}

func keyringDelete(_ context.Context, service, account string) error {
	target, err := syscall.UTF16PtrFromString(credTarget(service, account))
	if err != nil {
		return err
	}
	r, _, errno := procCredDeleteW.Call(
		uintptr(unsafe.Pointer(target)), credTypeGeneric, 0)
	if r == 0 {
		if errno == syscall.Errno(errorNotFound) {
			return fmt.Errorf("%w: %s", ErrSecretNotFound, account)
		}
		return fmt.Errorf("%w: CredDelete 失败: %v", ErrKeyringUnavailable, errno)
	}
	return nil
}
