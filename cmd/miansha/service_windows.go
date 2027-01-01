//go:build windows

package main

import (
	"context"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"time"

	"golang.org/x/sys/windows"
	"golang.org/x/sys/windows/svc"
	"golang.org/x/sys/windows/svc/mgr"
)

const mianshaServiceStopTimeout = 30 * time.Second

type mianshaWindowsService struct {
	cfg    agentConfig
	logger *log.Logger
}

// Execute lets the service control manager start, interrogate and gracefully
// stop the same polling agent that runs interactively. Cancelling the context
// stops the poll loop and interrupts in-flight HTTP requests.
func (h *mianshaWindowsService) Execute(_ []string, requests <-chan svc.ChangeRequest, changes chan<- svc.Status) (bool, uint32) {
	changes <- svc.Status{State: svc.StartPending}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	done := make(chan error, 1)
	go func() {
		done <- runMianshaAgent(ctx, h.cfg, h.logger)
	}()
	changes <- svc.Status{State: svc.Running, Accepts: svc.AcceptStop | svc.AcceptShutdown}

	for {
		select {
		case err := <-done:
			changes <- svc.Status{State: svc.StopPending}
			if err != nil {
				h.logger.Printf("service agent stopped with error: %v", err)
				return false, 1
			}
			return false, 0
		case request, ok := <-requests:
			if !ok {
				cancel()
				select {
				case <-done:
					return false, 0
				case <-time.After(mianshaServiceStopTimeout):
					h.logger.Printf("service request channel closed and agent did not stop within %s", mianshaServiceStopTimeout)
					return false, 1
				}
			}
			switch request.Cmd {
			case svc.Interrogate:
				changes <- request.CurrentStatus
			case svc.Stop, svc.Shutdown:
				changes <- svc.Status{State: svc.StopPending}
				cancel()
				select {
				case <-done:
					return false, 0
				case <-time.After(mianshaServiceStopTimeout):
					h.logger.Printf("service shutdown timed out after %s", mianshaServiceStopTimeout)
					return false, 1
				}
			default:
				h.logger.Printf("ignoring unsupported service control request %d", request.Cmd)
			}
		}
	}
}

func runWindowsService(name string, cfg agentConfig, logger *log.Logger) error {
	name, err := normalizeMianshaServiceName(name)
	if err != nil {
		return err
	}
	if logger == nil {
		logger = log.New(os.Stderr, "[miansha] ", log.LstdFlags)
	}
	return svc.Run(name, &mianshaWindowsService{cfg: cfg, logger: logger})
}

// protectMianshaServicePath replaces inherited permissions with a protected
// DACL granting full control only to LocalSystem and Administrators. This
// keeps the enrolled agent token out of reach of ordinary local users.
func protectMianshaServicePath(path string) error {
	sd, err := windows.SecurityDescriptorFromString("D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)")
	if err != nil {
		return err
	}
	dacl, _, err := sd.DACL()
	if err != nil {
		return err
	}
	return windows.SetNamedSecurityInfo(
		path,
		windows.SE_FILE_OBJECT,
		windows.DACL_SECURITY_INFORMATION|windows.PROTECTED_DACL_SECURITY_INFORMATION,
		nil, nil, dacl, nil,
	)
}

func hardenMianshaServiceStorage(statePath string) error {
	absolute, err := filepath.Abs(statePath)
	if err != nil {
		return err
	}
	directory := filepath.Dir(absolute)
	if err := os.MkdirAll(directory, 0700); err != nil {
		return err
	}
	if err := protectMianshaServicePath(directory); err != nil {
		return fmt.Errorf("protect service state directory: %w", err)
	}
	if _, err := os.Stat(absolute); err == nil {
		if err := protectMianshaServicePath(absolute); err != nil {
			return fmt.Errorf("protect service state file: %w", err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	return nil
}

func installWindowsService(name string, cfg agentConfig, logger *log.Logger) error {
	args, err := prepareMianshaServiceInstall(name, cfg)
	if err != nil {
		return err
	}
	name, _ = normalizeMianshaServiceName(name)
	if err := hardenMianshaServiceStorage(cfg.StatePath); err != nil {
		return err
	}
	executable, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable: %w", err)
	}
	executable, err = filepath.Abs(executable)
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows service manager (run from an elevated prompt): %w", err)
	}
	defer manager.Disconnect()
	if existing, err := manager.OpenService(name); err == nil {
		_ = existing.Close()
		return fmt.Errorf("service %q already exists; uninstall it first", name)
	}
	service, err := manager.CreateService(name, executable, mgr.Config{
		DisplayName:  "ARTEX MianSha Agent",
		Description:  "Outbound ARTEX-NEXT MianSha endpoint agent. Uses an existing enrolled state file.",
		StartType:    mgr.StartAutomatic,
		ErrorControl: mgr.ErrorNormal,
	}, args...)
	if err != nil {
		return fmt.Errorf("create service: %w", err)
	}
	defer service.Close()
	if err := service.Start(); err != nil {
		// Do not leave a half-installed service behind. Otherwise a transient
		// start failure (for example a temporarily unavailable state volume)
		// would force the operator to discover and uninstall the service before
		// retrying installation.
		if deleteErr := service.Delete(); deleteErr != nil {
			return fmt.Errorf("service installed but could not start: %w (rollback delete failed: %v)", err, deleteErr)
		}
		return fmt.Errorf("service could not start and the new registration was rolled back: %w", err)
	}
	if logger != nil {
		logger.Printf("service %s installed and start requested; state=%s log=%s.log", name, cfg.StatePath, cfg.StatePath)
	}
	return nil
}

func uninstallWindowsService(name string, logger *log.Logger) error {
	name, err := normalizeMianshaServiceName(name)
	if err != nil {
		return err
	}
	manager, err := mgr.Connect()
	if err != nil {
		return fmt.Errorf("connect to Windows service manager (run from an elevated prompt): %w", err)
	}
	defer manager.Disconnect()
	service, err := manager.OpenService(name)
	if err != nil {
		return fmt.Errorf("open service %q: %w", name, err)
	}
	defer service.Close()
	status, err := service.Query()
	if err != nil {
		return fmt.Errorf("query service %q: %w", name, err)
	}
	if status.State != svc.Stopped {
		// The service can stop on its own between Query and Control. In that
		// race Windows returns ERROR_SERVICE_NOT_ACTIVE; the stop already
		// succeeded from the operator's point of view, so continue to deletion.
		if _, err := service.Control(svc.Stop); err != nil && !errors.Is(err, windows.ERROR_SERVICE_NOT_ACTIVE) {
			return fmt.Errorf("stop service %q: %w", name, err)
		}
		deadline := time.Now().Add(mianshaServiceStopTimeout)
		for status.State != svc.Stopped {
			if time.Now().After(deadline) {
				return fmt.Errorf("service %q did not stop within %s", name, mianshaServiceStopTimeout)
			}
			time.Sleep(250 * time.Millisecond)
			status, err = service.Query()
			if err != nil {
				return fmt.Errorf("query service %q while stopping: %w", name, err)
			}
		}
	}
	if err := service.Delete(); err != nil {
		return fmt.Errorf("delete service %q: %w", name, err)
	}
	if logger != nil {
		logger.Printf("service %s removed; enrolled state and log were kept", name)
	}
	return nil
}
