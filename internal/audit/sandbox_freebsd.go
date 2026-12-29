// SPDX-License-Identifier: BSD-2-Clause

package audit

import (
	"errors"
	"fmt"
	"os"
	"sync"
	"syscall"
	"time"
	"unsafe"
)

const (
	sysConnectat = 539
	sysCapRights = 533 // cap_rights_limit

	// <sys/capsicum.h>, version 0 des droits : recherche sous un répertoire, et
	// connexion à un socket qui s'y trouve (CAP_LOOKUP, CAP_CONNECTAT).
	capWord0  = 1<<57 | 0x400 | 0x0000010000000000
	capWord1  = 1 << 58
	logDir    = "/var/run"
	logSocket = "log" // /var/run/log, socket local de syslogd
)

// Sandboxed écrit le journal depuis un processus en mode capacité. log/syslog ne
// convient pas : après un redémarrage de syslogd, il se reconnecte par un chemin, ce
// que Capsicum refuse, et l'audit se tairait. Ici la reconnexion passe par
// connectat(2), sous un répertoire ouvert d'avance.
type Sandboxed struct {
	tag string
	pid int
	dir *os.File // nil : une seule connexion, sans reprise (NewJailed)

	mu sync.Mutex
	fd int // -1 : non connecté
}

// NewSandboxed ouvre le journal ; à appeler avant l'entrée en mode capacité.
func NewSandboxed(tag string) (Logger, error) {
	d, err := os.Open(logDir)
	if err != nil {
		return nil, err
	}
	// Ce descripteur ne sert qu'à joindre le journal : ni lecture, ni ouverture.
	rights := [2]uint64{capWord0, capWord1}
	if _, _, errno := syscall.Syscall(sysCapRights, d.Fd(), uintptr(unsafe.Pointer(&rights)), 0); errno != 0 {
		d.Close()
		return nil, fmt.Errorf("droits sur %s : %w", logDir, errno)
	}
	s := &Sandboxed{tag: tag, pid: os.Getpid(), dir: d, fd: -1}
	// Fuseau horaire lu maintenant : ses fichiers sont hors d'atteinte ensuite.
	_ = time.Now().Local().Format(time.Stamp)
	if err := s.dial(); err != nil {
		d.Close()
		return nil, err
	}
	return s, nil
}

// NewJailed ouvre le journal de system pour un processus qui va entrer dans une jail :
// aucun répertoire de l'hôte ne reste ouvert (le noyau refuserait d'ailleurs l'entrée).
// Après un redémarrage de syslogd, les événements passent donc par la sortie d'erreur,
// que daemon(8) porte au journal.
func NewJailed(tag string) (Logger, error) {
	s := &Sandboxed{tag: tag, pid: os.Getpid(), fd: -1}
	_ = time.Now().Local().Format(time.Stamp)
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	if err := syscall.Connect(fd, &syscall.SockaddrUnix{Name: logDir + "/" + logSocket}); err != nil {
		_ = syscall.Close(fd)
		return nil, fmt.Errorf("connexion au journal : %w", err)
	}
	s.fd = fd
	return s, nil
}

func (s *Sandboxed) dial() error {
	if s.dir == nil {
		return errors.New("journal perdu")
	}
	if s.fd >= 0 {
		_ = syscall.Close(s.fd)
		s.fd = -1
	}
	fd, err := syscall.Socket(syscall.AF_UNIX, syscall.SOCK_DGRAM|syscall.SOCK_CLOEXEC, 0)
	if err != nil {
		return err
	}
	sa := syscall.RawSockaddrUnix{Family: syscall.AF_UNIX}
	for i := range len(logSocket) {
		sa.Path[i] = int8(logSocket[i])
	}
	n := uint8(unsafe.Offsetof(sa.Path)) + uint8(len(logSocket)) + 1
	sa.Len = n
	if _, _, errno := syscall.Syscall6(sysConnectat, s.dir.Fd(), uintptr(fd), uintptr(unsafe.Pointer(&sa)), uintptr(n), 0, 0); errno != 0 {
		_ = syscall.Close(fd)
		return fmt.Errorf("connexion au journal : %w", errno)
	}
	s.fd = fd
	return nil
}

func (s *Sandboxed) write(prio int, msg string) {
	line := fmt.Appendf(nil, "<%d>%s %s[%d]: %s", prio, time.Now().Format(time.Stamp), s.tag, s.pid, msg)
	s.mu.Lock()
	defer s.mu.Unlock()
	for try := range 10 {
		if s.fd < 0 && s.dial() != nil {
			break
		}
		_, err := syscall.Write(s.fd, line)
		if err == nil {
			return
		}
		if err == syscall.ENOBUFS || err == syscall.EINTR || err == syscall.EAGAIN {
			time.Sleep(time.Duration(try+1) * time.Millisecond) // file de syslogd pleine
			continue
		}
		_ = syscall.Close(s.fd) // syslogd redémarré : nouvelle connexion
		s.fd = -1
	}
	// Dernier recours : la sortie d'erreur, que daemon(8) porte lui-même au journal.
	fmt.Fprintf(os.Stderr, "%s: %s\n", s.tag, msg)
}

// Event écrit en LOG_AUTH, niveau LOG_INFO.
func (s *Sandboxed) Event(name string, kv ...string) {
	s.write(facilityAuth|severityInfo, Format(name, kv...))
}

// Alert écrit en LOG_AUTH au niveau LOG_ALERT, avec le champ level=alert.
func (s *Sandboxed) Alert(name string, kv ...string) {
	s.write(facilityAuth|severityAlert, Format(name, append([]string{"level", "alert"}, kv...)...))
}

const (
	facilityAuth  = 4 << 3
	severityAlert = 1
	severityInfo  = 6
)
