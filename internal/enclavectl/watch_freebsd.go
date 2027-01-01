// SPDX-License-Identifier: BSD-2-Clause

package enclavectl

import (
	"errors"
	"syscall"
)

// dirEvents surveille un répertoire (kqueue). Le noyau garde un événement survenu entre deux
// attentes, et n'en garde qu'un.
func dirEvents(dir string) (wait func() error, err error) {
	fd, err := syscall.Open(dir, syscall.O_RDONLY|syscall.O_NOFOLLOW|syscall.O_CLOEXEC, 0)
	if err != nil {
		return nil, err
	}
	kq, err := syscall.Kqueue()
	if err != nil {
		return nil, err
	}
	syscall.CloseOnExec(kq)
	var ev [1]syscall.Kevent_t
	syscall.SetKevent(&ev[0], fd, syscall.EVFILT_VNODE, syscall.EV_ADD|syscall.EV_CLEAR)
	const gone = syscall.NOTE_DELETE | syscall.NOTE_RENAME | syscall.NOTE_REVOKE
	ev[0].Fflags = syscall.NOTE_WRITE | gone
	if _, err := syscall.Kevent(kq, ev[:], nil, nil); err != nil {
		return nil, err
	}
	return func() error {
		for {
			_, err := syscall.Kevent(kq, nil, ev[:], nil)
			switch {
			case err == syscall.EINTR:
			case err != nil:
				return err
			case ev[0].Fflags&gone != 0: // le noyau ajoute d'autres drapeaux, non demandés
				return errors.New("répertoire de la configuration remplacé")
			default:
				return nil
			}
		}
	}, nil
}
