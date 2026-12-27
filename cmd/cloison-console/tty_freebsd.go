// SPDX-License-Identifier: BSD-2-Clause

package main

import (
	"errors"
	"os"
	"regexp"
	"syscall"
	"unsafe"
)

var ttyName = regexp.MustCompile(`^tty[a-z0-9.]{1,16}$`)

func ioctl(fd int, req uintptr, arg unsafe.Pointer) error {
	if _, _, e := syscall.Syscall(syscall.SYS_IOCTL, uintptr(fd), req, uintptr(arg)); e != 0 {
		return e
	}
	return nil
}

// attachTTY fait de la console le terminal de contrôle du processus, comme
// login_tty(3) dans getty : nouvelle session, TIOCSCTTY, puis la console en entrée
// et sorties standard (cloison-totp en hérite). Mode canonique avec écho, fins de
// ligne CR/LF, et CLOCAL : une console série sans signal de porteuse (« 3wire »)
// ne bloque ni l'ouverture ni la lecture. La vitesse posée par le démarrage est
// gardée.
func attachTTY(name string) (*os.File, error) {
	if !ttyName.MatchString(name) {
		return nil, errors.New("nom de console refusé")
	}
	_, _ = syscall.Setsid() // déjà chef de session si init l'a fait
	fd, err := syscall.Open("/dev/"+name, syscall.O_RDWR|syscall.O_NONBLOCK, 0)
	if err != nil {
		return nil, err
	}
	if err := ioctl(fd, syscall.TIOCSCTTY, nil); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	var t syscall.Termios
	if err := ioctl(fd, syscall.TIOCGETA, unsafe.Pointer(&t)); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	t.Cflag |= syscall.CLOCAL | syscall.CREAD
	t.Iflag = syscall.BRKINT | syscall.ICRNL | syscall.IXON | syscall.IMAXBEL
	t.Oflag = syscall.OPOST | syscall.ONLCR
	t.Lflag = syscall.ICANON | syscall.ISIG | syscall.IEXTEN | syscall.ECHO | syscall.ECHOE |
		syscall.ECHOK | syscall.ECHOKE | syscall.ECHOCTL
	if err := ioctl(fd, syscall.TIOCSETA, unsafe.Pointer(&t)); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	if err := syscall.SetNonblock(fd, false); err != nil {
		syscall.Close(fd)
		return nil, err
	}
	for _, std := range []int{0, 1, 2} {
		if err := syscall.Dup2(fd, std); err != nil {
			return nil, err
		}
	}
	if fd > 2 {
		syscall.Close(fd)
	}
	return os.Stdin, nil
}

// fiodgnameArg : struct fiodgname_arg de <sys/filio.h> (amd64, arm64).
type fiodgnameArg struct {
	len int32
	_   [4]byte
	buf *byte
}

// fiodgname : _IOW('f', 120, struct fiodgname_arg).
const fiodgname = 0x80106678

// ttyOf rend le nom du terminal de f (ttyu0, ttyv0…), sans fdescfs ; vide sinon.
func ttyOf(f *os.File) string {
	var b [64]byte
	arg := fiodgnameArg{len: int32(len(b)), buf: &b[0]}
	if ioctl(int(f.Fd()), fiodgname, unsafe.Pointer(&arg)) != nil {
		return ""
	}
	for i, c := range b {
		if c == 0 {
			return string(b[:i])
		}
	}
	return ""
}

// maxLogName : MAXLOGNAME de <sys/param.h>, fin de chaîne comprise.
const maxLogName = 33

// loginName rend le nom de connexion de la session (getlogin(2)) : posé par
// login(1) à l'ouverture de la session, seul root peut le changer. doas ne le
// change pas : il désigne le compte qui a ouvert la session à la console, quel
// que soit l'environnement.
func loginName() (string, error) {
	var b [maxLogName]byte
	if _, _, e := syscall.Syscall(syscall.SYS_GETLOGIN, uintptr(unsafe.Pointer(&b[0])), uintptr(len(b)), 0); e != 0 {
		return "", e
	}
	for i, c := range b {
		if c == 0 {
			return string(b[:i]), nil
		}
	}
	return "", errors.New("nom de connexion trop long")
}
