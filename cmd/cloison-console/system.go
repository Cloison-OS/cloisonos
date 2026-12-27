// SPDX-License-Identifier: BSD-2-Clause

//go:build unix

package main

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"os/user"
	"strings"
	"syscall"

	"github.com/Cloison-OS/cloisonos/internal/console"
)

// system : comptes par pw(8), TOTP par cloison-totp. Environnement réduit, aucun
// argument secret : la phrase de passe passe par un tube (pw -h 0), hachée par
// pw selon passwd_format de login.conf.
type system struct {
	pw, totp, shell, home string
	tty                   *os.File
}

var cleanEnv = []string{"PATH=/sbin:/bin:/usr/sbin:/usr/bin", "LANG=C.UTF-8"}

func (s *system) run(name string, args ...string) error {
	cmd := exec.Command(name, args...)
	cmd.Env = cleanEnv
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Run(); err != nil {
		msg := strings.TrimSpace(out.String())
		if len(msg) > 200 {
			msg = msg[:200]
		}
		return fmt.Errorf("%s %s : %v (%s)", name, args[0], err, msg)
	}
	return nil
}

func (s *system) LookupAccount(name string) (console.Account, error) {
	u, err := user.Lookup(name)
	if err != nil {
		var unknown user.UnknownUserError
		if errors.As(err, &unknown) {
			return console.Account{}, nil
		}
		return console.Account{}, err
	}
	a := console.Account{Exists: true, Comment: u.Name}
	gids, err := u.GroupIds()
	if err != nil {
		return a, err
	}
	for _, gid := range gids {
		g, err := user.LookupGroupId(gid)
		if err != nil {
			return a, err
		}
		a.Groups = append(a.Groups, g.Name)
	}
	return a, nil
}

func (s *system) GroupExists(name string) (bool, error) {
	_, err := user.LookupGroup(name)
	if err == nil {
		return true, nil
	}
	var unknown user.UnknownGroupError
	if errors.As(err, &unknown) {
		return false, nil
	}
	return false, err
}

// CreateAccount : pw useradd, groupe à lui seul (créé par pw), groupes
// supplémentaires de a.Groups, shell de la console si a.Shell est vide.
func (s *system) CreateAccount(a console.NewAccount, pass []byte) error {
	r, w, err := os.Pipe()
	if err != nil {
		return err
	}
	shell := a.Shell
	if shell == "" {
		shell = s.shell
	}
	args := []string{"useradd", "-n", a.Name, "-c", a.Comment, "-d", s.home, "-s", shell}
	if len(a.Groups) > 0 {
		args = append(args, "-G", strings.Join(a.Groups, ","))
	}
	cmd := exec.Command(s.pw, append(args, "-h", "0")...)
	cmd.Env = cleanEnv
	cmd.Stdin = r
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	if err := cmd.Start(); err != nil {
		r.Close()
		w.Close()
		return err
	}
	r.Close()
	line := append(append(make([]byte, 0, len(pass)+1), pass...), '\n')
	_, werr := w.Write(line)
	clear(line)
	w.Close()
	if err := cmd.Wait(); err != nil {
		return fmt.Errorf("pw useradd : %v (%s)", err, strings.TrimSpace(out.String()))
	}
	if werr != nil {
		return werr
	}
	// Verrouillé jusqu'à la fin du parcours (pam_unix refuse *LOCKED*).
	return s.run(s.pw, "lock", a.Name)
}

func (s *system) UnlockAccount(name string) error { return s.run(s.pw, "unlock", name) }

// DeleteAccount retire le compte et son groupe ; jamais son répertoire (-r), qui
// est /var/empty.
func (s *system) DeleteAccount(name string) error { return s.run(s.pw, "userdel", "-n", name) }

// EnrollTOTP lance cloison-totp sur la console : il affiche le QR code (-q : rendu
// ansiutf8, blanc sur noir imposé ; « r » puis Entrée pour un autre rendu, selon la
// taille de la console), efface l'écran, affiche la graine, vérifie le premier code,
// puis affiche les codes de secours. La graine ne quitte pas ce processus.
func (s *system) EnrollTOTP(ctx context.Context, name string) error {
	cmd := exec.CommandContext(ctx, s.totp, "enroll", "-q", name)
	cmd.Env = append(cleanEnv, "TERM="+os.Getenv("TERM"))
	cmd.Stdin, cmd.Stdout, cmd.Stderr = s.tty, os.Stdout, os.Stderr
	cmd.Cancel = func() error { return cmd.Process.Signal(syscall.SIGTERM) }
	return cmd.Run()
}

func (s *system) RemoveTOTP(name string) error { return s.run(s.totp, "remove", name) }
