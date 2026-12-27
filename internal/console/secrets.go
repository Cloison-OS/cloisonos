// SPDX-License-Identifier: BSD-2-Clause

package console

import (
	"context"
	"errors"
	"fmt"

	"github.com/Cloison-OS/cloisonos/internal/audit"
	"github.com/Cloison-OS/cloisonos/internal/passphrase"
)

// words : textes propres à chaque parcours (compte initial, compte
// d'administration) ; le reste des écrans est commun.
type words struct {
	Pass     string // titre de l'écran de la phrase de passe (%s : compte)
	TOTP     string // titre de l'écran du TOTP (%s : compte)
	Recovery string // première phrase sous les codes de secours
	Retry    string // ce qui suit trois codes refusés
}

// secrets : étapes communes aux deux parcours, phrase de passe puis TOTP et codes
// de secours. Aucun secret n'en sort : la phrase reste à l'appelant, la graine et
// les codes ne quittent pas cloison-totp.
type secrets struct {
	Term  Terminal
	Sys   System
	Audit audit.Logger
	Clock Clock
	Words words
}

func (s *secrets) printf(format string, a ...any) { fmt.Fprintf(s.Term, format, a...) }

const maxTries = 3

// totpApps : applications TOTP compatibles SHA-256, liste non exhaustive (état
// 01/2027, porteur). Microsoft et Google Authenticator ignorent algorithm=SHA256
// et calculent en SHA-1 : leurs codes sont refusés sans explication.
const totpApps = "Aegis, Stratum, Bitwarden, Proton, Yubico Authenticator, FreeOTP"

// confirmPassphrase affiche la phrase une fois, puis la fait saisir sans écho et
// avec ou sans les espaces d'origine ; ErrAborted après trois échecs ou une
// saisie interrompue.
func (s *secrets) confirmPassphrase(ctx context.Context, name string, pass []byte) error {
	shown := passphrase.Grouped(pass)
	defer passphrase.Wipe(shown)
	s.Term.Clear()
	s.printf(s.Words.Pass+"\n\n", name)
	s.printf("  Phrase de passe : %s\n\n", shown)
	s.printf("Affichée une seule fois : notez-la hors ligne (coffre, gestionnaire de mots\n")
	s.printf("de passe). Elle n'a que les 17 lettres %s, placées au même\n", passphrase.Alphabet)
	s.printf("endroit en AZERTY, QWERTY et QWERTZ : la disposition du clavier de la console\n")
	s.printf("n'y change rien. Saisie acceptée avec ou sans les espaces (un espace simple\n")
	s.printf("entre les groupes), en minuscules, ici comme à la connexion.\n\n")
	for try := 1; try <= maxTries; try++ {
		s.printf("Saisissez-la pour confirmer (sans écho, avec ou sans les espaces) : ")
		typed, err := s.Term.ReadSecret(ctx)
		s.printf("\n")
		if err != nil {
			passphrase.Wipe(typed)
			return ErrAborted
		}
		err = passphrase.Check(pass, typed)
		passphrase.Wipe(typed)
		switch {
		case err == nil:
			s.Term.Clear()
			return nil
		case errors.Is(err, passphrase.ErrSpaces):
			s.printf("Lettres justes, mais espaces mal placés : un espace simple entre les groupes,\n")
			s.printf("ou aucun (%d/%d).\n", try, maxTries)
		default:
			s.printf("Ne correspond pas (%d/%d) : minuscules seulement (Verr. Maj ?).\n", try, maxTries)
		}
	}
	s.Term.Clear()
	s.printf("Phrase de passe non confirmée : abandon, rien n'a été créé.\n")
	return ErrAborted
}

// enrollTOTP lance cloison-totp (QR code, graine, premier code, codes de secours).
func (s *secrets) enrollTOTP(ctx context.Context, name string) error {
	s.Term.Clear()
	s.printf(s.Words.TOTP+"\n\n", name)
	s.printf("TOTP en SHA-256 seulement. Applications compatibles, liste non exhaustive\n")
	s.printf("(état 01/2027) :\n  %s.\n", totpApps)
	s.printf("Microsoft Authenticator et Google Authenticator ne conviennent pas : ils\n")
	s.printf("calculent en SHA-1, et leurs codes sont refusés.\n\n")
	s.printf("Le QR code s'affiche d'abord, seul à l'écran, en blanc sur noir quel que soit\n")
	s.printf("le terminal (UTF-8) ; « r » puis Entrée : autre rendu, dont un sans UTF-8 si\n")
	s.printf("l'écran est assez grand. Entrée passe à la graine en base32, pour une saisie\n")
	s.printf("manuelle, puis saisissez le code.\n\n")
	s.printf("Chiffres : de préférence au pavé numérique, indépendant de la disposition du\n")
	s.printf("clavier ; en AZERTY, la rangée du haut demande Maj. La saisie est visible.\n")
	s.printf("Un code refusé vient souvent de l'heure :\n  %s\n", s.Clock.line())
	s.printf("Trois essais ; au-delà, %s.\n\n", s.Words.Retry)
	s.printf("Entrée pour afficher le QR code. ")
	if _, err := s.Term.ReadLine(ctx); err != nil {
		return ErrAborted
	}
	s.Term.Clear()
	if err := s.Sys.EnrollTOTP(ctx, name); err != nil {
		s.Audit.Event("console.totp.failed", "account", name, "error", err.Error())
		// cloison-totp interrompu (Ctrl-C, trois codes refusés) : le QR code ou la
		// graine peuvent être restés à l'écran.
		s.Term.Clear()
		s.printf("Enrôlement TOTP non abouti : abandon, le compte et sa graine sont retirés.\n")
		s.printf("Codes refusés : vérifiez que l'application gère SHA-256 (pas Microsoft ni\n")
		s.printf("Google Authenticator), par exemple :\n  %s ;\n", totpApps)
		s.printf("puis l'heure de l'appliance.\n")
		if ctx.Err() != nil {
			return ErrAborted
		}
		return fmt.Errorf("enrôlement TOTP : %w", ErrAborted)
	}
	s.Audit.Event("console.totp.enrolled", "account", name)
	s.printf("\n%s Chacun\n", s.Words.Recovery)
	s.printf("remplace le code TOTP (perte du terminal, horloge fausse), jamais la phrase.\n")
	s.printf("Entrée une fois les codes conservés hors ligne. ")
	if _, err := s.Term.ReadLine(ctx); err != nil {
		return ErrAborted
	}
	s.Term.Clear()
	return nil
}
