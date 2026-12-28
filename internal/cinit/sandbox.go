// SPDX-License-Identifier: BSD-2-Clause

package cinit

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"syscall"
	"time"

	"github.com/Cloison-OS/cloisonos/internal/cinit/plan"
	"github.com/Cloison-OS/cloisonos/internal/sandbox"
)

// Les données du datasource viennent de l'extérieur, et leur analyse (YAML, JSON)
// est le code le plus exposé de cloison-init. Elle tourne donc dans un processus
// à part, sans privilège : utilisateur nobody, mode capacité de Capsicum sur
// FreeBSD (aucun accès aux fichiers ni au réseau), entrée et sortie par tubes.
// Le processus root ne fait que lire les fichiers, puis contrôler et appliquer le
// plan reçu (plan.Validate).

// ParseArg est la sous-commande interne du processus d'analyse.
const ParseArg = "parse"

const (
	sandboxUID     = 65534 // nobody
	sandboxGID     = 65534
	sandboxTimeout = 30 * time.Second
	maxPlanBytes   = 8 << 20 // user-data borné à 1 Mio, write_files en base64 dans le plan
	maxInputBytes  = 4 << 20
)

// ParseSandboxed analyse in dans un processus sans privilège lancé depuis exe
// (ce même binaire), puis contrôle le plan rendu.
func ParseSandboxed(ctx context.Context, exe string, in plan.Input) (*plan.Plan, error) {
	payload, err := json.Marshal(in)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, sandboxTimeout)
	defer cancel()
	cmd := exec.CommandContext(ctx, exe, ParseArg)
	cmd.Env = []string{}
	cmd.Dir = "/"
	cmd.Stdin = bytes.NewReader(payload)
	var out limitedBuffer
	out.max = maxPlanBytes
	cmd.Stdout = &out
	cmd.Stderr = io.Discard // peut citer le contenu analysé : jamais journalisé
	cmd.WaitDelay = 5 * time.Second
	if os.Geteuid() == 0 {
		cmd.SysProcAttr = &syscall.SysProcAttr{
			Credential: &syscall.Credential{Uid: sandboxUID, Gid: sandboxGID, Groups: []uint32{sandboxGID}},
		}
	}
	if err := cmd.Run(); err != nil {
		return nil, fmt.Errorf("processus d'analyse : %w", err)
	}
	if out.overflow {
		return nil, errors.New("processus d'analyse : plan trop grand")
	}
	return decodePlan(out.buf.Bytes())
}

// decodePlan décode et contrôle un plan reçu du processus d'analyse.
func decodePlan(b []byte) (*plan.Plan, error) {
	dec := json.NewDecoder(bytes.NewReader(b))
	dec.DisallowUnknownFields()
	var p plan.Plan
	if err := dec.Decode(&p); err != nil {
		return nil, errors.New("processus d'analyse : plan illisible")
	}
	if dec.More() {
		return nil, errors.New("processus d'analyse : données après le plan")
	}
	if err := p.Validate(); err != nil {
		return nil, err
	}
	return &p, nil
}

// ParseChild est le corps du processus d'analyse : il s'enferme, lit les données
// sur stdin et écrit le plan sur stdout. Il rend le code de sortie.
func ParseChild(stdin io.Reader, stdout io.Writer) int {
	if os.Geteuid() == 0 {
		// Jamais d'analyse sous root : le processus parent change d'utilisateur.
		return 3
	}
	if err := sandbox.Enter(); err != nil {
		return 4
	}
	b, err := io.ReadAll(io.LimitReader(stdin, maxInputBytes+1))
	if err != nil || len(b) > maxInputBytes {
		return 5
	}
	var in plan.Input
	if err := json.Unmarshal(b, &in); err != nil {
		return 5
	}
	if err := json.NewEncoder(stdout).Encode(plan.Parse(in)); err != nil {
		return 6
	}
	return 0
}

// ParseInProcess analyse sans processus séparé (essais seulement).
func ParseInProcess(_ context.Context, in plan.Input) (*plan.Plan, error) {
	b, err := json.Marshal(plan.Parse(in))
	if err != nil {
		return nil, err
	}
	return decodePlan(b)
}

// limitedBuffer garde au plus max octets et note le dépassement.
type limitedBuffer struct {
	buf      bytes.Buffer
	max      int
	overflow bool
}

func (l *limitedBuffer) Write(p []byte) (int, error) {
	if l.buf.Len()+len(p) > l.max {
		l.overflow = true
		return 0, errors.New("sortie trop grande")
	}
	return l.buf.Write(p)
}
