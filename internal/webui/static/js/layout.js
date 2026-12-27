// SPDX-License-Identifier: BSD-2-Clause

// Mise en page commune (ADR-0039) : densité réglable, tiroir de navigation sur
// petite largeur, barre d'état permanente.

const racine = document.documentElement;
const lateral = document.getElementById('lateral');
const voile = document.getElementById('voile');
const ouvrir = document.getElementById('tiroir-ouvrir');
const fermer = document.getElementById('tiroir-fermer');
const choix = lateral.querySelectorAll('button[data-densite]');

// ---------- Densité : 14 px (compacte) ou 16 px (confortable) ----------

const DENSITE_CLE = 'cloison.densite';
const DENSITES = ['compacte', 'confortable'];

function setDensity(densite) {
  racine.dataset.densite = densite;
  for (const bouton of choix) {
    bouton.setAttribute('aria-pressed', String(bouton.dataset.densite === densite));
  }
}

// La préférence est gardée par le navigateur ; s'il refuse le stockage, elle ne
// vaut que pour la page.
function storedDensity() {
  try {
    const densite = window.localStorage.getItem(DENSITE_CLE);
    return DENSITES.includes(densite) ? densite : 'confortable';
  } catch {
    return 'confortable';
  }
}

function chooseDensity(densite) {
  setDensity(densite);
  try {
    window.localStorage.setItem(DENSITE_CLE, densite);
  } catch {
    // Stockage refusé : la préférence n'est pas gardée.
  }
}

// ---------- Tiroir de navigation (petite largeur) ----------

function setDrawer(open) {
  document.body.classList.toggle('tiroir-ouvert', open);
  voile.hidden = !open;
  ouvrir.setAttribute('aria-expanded', String(open));
  if (open) {
    fermer.focus({ preventScroll: true });
  } else if (lateral.contains(document.activeElement)) {
    ouvrir.focus({ preventScroll: true });
  }
}

export function closeDrawer() {
  if (document.body.classList.contains('tiroir-ouvert')) {
    setDrawer(false);
  }
}

// ---------- Barre d'état ----------

const SYNCHRO = {
  synchronized: ['heure synchronisée', 'ok'],
  unsynchronized: ['heure non synchronisée', 'erreur'],
  unknown: ['heure : état inconnu', 'attention'],
};

const DNS = {
  validated: ['DNS validé', 'ok'],
  unvalidated: ['DNS non validé', 'attention'],
  failing: ['DNS en échec', 'erreur'],
  unreachable: ['DNS injoignable', 'erreur'],
};

const heureUTC = new Intl.DateTimeFormat('fr-FR', { hour: '2-digit', minute: '2-digit', timeZone: 'UTC' });

function pill(id, table, value, prefix) {
  const el = document.getElementById(id);
  const [texte, niveau] = Object.hasOwn(table, value) ? table[value] : [`${prefix} : ${value || '—'}`, ''];
  el.textContent = texte;
  el.className = niveau ? `pastille ${niveau}` : 'pastille';
}

// Met la barre à jour depuis la réponse de status. L'API ne rend pas le nom de
// l'hôte : c'est l'adresse par laquelle l'interface est jointe qui est affichée.
export function updateBar(st) {
  document.getElementById('barre-hote').textContent = window.location.host;
  const version = [st.flavor, st.version].filter(Boolean).join(' ');
  document.getElementById('barre-version').textContent = version || '—';
  pill('barre-synchro', SYNCHRO, st.time_sync, 'heure');
  pill('barre-dns', DNS, st.dns && st.dns.state, 'DNS');
}

export function setBarSession(who) {
  const fin = new Date(who.expires_at);
  document.getElementById('barre-session').textContent = Number.isNaN(fin.getTime())
    ? '—'
    : `session jusqu'à ${heureUTC.format(fin)} UTC`;
}

// Affiche ou retire le cadre de session : navigation latérale et barre d'état en
// session, bandeau réduit à la marque sinon.
export function setShell(inSession) {
  closeDrawer();
  document.getElementById('bandeau').hidden = inSession;
  lateral.hidden = !inSession;
  document.getElementById('barre').hidden = !inSession;
}

// Branche les événements une fois et applique la densité gardée.
export function setupLayout() {
  setDensity(storedDensity());
  for (const bouton of choix) {
    bouton.addEventListener('click', () => chooseDensity(bouton.dataset.densite));
  }
  ouvrir.addEventListener('click', () => setDrawer(true));
  fermer.addEventListener('click', () => setDrawer(false));
  voile.addEventListener('click', () => setDrawer(false));
  lateral.querySelector('nav').addEventListener('click', (event) => {
    if (event.target.closest('a')) {
      closeDrawer();
    }
  });
  document.addEventListener('keydown', (event) => {
    if (event.key === 'Escape') {
      closeDrawer();
    }
  });
}
