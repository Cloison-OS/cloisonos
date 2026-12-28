// SPDX-License-Identifier: BSD-2-Clause

// Vue d'état, en lecture seule (cloisonos#22) : status et whoami.

import * as api from './api.js';
import { updateBar } from './layout.js';

const vue = document.getElementById('vue-etat');
const message = document.getElementById('etat-message');
const secoursAlerte = document.getElementById('secours-alerte');
const actualiser = document.getElementById('actualiser');
const contenu = document.getElementById('contenu');

const SYNCHRO = {
  synchronized: 'synchronisée',
  unsynchronized: 'non synchronisée',
  unknown: 'inconnue',
};

const DNS = {
  validated: 'réponse validée (DNSSEC)',
  unvalidated: 'réponse non validée',
  failing: 'en échec',
  unreachable: 'injoignable',
};

const SANTE = {
  healthy: 'sain',
  degraded: 'dégradé',
  unhealthy: 'en défaut',
};

const FACTEUR = {
  totp: 'TOTP',
  recovery: 'code de secours',
};

const dateUTC = new Intl.DateTimeFormat('fr-FR', { dateStyle: 'medium', timeStyle: 'medium', timeZone: 'UTC' });

// Actualisation périodique tant que la vue est affichée : la barre d'état et la
// page restent justes sans intervention.
const ACTUALISATION_MS = 60000;

let onRefused = () => {};
let periodique = 0;

function text(id, value) {
  document.getElementById(id).textContent = value === undefined || value === null || value === '' ? '—' : String(value);
}

// Une valeur inconnue de cette version de l'interface est affichée telle quelle.
function label(table, value) {
  return Object.hasOwn(table, value) ? table[value] : value;
}

// Dates de l'API : RFC 3339 en UTC, affichées en UTC.
function time(id, value) {
  const el = document.getElementById(id);
  const date = new Date(value);
  if (!value || Number.isNaN(date.getTime())) {
    el.removeAttribute('datetime');
    el.textContent = '—';
    return;
  }
  el.dateTime = date.toISOString();
  el.textContent = `${dateUTC.format(date)} UTC`;
}

// Message de la vue d'état (zone role="status").
export function say(content, isError) {
  message.textContent = content;
  message.classList.toggle('erreur', Boolean(isError));
  message.hidden = content === '';
}

function renderWho(who) {
  text('qui-compte', who.user);
  text('qui-facteur', label(FACTEUR, who.second_factor));
  time('qui-expiration', who.expires_at);
  // Session ouverte par un code de secours : le dire, avec le nombre restant
  // (ADR-0029 § 4).
  const recovery = who.second_factor === 'recovery';
  secoursAlerte.hidden = !recovery;
  secoursAlerte.textContent = recovery
    ? `Session ouverte avec un code de secours. Codes restants : ${who.recovery_codes_left ?? 'inconnu'}. Générez un nouveau jeu depuis la console.`
    : '';
}

function renderStatus(st) {
  const components = st.components || {};
  text('etat-global', label(SANTE, st.status));
  text('etat-composant-dns', label(SANTE, components.dns));
  text('etat-composant-ntp', label(SANTE, components.ntp));
  text('etat-nom', st.name);
  text('etat-machine', st.machine_id);
  text('etat-vm', st.vm_uuid);
  text('etat-produit', st.product);
  text('etat-version', st.version);
  text('etat-flavor', st.flavor);
  text('etat-freebsd', st.freebsd);
  time('etat-heure', st.time);
  text('etat-synchro', label(SYNCHRO, st.time_sync));
  text('etat-dns', label(DNS, st.dns && st.dns.state));
  text('etat-sonde', st.dns && st.dns.probe);
}

async function refresh() {
  actualiser.disabled = true;
  try {
    const st = await api.status();
    renderStatus(st);
    updateBar(st);
    say('', false);
  } catch (err) {
    if (err.status === 401 || err.code === 'not_initialized') {
      onRefused(err);
    } else {
      say(`État indisponible : ${err.message}`, true);
    }
  } finally {
    actualiser.disabled = false;
  }
}

// Branche les événements une fois. refused reçoit l'erreur quand l'API refuse la
// session (401) ou se dit non initialisée.
export function setupStatus(refused) {
  onRefused = refused;
  actualiser.addEventListener('click', refresh);
}

export function showStatus(who) {
  renderWho(who);
  vue.hidden = false;
  // Sans défilement : sur mobile, le contenu ne doit pas passer sous la barre.
  contenu.focus({ preventScroll: true });
  window.clearInterval(periodique);
  periodique = window.setInterval(refresh, ACTUALISATION_MS);
  return refresh();
}

export function hideStatus() {
  window.clearInterval(periodique);
  vue.hidden = true;
  say('', false);
  secoursAlerte.hidden = true;
  for (const id of ['etat-global', 'etat-composant-dns', 'etat-composant-ntp', 'etat-nom', 'etat-machine', 'etat-vm', 'etat-produit', 'etat-version', 'etat-flavor', 'etat-freebsd', 'etat-synchro', 'etat-dns',
    'etat-sonde', 'qui-compte', 'qui-facteur']) {
    text(id, '');
  }
  time('etat-heure', '');
  time('qui-expiration', '');
}
