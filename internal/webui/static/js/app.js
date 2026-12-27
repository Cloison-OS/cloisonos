// SPDX-License-Identifier: BSD-2-Clause

// Point d'entrée de l'interface web (cloisonos#22) : choisit la vue selon l'état
// de l'appliance et de la session, et passe de l'une à l'autre à la connexion, à
// la déconnexion et à l'expiration.

import * as api from './api.js';
import { setupLayout, setShell, setBarSession } from './layout.js';
import { setupLogin, showLogin, hideLogin } from './login.js';
import { setupStatus, showStatus, hideStatus, say } from './status.js';

const chargement = document.getElementById('chargement');
const sessionCompte = document.getElementById('session-compte');
const deconnexion = document.getElementById('deconnexion');
const vueNonInitialisee = document.getElementById('vue-non-initialisee');
const verifier = document.getElementById('non-initialisee-verifier');

// Délai de nouvelle vérification d'une appliance non initialisée (Retry-After de
// l'API : 30 s).
const REESSAI_MS = 30000;

let expiration = 0; // minuterie de fin de session
let reessai = 0; // minuterie de la vue « non initialisée »

function leaveSession() {
  window.clearTimeout(expiration);
  hideStatus();
  setShell(false);
  sessionCompte.textContent = '';
}

function closed(message, isError = false) {
  leaveSession();
  window.clearTimeout(reessai);
  vueNonInitialisee.hidden = true;
  showLogin(message, isError);
}

// Appliance non initialisée (503 not_initialized) : ce n'est ni une panne de
// l'API ni un refus. Rien à saisir ici ; la page revérifie d'elle-même.
function notInitialized() {
  leaveSession();
  hideLogin();
  const first = vueNonInitialisee.hidden;
  vueNonInitialisee.hidden = false;
  if (first) {
    verifier.focus({ preventScroll: true });
  }
  window.clearTimeout(reessai);
  reessai = window.setTimeout(check, REESSAI_MS);
}

function opened(who) {
  window.clearTimeout(reessai);
  vueNonInitialisee.hidden = true;
  hideLogin();
  setShell(true);
  sessionCompte.textContent = who.user;
  setBarSession(who);
  // La session n'est pas renouvelable : retour à la connexion à son terme. Si
  // l'horloge du poste est fausse, le premier refus de l'API (401) fait de même.
  window.clearTimeout(expiration);
  const left = new Date(who.expires_at).getTime() - Date.now();
  if (Number.isFinite(left)) {
    expiration = window.setTimeout(() => closed('Session expirée. Reconnectez-vous.'), Math.max(left, 0));
  }
  showStatus(who);
}

// Route l'échec d'un appel vers la bonne vue.
function failed(err) {
  if (err.code === 'not_initialized') {
    notInitialized();
  } else if (err.status === 401) {
    closed('');
  } else {
    closed(err.message, true);
  }
}

// Interroge l'API et affiche la vue qui convient.
async function check() {
  verifier.disabled = true;
  try {
    opened(await api.whoami());
  } catch (err) {
    failed(err);
  } finally {
    verifier.disabled = false;
    chargement.hidden = true;
  }
}

async function logout() {
  deconnexion.disabled = true;
  try {
    await api.logout();
    closed('Vous êtes déconnecté.');
  } catch (err) {
    if (err.code === 'not_initialized') {
      notInitialized();
    } else if (err.status === 401) {
      closed('Session expirée. Reconnectez-vous.');
    } else {
      // La session reste ouverte côté API, et le cookie dans le navigateur : ne
      // pas laisser croire le contraire, rester sur la vue d'état.
      say(`Déconnexion non confirmée : ${err.message} La session expirera d'elle-même.`, true);
    }
  } finally {
    deconnexion.disabled = false;
  }
}

setupLayout();
setupLogin(async () => opened(await api.whoami()), notInitialized);
setupStatus((err) => (err.code === 'not_initialized' ? notInitialized() : closed('Session expirée. Reconnectez-vous.')));
deconnexion.addEventListener('click', logout);
verifier.addEventListener('click', check);
check();
