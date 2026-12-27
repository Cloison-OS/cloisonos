// SPDX-License-Identifier: BSD-2-Clause

// Point d'entrée de l'interface web (cloisonos#22) : choisit la vue selon la
// session, et passe de l'une à l'autre à la connexion, à la déconnexion et à
// l'expiration.

import * as api from './api.js';
import { setupLogin, showLogin, hideLogin } from './login.js';
import { setupStatus, showStatus, hideStatus, say } from './status.js';

const chargement = document.getElementById('chargement');
const navigation = document.getElementById('navigation');
const session = document.getElementById('session');
const sessionCompte = document.getElementById('session-compte');
const deconnexion = document.getElementById('deconnexion');

let expiration = 0; // minuterie de fin de session

function closed(message, isError = false) {
  window.clearTimeout(expiration);
  hideStatus();
  navigation.hidden = true;
  session.hidden = true;
  sessionCompte.textContent = '';
  showLogin(message, isError);
}

function opened(who) {
  hideLogin();
  navigation.hidden = false;
  session.hidden = false;
  sessionCompte.textContent = who.user;
  // La session n'est pas renouvelable : retour à la connexion à son terme. Si
  // l'horloge du poste est fausse, le premier refus de l'API (401) fait de même.
  window.clearTimeout(expiration);
  const left = new Date(who.expires_at).getTime() - Date.now();
  if (Number.isFinite(left)) {
    expiration = window.setTimeout(() => closed('Session expirée. Reconnectez-vous.'), Math.max(left, 0));
  }
  showStatus(who);
}

async function logout() {
  deconnexion.disabled = true;
  try {
    await api.logout();
    closed('Vous êtes déconnecté.');
  } catch (err) {
    if (err.status === 401) {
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

async function start() {
  setupLogin(async () => opened(await api.whoami()));
  setupStatus(() => closed('Session expirée. Reconnectez-vous.'));
  deconnexion.addEventListener('click', logout);
  try {
    const who = await api.whoami();
    chargement.hidden = true;
    opened(who);
  } catch (err) {
    chargement.hidden = true;
    if (err.status === 401) {
      closed('');
    } else {
      closed(err.message, true);
    }
  }
}

start();
