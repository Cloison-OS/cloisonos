// SPDX-License-Identifier: BSD-2-Clause

// Vue de connexion (cloisonos#22) : compte et phrase de passe, puis TOTP ou code
// de secours. Les deux étapes ne font qu'une requête : l'API répond de la même
// façon à tout refus, et l'interface ne dit pas non plus quel élément est faux.

import * as api from './api.js';

const vue = document.getElementById('vue-connexion');
const formulaire = document.getElementById('formulaire-connexion');
const message = document.getElementById('connexion-message');
const etapeCompte = document.getElementById('etape-compte');
const etapeCode = document.getElementById('etape-code');
const compte = document.getElementById('compte');
const phrase = document.getElementById('phrase');
const code = document.getElementById('code');
const codeLibelle = document.getElementById('code-libelle');
const codeAide = document.getElementById('code-aide');
const envoi = document.getElementById('connexion-envoi');
const basculeSecours = document.getElementById('bascule-secours');
const retourCompte = document.getElementById('retour-compte');

let onOpened = async () => {};
let onNotInitialized = () => {};

function say(text, isError) {
  message.textContent = text;
  message.classList.toggle('erreur', Boolean(isError));
  message.hidden = text === '';
}

// Second facteur : TOTP (chiffres) ou code de secours (lettres, ADR-0029 § 4).
function setRecovery(recovery) {
  basculeSecours.setAttribute('aria-pressed', String(recovery));
  basculeSecours.textContent = recovery ? 'Utiliser un code TOTP' : 'Utiliser un code de secours';
  codeLibelle.textContent = recovery ? 'Code de secours' : 'Code TOTP';
  codeAide.textContent = recovery
    ? '16 lettres, à usage unique ; les espaces et la casse sont ignorés.'
    : 'Les 6 chiffres affichés par votre application.';
  code.inputMode = recovery ? 'text' : 'numeric';
  code.autocomplete = recovery ? 'off' : 'one-time-code';
  code.value = '';
}

function setStep(second) {
  etapeCompte.hidden = second;
  etapeCode.hidden = !second;
  (second ? code : compte).focus({ preventScroll: true });
}

// Vide les secrets saisis et revient à la première étape.
function reset() {
  phrase.value = '';
  code.value = '';
  for (const champ of [compte, phrase, code]) {
    champ.removeAttribute('aria-invalid');
  }
  setRecovery(false);
  etapeCompte.hidden = false;
  etapeCode.hidden = true;
}

function requireFilled(champs) {
  let first = null;
  for (const champ of champs) {
    if (champ.value.trim() === '') {
      champ.setAttribute('aria-invalid', 'true');
      first = first || champ;
    } else {
      champ.removeAttribute('aria-invalid');
    }
  }
  if (first) {
    say('Renseignez les champs demandés.', true);
    first.focus({ preventScroll: true });
  }
  return first === null;
}

function refusal(err) {
  switch (err.status) {
    case 401:
      return 'Identifiants refusés.';
    case 429:
      return err.retryAfter > 0
        ? `Trop d'essais. Réessayez dans ${Math.ceil(err.retryAfter / 60)} min.`
        : "Trop d'essais. Réessayez plus tard.";
    case 503:
      return 'Vérification des identifiants indisponible. Réessayez plus tard.';
    default:
      return err.message;
  }
}

async function submit(event) {
  event.preventDefault();
  if (etapeCode.hidden) {
    if (requireFilled([compte, phrase])) {
      say('', false);
      setStep(true);
    }
    return;
  }
  if (!requireFilled([code])) {
    return;
  }
  envoi.disabled = true;
  say('', false);
  try {
    await api.login(compte.value.trim(), phrase.value, code.value.trim());
    reset();
    compte.value = '';
    await onOpened();
  } catch (err) {
    reset();
    if (err.code === 'not_initialized') {
      // Appliance non initialisée : rien à corriger dans la saisie.
      onNotInitialized();
      return;
    }
    say(refusal(err), true);
    compte.focus({ preventScroll: true });
  } finally {
    envoi.disabled = false;
  }
}

// Branche les événements une fois. opened est appelé après une connexion réussie,
// notInitialized si l'API répond que l'appliance n'est pas initialisée.
export function setupLogin(opened, notInitialized) {
  onOpened = opened;
  onNotInitialized = notInitialized;
  formulaire.addEventListener('submit', submit);
  basculeSecours.addEventListener('click', () => {
    setRecovery(basculeSecours.getAttribute('aria-pressed') !== 'true');
    code.focus({ preventScroll: true });
  });
  retourCompte.addEventListener('click', () => {
    code.value = '';
    setStep(false);
  });
}

export function showLogin(text, isError) {
  reset();
  say(text || '', isError);
  vue.hidden = false;
  compte.focus({ preventScroll: true });
}

export function hideLogin() {
  reset();
  compte.value = '';
  say('', false);
  vue.hidden = true;
}
