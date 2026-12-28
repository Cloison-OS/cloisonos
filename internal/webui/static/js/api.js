// SPDX-License-Identifier: BSD-2-Clause

// Client de l'API pour l'interface web (cloisonos#22). Seul module qui connaît
// les chemins de l'API : les vues n'appellent que les fonctions exportées ici.
//
// Session par cookie HttpOnly (transport « cookie ») : le jeton de session n'est
// jamais lisible par ce script. Le jeton anti-CSRF, rendu à l'ouverture et par
// whoami, n'est gardé qu'en mémoire.

// Chemin de base de l'API, défini ici et nulle part ailleurs (A32.6).
const BASE = '/api/v0';

// En-tête du jeton anti-CSRF (norme A43 : CloisonOS-<DOMAINE>-<Nom>).
const CSRF_HEADER = 'CloisonOS-API-CSRF-Token';

let csrfToken = '';

// Erreur rendue par l'API ou par le réseau. status vaut 0 si l'API n'a pas
// répondu ; code est le code stable de l'erreur ; retryAfter est en secondes.
export class ApiError extends Error {
  constructor(status, code, message, retryAfter = 0) {
    super(message);
    this.name = 'ApiError';
    this.status = status;
    this.code = code;
    this.retryAfter = retryAfter;
  }
}

// Lit une erreur au format RFC 9457 (application/problem+json) : code stable
// (« not_initialized », « too_many_attempts »…), explication (detail, à défaut
// title). Toute autre réponse (passerelle, relais) n'a que son statut.
async function readError(resp) {
  let code = '';
  let message = '';
  const type = (resp.headers.get('Content-Type') || '').split(';')[0].trim();
  if (type === 'application/problem+json') {
    try {
      const body = await resp.json();
      code = typeof body.code === 'string' ? body.code : '';
      message = String(body.detail || body.title || '');
    } catch {
      // Corps illisible : le statut suffit.
    }
  }
  const retryAfter = Number.parseInt(resp.headers.get('Retry-After') || '0', 10) || 0;
  return new ApiError(resp.status, code, message || `Erreur ${resp.status}.`, retryAfter);
}

// Un 503 qui porte un corps application/json est
// un état unhealthy (route d'état), pas une erreur. L'appliance non initialisée ou une
// passerelle répondent 503 sous un autre type.
function isState(resp) {
  const type = (resp.headers.get('Content-Type') || '').split(';')[0].trim();
  return resp.status === 503 && type === 'application/json';
}

async function call(method, path, body, accepted = () => false) {
  const headers = { Accept: 'application/json, application/problem+json' };
  if (body !== undefined) {
    headers['Content-Type'] = 'application/json';
  }
  if (method !== 'GET' && csrfToken) {
    headers[CSRF_HEADER] = csrfToken;
  }
  let resp;
  try {
    resp = await fetch(BASE + path, {
      method,
      headers,
      body: body === undefined ? undefined : JSON.stringify(body),
      credentials: 'same-origin',
      cache: 'no-store',
      redirect: 'error',
      referrerPolicy: 'no-referrer',
    });
  } catch {
    throw new ApiError(0, 'network', "L'API ne répond pas.");
  }
  if (!resp.ok && !accepted(resp)) {
    throw await readError(resp);
  }
  return resp.status === 204 ? null : resp.json();
}

// Ouvre une session. code : TOTP ou code de secours.
export async function login(user, password, code) {
  const session = await call('POST', '/session', { user, password, code, transport: 'cookie' });
  csrfToken = session.csrf_token || '';
  return session;
}

// Ferme la session ; le jeton anti-CSRF est oublié même si l'API ne répond pas.
export async function logout() {
  try {
    await call('DELETE', '/session');
  } finally {
    csrfToken = '';
  }
}

// Identité de la session en cours ; retrouve le jeton anti-CSRF après un
// rechargement de la page.
export async function whoami() {
  const who = await call('GET', '/whoami');
  csrfToken = who.csrf_token || '';
  return who;
}

// État de l'appliance : le détail, la session étant jointe par le cookie.
export function status() {
  return call('GET', '/status', undefined, isState);
}
