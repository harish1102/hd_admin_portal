/**
 * Entra ID sign-in, authorization code + PKCE.
 *
 * Three decisions worth knowing:
 *
 * 1. No client secret. A browser application is a public client; a secret
 *    shipped to the browser is not a secret. PKCE replaces it.
 *
 * 2. Tokens in memory, not localStorage. MSAL's sessionStorage cache survives
 *    a page refresh but not a new tab, and nothing readable by an injected
 *    script persists after the tab closes.
 *
 * 3. The tenant id and client id in .env are NOT secrets. They are visible in
 *    the browser regardless, so that file is safe to commit - unlike anything
 *    on the backend side.
 */

import {
  PublicClientApplication,
  InteractionRequiredAuthError,
  type AccountInfo,
  type Configuration,
} from '@azure/msal-browser';

const TENANT_ID = import.meta.env.VITE_ENTRA_TENANT_ID as string;
const CLIENT_ID = import.meta.env.VITE_ENTRA_CLIENT_ID as string;
const API_SCOPE = import.meta.env.VITE_API_SCOPE as string;

const configuration: Configuration = {
  auth: {
    clientId: CLIENT_ID,
    authority: `https://login.microsoftonline.com/${TENANT_ID}`,
    redirectUri: window.location.origin,
    postLogoutRedirectUri: window.location.origin,
    navigateToLoginRequestUrl: true,
  },
  cache: {
    cacheLocation: 'sessionStorage',
    storeAuthStateInCookie: false,
  },
  system: {
    loggerOptions: {
      // Never log PII: these logs would otherwise carry usernames and tokens.
      piiLoggingEnabled: false,
    },
  },
};

const msal = new PublicClientApplication(configuration);

let initialised = false;

export async function initAuth(): Promise<AccountInfo | null> {
  if (!initialised) {
    await msal.initialize();
    await msal.handleRedirectPromise();
    initialised = true;
  }

  const accounts = msal.getAllAccounts();
  if (accounts.length > 0) {
    msal.setActiveAccount(accounts[0]);
    return accounts[0];
  }
  return null;
}

export async function signIn(): Promise<void> {
  await initAuth();
  // Redirect rather than popup: popups are blocked by default in several
  // managed-browser configurations, and a blocked popup looks like a broken app.
  await msal.loginRedirect({ scopes: [API_SCOPE] });
}

export async function signOut(): Promise<void> {
  await msal.logoutRedirect();
}

export function currentAccount(): AccountInfo | null {
  return msal.getActiveAccount();
}

/**
 * Group claims drive what the UI offers.
 *
 * The UI hides what you cannot do; the API enforces it. Both are needed - the
 * client-side check is courtesy, the server-side check is the control.
 */
export function currentGroups(): string[] {
  const claims = msal.getActiveAccount()?.idTokenClaims as
    | Record<string, unknown>
    | undefined;
  const raw = claims?.groups ?? claims?.roles ?? [];
  if (Array.isArray(raw)) return raw.map(String);
  if (typeof raw === 'string') return raw.split(',').map((s) => s.trim());
  return [];
}

export async function getAccessToken(): Promise<string> {
  const account = msal.getActiveAccount();
  if (!account) {
    await signIn();
    throw new Error('redirecting to sign in');
  }

  try {
    const result = await msal.acquireTokenSilent({
      scopes: [API_SCOPE],
      account,
    });
    return result.accessToken;
  } catch (error) {
    // Conditional Access can require a fresh interaction mid-session, for
    // example when a device falls out of compliance. Redirect rather than
    // failing the action with an opaque error.
    if (error instanceof InteractionRequiredAuthError) {
      await msal.acquireTokenRedirect({ scopes: [API_SCOPE], account });
      throw new Error('interaction required; redirecting');
    }
    throw error;
  }
}
