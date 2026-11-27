import {
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  type User,
} from 'firebase/auth';
import firebaseConfig from '../../firebase-applet-config.json';
import {
  firebaseAuth,
  formatFirebaseAuthError,
  isUserCancelledAuthError,
} from './firebaseClient';

export const GMAIL_SCOPES = ['https://www.googleapis.com/auth/gmail.readonly'];

let isSigningIn = false;
// Keep OAuth access token strictly in memory (never localStorage or sessionStorage).
let cachedAccessToken: string | null = null;
let cachedUserEmail: string | null = null;

interface GisTokenResponse {
  access_token?: string;
  error?: string;
  error_description?: string;
}

interface GisWindow extends Window {
  google?: {
    accounts?: {
      oauth2?: {
        initTokenClient: (config: {
          client_id: string;
          scope: string;
          callback: (response: GisTokenResponse) => void;
          error_callback?: (error: { type?: string; message?: string }) => void;
        }) => {
          requestAccessToken: (overrideConfig?: { prompt?: string }) => void;
        };
      };
    };
  };
}

function loadGoogleIdentityScript(): Promise<void> {
  const win = window as GisWindow;
  if (win.google?.accounts?.oauth2?.initTokenClient) {
    return Promise.resolve();
  }

  return new Promise((resolve, reject) => {
    const existing = document.querySelector<HTMLScriptElement>(
      'script[data-scamshield-gis="true"]'
    );
    if (existing) {
      existing.addEventListener('load', () => resolve(), { once: true });
      existing.addEventListener('error', () => reject(new Error('Failed to load Google Sign-In script.')), {
        once: true,
      });
      return;
    }

    const script = document.createElement('script');
    script.src = 'https://accounts.google.com/gsi/client';
    script.async = true;
    script.defer = true;
    script.dataset.scamshieldGis = 'true';
    script.onload = () => resolve();
    script.onerror = () => reject(new Error('Unable to load Google Identity Services.'));
    document.head.appendChild(script);
  });
}

async function signInViaGoogleIdentityServices(): Promise<{
  email: string | null;
  accessToken: string;
}> {
  const clientId = firebaseConfig.oAuthClientId;
  if (!clientId) {
    throw new Error('Google sign-in client configuration is missing.');
  }

  await loadGoogleIdentityScript();
  const win = window as GisWindow;
  const oauth2 = win.google?.accounts?.oauth2;
  if (!oauth2?.initTokenClient) {
    throw new Error('Google sign-in popup helper is unavailable in this browser.');
  }

  const token = await new Promise<string>((resolve, reject) => {
    let settled = false;
    const client = oauth2.initTokenClient({
      client_id: clientId,
      scope: `${GMAIL_SCOPES.join(' ')} https://www.googleapis.com/auth/userinfo.email`,
      callback: (resp) => {
        if (settled) return;
        settled = true;
        if (resp.error || !resp.access_token) {
          if (resp.error === 'access_denied') {
            reject(
              new Error(
                'Gmail permission was declined or this Google account is not yet listed as an approved tester while Gmail verification is in testing mode. You can still verify any email address and scan emails directly below.'
              )
            );
            return;
          }
          reject(
            new Error(
              resp.error_description ||
                'Could not obtain Gmail read-only permission. Please try again or use the Email & Domain Verifier below.'
            )
          );
          return;
        }
        resolve(resp.access_token);
      },
      error_callback: (err) => {
        if (settled) return;
        settled = true;
        if (err?.type === 'popup_closed') {
          reject(new Error('Google sign-in popup was closed before completing.'));
          return;
        }
        if (err?.type === 'popup_failed_to_open') {
          reject(
            new Error(
              'Your browser blocked the Google sign-in popup. Please allow popups or use the Email & Domain Verifier below.'
            )
          );
          return;
        }
        reject(new Error(err?.message || 'Google sign-in could not be completed.'));
      },
    });

    client.requestAccessToken({ prompt: 'consent' });
  });

  let email: string | null = null;
  try {
    const infoRes = await fetch('https://www.googleapis.com/oauth2/v3/userinfo', {
      headers: { Authorization: `Bearer ${token}` },
    });
    if (infoRes.ok) {
      const info = (await infoRes.json()) as { email?: string };
      if (info.email) email = info.email;
    }
  } catch {
    // Email will also be returned by /api/gmail/security-check via Gmail profile
  }

  return { email, accessToken: token };
}

function buildGmailProvider(forceConsent: boolean): GoogleAuthProvider {
  const provider = new GoogleAuthProvider();
  for (const scope of GMAIL_SCOPES) {
    provider.addScope(scope);
  }
  provider.setCustomParameters({
    prompt: forceConsent ? 'consent' : 'select_account',
  });
  return provider;
}

export function initGmailAuth(
  onAuthSuccess?: (user: { email: string | null }, token: string) => void,
  onAuthSignedOut?: () => void
) {
  if (typeof window !== 'undefined') {
    void loadGoogleIdentityScript().catch(() => {
      // Non-fatal: GIS will retry on demand if needed
    });
  }
  return onAuthStateChanged(firebaseAuth, (user: User | null) => {
    if (cachedAccessToken && (user || cachedUserEmail)) {
      onAuthSuccess?.({ email: user?.email ?? cachedUserEmail }, cachedAccessToken);
    } else if (!isSigningIn && !cachedAccessToken) {
      cachedUserEmail = null;
      onAuthSignedOut?.();
    }
  });
}

export async function signInWithGmail(
  forceConsent = false,
  preferDirectOAuth = false
): Promise<{ email: string | null; accessToken: string }> {
  try {
    isSigningIn = true;

    if (!preferDirectOAuth) {
      try {
        const provider = buildGmailProvider(forceConsent);
        const result = await signInWithPopup(firebaseAuth, provider);
        const credential = GoogleAuthProvider.credentialFromResult(result);
        if (credential?.accessToken) {
          cachedAccessToken = credential.accessToken;
          cachedUserEmail = result.user.email;
          return {
            email: result.user.email,
            accessToken: cachedAccessToken,
          };
        }
      } catch (firebaseErr) {
        // If user intentionally cancelled the popup, surface a clear prompt without opening a second popup.
        if (isUserCancelledAuthError(firebaseErr)) {
          throw new Error(formatFirebaseAuthError(firebaseErr));
        }
        // For any Firebase popup/domain/storage/handler error, fall back to Google Identity Services OAuth.
      }
    }

    const gisResult = await signInViaGoogleIdentityServices();
    cachedAccessToken = gisResult.accessToken;
    cachedUserEmail = gisResult.email;
    return gisResult;
  } catch (err) {
    throw new Error(formatFirebaseAuthError(err));
  } finally {
    isSigningIn = false;
  }
}

export function getGmailAccessToken(): string | null {
  return cachedAccessToken;
}

export function clearGmailAccessToken(): void {
  cachedAccessToken = null;
  cachedUserEmail = null;
}

export async function signOutGmail(): Promise<void> {
  cachedAccessToken = null;
  cachedUserEmail = null;
  try {
    await firebaseAuth.signOut();
  } catch {
    // Ignore sign-out errors if user signed in via GIS fallback only
  }
}
