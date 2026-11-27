import { getApps, initializeApp, type FirebaseApp } from 'firebase/app';
import {
  browserLocalPersistence,
  browserPopupRedirectResolver,
  browserSessionPersistence,
  getAuth,
  indexedDBLocalPersistence,
  initializeAuth,
  inMemoryPersistence,
  type Auth,
} from 'firebase/auth';
import firebaseConfig from '../../firebase-applet-config.json';

function initFirebaseApp(): FirebaseApp {
  const existing = getApps();
  return existing.length > 0 ? existing[0] : initializeApp(firebaseConfig);
}

function initResilientAuth(firebaseApp: FirebaseApp): Auth {
  try {
    return initializeAuth(firebaseApp, {
      persistence: [
        indexedDBLocalPersistence,
        browserLocalPersistence,
        browserSessionPersistence,
        inMemoryPersistence,
      ],
      popupRedirectResolver: browserPopupRedirectResolver,
    });
  } catch {
    return getAuth(firebaseApp);
  }
}

export const firebaseApp = initFirebaseApp();
export const firebaseAuth = initResilientAuth(firebaseApp);

export function getFirebaseErrorCode(error: unknown): string {
  if (!error || typeof error !== 'object') return '';
  const maybe = error as { code?: unknown; message?: unknown };
  if (typeof maybe.code === 'string') return maybe.code;
  if (typeof maybe.message === 'string') {
    const match = maybe.message.match(/auth\/[a-z0-9-]+/i);
    if (match) return match[0].toLowerCase();
  }
  return '';
}

export function isUserCancelledAuthError(error: unknown): boolean {
  const code = getFirebaseErrorCode(error);
  return code === 'auth/popup-closed-by-user' || code === 'auth/cancelled-popup-request';
}

export function formatFirebaseAuthError(error: unknown): string {
  const code = getFirebaseErrorCode(error);
  switch (code) {
    case 'auth/popup-blocked':
      return 'Your browser blocked the Google sign-in window. Please allow popups for this site and try again, or use the Email & Domain Verifier below.';
    case 'auth/popup-closed-by-user':
    case 'auth/cancelled-popup-request':
      return 'Google sign-in was closed before finishing. Click Sign in with Google whenever you are ready.';
    case 'auth/unauthorized-domain':
      return 'This app domain is not yet authorized in Firebase Authentication. You can still verify any email address and scan emails right below without signing in.';
    case 'auth/operation-not-allowed':
      return 'Google sign-in is not enabled on the project auth settings. You can still use the Email & Domain Verifier below.';
    case 'auth/web-storage-unsupported':
      return 'Browser storage is restricted in this embedded view. Try opening the app in a dedicated tab or use the Email & Domain Verifier below.';
    case 'auth/network-request-failed':
      return 'Network connection error while contacting Google sign-in. Please check your connection and try again.';
    case 'auth/internal-error':
      return 'Sign-in encountered a temporary browser popup restriction. Please allow popups or open the app in a full browser tab, or use the Email & Domain Verifier below.';
    default: {
      const msg =
        error && typeof error === 'object' && 'message' in error && typeof (error as { message?: unknown }).message === 'string'
          ? (error as { message: string }).message
          : '';
      if (msg && !msg.includes('Firebase: Error')) {
        return msg;
      }
      return 'Could not complete Google sign-in. Please allow popups and try again, or verify your email directly below.';
    }
  }
}
