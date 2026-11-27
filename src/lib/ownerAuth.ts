import {
  GoogleAuthProvider,
  onAuthStateChanged,
  signInWithPopup,
  type User,
} from 'firebase/auth';
import { firebaseAuth, formatFirebaseAuthError } from './firebaseClient';

export const OWNER_EMAIL = 'kkchavii@gmail.com';

const basicGoogleProvider = new GoogleAuthProvider();
basicGoogleProvider.setCustomParameters({
  prompt: 'select_account',
});

export function isOwnerEmail(email: string | null | undefined): boolean {
  return typeof email === 'string' && email.trim().toLowerCase() === OWNER_EMAIL;
}

export function subscribeOwnerAuth(callback: (user: User | null) => void): () => void {
  return onAuthStateChanged(firebaseAuth, callback);
}

export async function signInWithGoogleIdentity(): Promise<User> {
  try {
    const result = await signInWithPopup(firebaseAuth, basicGoogleProvider);
    return result.user;
  } catch (err) {
    throw new Error(formatFirebaseAuthError(err));
  }
}

export async function signOutGoogleIdentity(): Promise<void> {
  await firebaseAuth.signOut();
}

export async function getFreshFirebaseIdToken(): Promise<string | null> {
  const user = firebaseAuth.currentUser;
  if (!user) return null;
  return user.getIdToken();
}
