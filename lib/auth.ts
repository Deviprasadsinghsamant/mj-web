// Auth Utilities
// ──────────────
// Helpers for authentication, session management, and role checking.

import {
    signInWithEmailAndPassword,
    signOut as firebaseSignOut,
    onAuthStateChanged,
    type User,
} from "firebase/auth";
import { getFirebaseAuth } from "./firebase";

export type UserRole = "admin" | "staff" | "student" | "public";

export interface AuthUser {
    uid: string;
    email: string | null;
    displayName: string | null;
    role: UserRole;
}

/**
 * Sign in with email and password.
 */
export async function signIn(email: string, password: string) {
    const auth = getFirebaseAuth();
    return signInWithEmailAndPassword(auth, email, password);
}

/**
 * Sign out the current user.
 */
export async function signOut() {
    const auth = getFirebaseAuth();
    return firebaseSignOut(auth);
}

/**
 * Subscribe to auth state changes.
 */
export function onAuthChange(callback: (user: User | null) => void) {
    const auth = getFirebaseAuth();
    return onAuthStateChanged(auth, callback);
}

/**
 * Extract role from Firebase custom claims.
 * Falls back to "public" if no custom claim is set.
 */
export async function getUserRole(user: User): Promise<UserRole> {
    const tokenResult = await user.getIdTokenResult();
    return (tokenResult.claims.role as UserRole) ?? "public";
}

/**
 * Convert Firebase User to AuthUser with role.
 */
export async function toAuthUser(user: User): Promise<AuthUser> {
    const role = await getUserRole(user);
    return {
        uid: user.uid,
        email: user.email,
        displayName: user.displayName,
        role,
    };
}
