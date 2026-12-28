import {
  Timestamp,
  doc,
  getDoc,
  serverTimestamp,
  setDoc,
  updateDoc,
} from 'firebase/firestore';
import type { User } from 'firebase/auth';
import { db, handleFirestoreError, OperationType } from './firebase';

export const ANNUAL_PLAN_PRICE_USD = 49;
export const ANNUAL_PLAN_DAYS = 365;

export interface UserProfileRecord {
  uid: string;
  email: string;
  displayName: string;
  createdAt?: Timestamp | null;
  updatedAt?: Timestamp | null;
}

export interface SubscriptionRecord {
  userId: string;
  plan: 'free' | 'annual_pro';
  status: 'active' | 'canceled' | 'expired';
  billingCycle: 'none' | 'annual';
  durationDays: number;
  priceUsd: number;
  paymentMode: 'none' | 'preview';
  autoRenew: boolean;
  startedAt: Timestamp | null;
  expiresAt: Timestamp | null;
  updatedAt: Timestamp | null;
}

export async function ensureUserProfile(
  user: User,
  displayNameOverride?: string
): Promise<UserProfileRecord> {
  const path = `users/${user.uid}`;
  const userRef = doc(db, 'users', user.uid);

  try {
    const snap = await getDoc(userRef);
    if (snap.exists()) {
      return snap.data() as UserProfileRecord;
    }

    const safeEmail = (user.email || '').trim().slice(0, 254);
    const safeName = (
      displayNameOverride ||
      user.displayName ||
      safeEmail.split('@')[0] ||
      'Sentinel User'
    )
      .trim()
      .slice(0, 80);

    await setDoc(userRef, {
      uid: user.uid,
      email: safeEmail,
      displayName: safeName,
      createdAt: serverTimestamp(),
      updatedAt: serverTimestamp(),
    });

    const created = await getDoc(userRef);
    return created.data() as UserProfileRecord;
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function loadSubscription(
  userId: string
): Promise<SubscriptionRecord | null> {
  const path = `users/${userId}/subscriptions/current`;
  try {
    const snap = await getDoc(doc(db, 'users', userId, 'subscriptions', 'current'));
    if (!snap.exists()) return null;
    return snap.data() as SubscriptionRecord;
  } catch (error) {
    handleFirestoreError(error, OperationType.GET, path);
  }
}

export async function activateAnnualSubscription(
  userId: string
): Promise<SubscriptionRecord> {
  const path = `users/${userId}/subscriptions/current`;
  const subRef = doc(db, 'users', userId, 'subscriptions', 'current');
  const expiresDate = new Date(Date.now() + ANNUAL_PLAN_DAYS * 24 * 60 * 60 * 1000);

  const payload = {
    userId,
    plan: 'annual_pro' as const,
    status: 'active' as const,
    billingCycle: 'annual' as const,
    durationDays: ANNUAL_PLAN_DAYS,
    priceUsd: ANNUAL_PLAN_PRICE_USD,
    paymentMode: 'preview' as const,
    autoRenew: false,
    startedAt: serverTimestamp(),
    expiresAt: Timestamp.fromDate(expiresDate),
    updatedAt: serverTimestamp(),
  };

  try {
    const existing = await getDoc(subRef);
    if (existing.exists()) {
      await updateDoc(subRef, {
        plan: payload.plan,
        status: payload.status,
        billingCycle: payload.billingCycle,
        durationDays: payload.durationDays,
        priceUsd: payload.priceUsd,
        paymentMode: payload.paymentMode,
        autoRenew: payload.autoRenew,
        startedAt: payload.startedAt,
        expiresAt: payload.expiresAt,
        updatedAt: payload.updatedAt,
      });
    } else {
      await setDoc(subRef, payload);
    }

    const updated = await getDoc(subRef);
    return updated.data() as SubscriptionRecord;
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export async function cancelSubscriptionToFree(
  userId: string
): Promise<SubscriptionRecord> {
  const path = `users/${userId}/subscriptions/current`;
  const subRef = doc(db, 'users', userId, 'subscriptions', 'current');

  try {
    const existing = await getDoc(subRef);
    const baseData = {
      userId,
      plan: 'free' as const,
      status: 'canceled' as const,
      billingCycle: 'none' as const,
      durationDays: 0,
      priceUsd: 0,
      paymentMode: 'none' as const,
      autoRenew: false,
      expiresAt: null,
      updatedAt: serverTimestamp(),
    };

    if (existing.exists()) {
      await updateDoc(subRef, baseData);
    } else {
      await setDoc(subRef, {
        ...baseData,
        status: 'active',
        startedAt: serverTimestamp(),
      });
    }

    const updated = await getDoc(subRef);
    return updated.data() as SubscriptionRecord;
  } catch (error) {
    handleFirestoreError(error, OperationType.WRITE, path);
  }
}

export function isAnnualProActive(sub: SubscriptionRecord | null): boolean {
  if (!sub || sub.plan !== 'annual_pro' || sub.status !== 'active') return false;
  if (!sub.expiresAt) return false;
  return sub.expiresAt.toDate().getTime() > Date.now();
}

export function getDaysRemaining(sub: SubscriptionRecord | null): number {
  if (!sub || !sub.expiresAt) return 0;
  const diffMs = sub.expiresAt.toDate().getTime() - Date.now();
  if (diffMs <= 0) return 0;
  return Math.ceil(diffMs / (24 * 60 * 60 * 1000));
}
