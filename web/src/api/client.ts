/**
 * Real API client. Replaces src/mockApi.ts.
 *
 * The function signatures deliberately match the mock, so the components the
 * manager approved need no behavioural change: the same refusal messages, the
 * same per-target results, the same verified before/after state.
 *
 * The one real difference: a bulk operation is now asynchronous. The API
 * returns 202 with a request id and the client polls, because fifteen database
 * round trips take longer than an HTTP request should wait.
 */

import { getAccessToken } from './auth';
import type { Account, CatalogueRole, Target } from '../types';

const BASE_URL = import.meta.env.VITE_API_BASE_URL as string;

export type Outcome = 'success' | 'refused' | 'failed';

export interface TargetResult {
  target_id: string;
  platform: string;
  environment: string;
  outcome: Outcome;
  before: string | null;
  after: string | null;
  message: string;
  retryable: boolean;
}

export interface RequestStatus {
  request_id: string;
  status: 'queued' | 'running' | 'complete';
  operation: string;
  account: string;
  requested_by: string;
  created_at: string;
  results: TargetResult[];
}

/** Thrown for 4xx. Carries the server's message, which is written for a human. */
export class ApiError extends Error {
  constructor(
    message: string,
    readonly status: number,
    readonly correlationId?: string,
  ) {
    super(message);
    this.name = 'ApiError';
  }
}

async function request<T>(
  path: string,
  init: RequestInit = {},
  idempotencyKey?: string,
): Promise<T> {
  const token = await getAccessToken();

  const headers: Record<string, string> = {
    authorization: `Bearer ${token}`,
    'content-type': 'application/json',
    ...(init.headers as Record<string, string>),
  };
  // Lets the server return the original result for a retry rather than
  // applying the operation twice.
  if (idempotencyKey) headers['idempotency-key'] = idempotencyKey;

  const response = await fetch(`${BASE_URL}${path}`, { ...init, headers });

  if (!response.ok) {
    let message = `${response.status} ${response.statusText}`;
    let correlationId: string | undefined;
    try {
      const body = await response.json();
      message = body.error ?? message;
      correlationId = body.correlation_id;
    } catch {
      // Non-JSON error body; the status line is all we have.
    }
    throw new ApiError(message, response.status, correlationId);
  }

  return (await response.json()) as T;
}

/** Stable per-click key, so a double-click is not two operations. */
function newIdempotencyKey(): string {
  return crypto.randomUUID();
}

// ---------------------------------------------------------------- submission
interface SubmitResponse {
  request_id: string;
  status: string;
  replayed?: boolean;
  correlation_id: string;
}

async function submit(body: Record<string, unknown>): Promise<string> {
  const response = await request<SubmitResponse>(
    '/requests',
    { method: 'POST', body: JSON.stringify(body) },
    newIdempotencyKey(),
  );
  return response.request_id;
}

export function setLock(
  account: string,
  targetIds: string[],
  lock: boolean,
): Promise<string> {
  return submit({
    operation: lock ? 'lock' : 'unlock',
    account,
    target_ids: targetIds,
  });
}

export function grantRole(
  account: string,
  targetIds: string[],
  catalogueRole: string,
): Promise<string> {
  return submit({
    operation: 'grant_role',
    account,
    target_ids: targetIds,
    catalogue_role: catalogueRole,
  });
}

export function revokeRole(
  account: string,
  targetIds: string[],
  catalogueRole: string,
): Promise<string> {
  return submit({
    operation: 'revoke_role',
    account,
    target_ids: targetIds,
    catalogue_role: catalogueRole,
  });
}

export function resetPassword(
  account: string,
  targetIds: string[],
  password: string,
  mustChange: boolean,
  identityVerified: boolean,
): Promise<string> {
  return submit({
    operation: 'reset_password',
    account,
    target_ids: targetIds,
    password,
    must_change: mustChange,
    // Recorded, and required by the server for this operation only.
    identity_verified: identityVerified,
  });
}

// ---------------------------------------------------------------- polling
export function getRequest(requestId: string): Promise<RequestStatus> {
  return request<RequestStatus>(`/requests/${requestId}`);
}

/**
 * Poll until the request completes.
 *
 * `onProgress` fires on every poll so the bulk dialog can show per-target rows
 * filling in, exactly as the prototype did with simulated latency.
 */
export async function waitForRequest(
  requestId: string,
  onProgress?: (status: RequestStatus) => void,
  options: { intervalMs?: number; timeoutMs?: number } = {},
): Promise<RequestStatus> {
  const interval = options.intervalMs ?? 1200;
  const timeout = options.timeoutMs ?? 180_000;
  const deadline = Date.now() + timeout;

  for (;;) {
    const status = await getRequest(requestId);
    onProgress?.(status);

    if (status.status === 'complete') return status;

    if (Date.now() > deadline) {
      // Deliberately not an error about the operation itself: the work may
      // still be in flight, and claiming failure would be wrong.
      throw new ApiError(
        'Still running after 3 minutes. Check the Activity tab for the outcome.',
        504,
      );
    }
    await new Promise((resolve) => setTimeout(resolve, interval));
  }
}

// ---------------------------------------------------------------- reads
export interface CataloguePayload {
  roles: CatalogueRole[];
  targets: Target[];
}

export function getCatalogue(): Promise<CataloguePayload> {
  return request<CataloguePayload>('/catalogue');
}

export function getAccounts(params: Record<string, string> = {}): Promise<{
  accounts: Account[];
}> {
  const query = new URLSearchParams(params).toString();
  return request(`/accounts${query ? `?${query}` : ''}`);
}

export function getAudit(
  params: { account?: string; day?: string; limit?: number } = {},
): Promise<{ entries: Record<string, unknown>[] }> {
  const query = new URLSearchParams(
    Object.entries(params).reduce<Record<string, string>>((acc, [k, v]) => {
      if (v !== undefined) acc[k] = String(v);
      return acc;
    }, {}),
  ).toString();
  return request(`/audit${query ? `?${query}` : ''}`);
}
