/**
 * Simulated backend for the prototype.
 *
 * Mirrors the real design deliberately:
 *  - every call takes time, because a real call crosses Step Functions and a
 *    database round trip
 *  - protected accounts are REFUSED, never silently ignored
 *  - federated accounts are REFUSED with an explanation, because there is no
 *    local database account to lock
 *  - one target is simulated as unreachable, so bulk actions demonstrate
 *    PARTIAL success rather than pretending everything always works
 *  - every response reports verified before/after state, not "submitted"
 *
 * No network calls. Nothing here talks to a real database.
 */
import type { Account, CatalogueRole } from './types';

export interface ActionOutcome {
  ok: boolean;
  before: string;
  after: string;
  message: string;
}

/** Guardrail hit: the portal (and the database) decline to act. */
export class PortalRefusal extends Error {
  readonly before: string;
  readonly after: string;

  constructor(message: string, before: string, after: string) {
    super(message);
    this.name = 'PortalRefusal';
    this.before = before;
    this.after = after;
  }
}

/** Something went wrong: unreachable target, timeout, driver error. */
export class PortalFailure extends Error {
  readonly before: string;

  constructor(message: string, before: string) {
    super(message);
    this.name = 'PortalFailure';
    this.before = before;
  }
}

/** Simulated outage, to show partial success in bulk operations. */
const UNREACHABLE_TARGETS = new Set(['ora-test-01']);

const delay = (ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms));

function assertActionable(account: Account): void {
  if (account.isProtected) {
    throw new PortalRefusal(
      `${account.username} is a protected account and cannot be managed from this ` +
        `portal. Raise a request with the DBA team.`,
      account.status,
      account.status,
    );
  }
  if (account.isFederated) {
    throw new PortalRefusal(
      `${account.username} authenticates through IAM federation, so there is no local ` +
        `database account to lock. Disable the user in Entra ID instead.`,
      account.status,
      account.status,
    );
  }
}

export async function setAccountLock(
  account: Account,
  lock: boolean,
): Promise<ActionOutcome> {
  await delay(500 + Math.random() * 600);
  assertActionable(account);

  if (UNREACHABLE_TARGETS.has(account.targetId)) {
    throw new PortalFailure(
      `Could not reach ${account.targetId}: connection timed out after 10s. ` +
        `No change was made.`,
      account.status,
    );
  }

  const before = account.status;
  const after = lock ? 'locked' : 'unlocked';

  if (before === after) {
    return {
      ok: true,
      before,
      after,
      message: `Already ${after}. No change applied.`,
    };
  }

  return {
    ok: true,
    before,
    after,
    message: `Now ${after}. Verified by reading the account back.`,
  };
}

/**
 * Platforms where the database can force a password change at next login.
 *
 * Oracle   ALTER USER … PASSWORD EXPIRE
 * MSSQL    ALTER LOGIN … WITH PASSWORD = … MUST_CHANGE
 * MySQL    ALTER USER … PASSWORD EXPIRE
 *
 * Aurora PostgreSQL and Redshift have NO force-change-at-next-login concept.
 * A temporary password there stays valid until someone changes it, which is a
 * real gap in the policy rather than something the portal can paper over.
 */
export const MUST_CHANGE_SUPPORTED: Record<string, boolean> = {
  oracle: true,
  mssql: true,
  'aurora-mysql': true,
  'aurora-pg': false,
  redshift: false,
};

export async function resetPassword(
  account: Account,
  platform: string,
): Promise<ActionOutcome> {
  await delay(700 + Math.random() * 700);
  assertActionable(account);

  if (UNREACHABLE_TARGETS.has(account.targetId)) {
    throw new PortalFailure(
      `Could not reach ${account.targetId}: connection timed out after 10s. ` +
        `The password was not changed.`,
      'password unchanged',
    );
  }

  const mustChange = MUST_CHANGE_SUPPORTED[platform] ?? false;

  return {
    ok: true,
    before: 'previous password',
    after: mustChange ? 'temporary, must change at next login' : 'temporary password set',
    message: mustChange
      ? 'Password reset. The user must choose a new one at next login.'
      : 'Password reset. This platform cannot force a change at next login, so the ' +
        'temporary password stays valid until the user changes it.',
  };
}

export async function grantRole(
  account: Account,
  role: CatalogueRole,
): Promise<ActionOutcome> {
  await delay(800 + Math.random() * 700);
  assertActionable(account);

  if (account.roles.includes(role.name)) {
    return {
      ok: true,
      before: role.name,
      after: role.name,
      message: `${account.username} already holds ${role.name}. No change applied.`,
    };
  }

  const ttl = role.ttlHours
    ? ` Expires in ${Math.round(role.ttlHours / 24)} days.`
    : '';

  return {
    ok: true,
    before: account.roles.length ? account.roles.join(', ') : 'no roles',
    after: [...account.roles, role.name].join(', '),
    message: `Granted ${role.name} to ${account.username}.${ttl}`,
  };
}

export async function revokeRole(
  account: Account,
  roleName: string,
): Promise<ActionOutcome> {
  await delay(600 + Math.random() * 500);
  assertActionable(account);

  const remaining = account.roles.filter((r) => r !== roleName);

  return {
    ok: true,
    before: account.roles.join(', '),
    after: remaining.length ? remaining.join(', ') : 'no roles',
    message: `Revoked ${roleName} from ${account.username}.`,
  };
}
