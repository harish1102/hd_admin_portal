import { useState } from 'react';
import { Header } from './components/Header';
import { AccountsTab } from './components/AccountsTab';
import { ActionDialog, type ActionState } from './components/ActionDialog';
import {
  BulkDialog,
  type BulkItem,
  type BulkState,
} from './components/BulkDialog';
import { RolesDialog } from './components/RolesDialog';
import { ActivityTab } from './components/ActivityTab';
import { CatalogueTab } from './components/CatalogueTab';
import { PasswordTab, type ResetRequest } from './components/PasswordTab';
import {
  accounts as seedAccounts,
  catalogueRoles,
  currentUser,
  initialAudit,
  targetById,
} from './mockData';
import {
  PortalFailure,
  PortalRefusal,
  grantRole,
  resetPassword,
  revokeRole,
  setAccountLock,
} from './mockApi';
import type { Account, AuditEntry } from './types';

type Tab = 'accounts' | 'password' | 'activity' | 'catalogue';

interface Toast {
  id: number;
  kind: 'ok' | 'refused';
  title: string;
  body: string;
}

let auditSeq = 1000;
let toastSeq = 1;

export default function App() {
  const [tab, setTab] = useState<Tab>('accounts');
  const [accounts, setAccounts] = useState<Account[]>(seedAccounts);
  const [audit, setAudit] = useState<AuditEntry[]>(initialAudit);
  const [toasts, setToasts] = useState<Toast[]>([]);

  const [lockTarget, setLockTarget] = useState<Account | null>(null);
  const [lockState, setLockState] = useState<ActionState>({ phase: 'confirm' });
  const [rolesTarget, setRolesTarget] = useState<Account | null>(null);
  const [rolesBusy, setRolesBusy] = useState(false);
  const [bulk, setBulk] = useState<BulkState | null>(null);
  const [resetRunning, setResetRunning] = useState(false);
  const [resetResults, setResetResults] = useState<BulkItem[] | null>(null);
  const [revealedPassword, setRevealedPassword] = useState<string | null>(null);

  function pushToast(kind: Toast['kind'], title: string, body: string) {
    const id = toastSeq++;
    setToasts((prev) => [...prev, { id, kind, title, body }]);
    setTimeout(() => setToasts((prev) => prev.filter((t) => t.id !== id)), 6000);
  }

  function pushAudit(entry: Omit<AuditEntry, 'id' | 'at' | 'actor'>) {
    setAudit((prev) => [
      {
        ...entry,
        id: `au-${auditSeq++}`,
        at: new Date().toISOString(),
        actor: currentUser.email,
      },
      ...prev,
    ]);
  }

  const targetName = (account: Account) =>
    targetById.get(account.targetId)?.name ?? account.targetId;

  // ---------------------------------------------------------------- single
  async function confirmLock() {
    if (!lockTarget) return;
    const account = lockTarget;
    const lock = account.status === 'unlocked';
    setLockState({ phase: 'running' });

    try {
      const outcome = await setAccountLock(account, lock);
      setAccounts((prev) =>
        prev.map((a) =>
          a.id === account.id
            ? {
                ...a,
                status: lock ? 'locked' : 'unlocked',
                lastActionAt: new Date().toISOString(),
              }
            : a,
        ),
      );
      setLockState({
        phase: 'done',
        message: outcome.message,
        before: outcome.before,
        after: outcome.after,
      });
      pushAudit({
        action: lock ? 'Lock account' : 'Unlock account',
        account: account.username,
        target: targetName(account),
        before: outcome.before,
        after: outcome.after,
        result: 'success',
      });
      pushToast('ok', lock ? 'Account locked' : 'Account unlocked', outcome.message);
    } catch (err) {
      if (err instanceof PortalRefusal) {
        setLockState({ phase: 'refused', message: err.message });
        pushAudit({
          action: lock ? 'Lock account' : 'Unlock account',
          account: account.username,
          target: targetName(account),
          before: err.before,
          after: err.after,
          result: 'refused',
          detail: err.message,
        });
        pushToast('refused', 'Action refused', err.message);
      } else {
        const failure = err as PortalFailure;
        setLockState({ phase: 'refused', message: failure.message });
        pushAudit({
          action: lock ? 'Lock account' : 'Unlock account',
          account: account.username,
          target: targetName(account),
          before: failure.before,
          after: failure.before,
          result: 'failed',
          detail: failure.message,
        });
        pushToast('refused', 'Action failed', failure.message);
      }
    }
  }

  // ---------------------------------------------------------------- bulk
  function openBulk(list: Account[], lock: boolean) {
    setBulk({
      lock,
      phase: 'confirm',
      items: list.map<BulkItem>((a) => ({
        accountId: a.id,
        username: a.username,
        targetId: a.targetId,
        status: 'pending',
      })),
    });
  }

  async function runBulk() {
    if (!bulk) return;
    const lock = bulk.lock;
    setBulk({ ...bulk, phase: 'running' });

    let okCount = 0;
    let badCount = 0;

    for (const item of bulk.items) {
      const account = accounts.find((a) => a.id === item.accountId);
      if (!account) continue;

      setBulk((prev) =>
        prev
          ? {
              ...prev,
              items: prev.items.map((i) =>
                i.accountId === item.accountId ? { ...i, status: 'running' } : i,
              ),
            }
          : prev,
      );

      try {
        const outcome = await setAccountLock(account, lock);
        okCount += 1;
        setAccounts((prev) =>
          prev.map((a) =>
            a.id === account.id
              ? {
                  ...a,
                  status: lock ? 'locked' : 'unlocked',
                  lastActionAt: new Date().toISOString(),
                }
              : a,
          ),
        );
        setBulk((prev) =>
          prev
            ? {
                ...prev,
                items: prev.items.map((i) =>
                  i.accountId === item.accountId
                    ? {
                        ...i,
                        status: 'success',
                        before: outcome.before,
                        after: outcome.after,
                      }
                    : i,
                ),
              }
            : prev,
        );
        pushAudit({
          action: lock ? 'Lock account' : 'Unlock account',
          account: account.username,
          target: targetName(account),
          before: outcome.before,
          after: outcome.after,
          result: 'success',
          detail: 'Part of a bulk request.',
        });
      } catch (err) {
        badCount += 1;
        const refused = err instanceof PortalRefusal;
        const message = (err as Error).message;
        const before = refused
          ? (err as PortalRefusal).before
          : (err as PortalFailure).before;

        setBulk((prev) =>
          prev
            ? {
                ...prev,
                items: prev.items.map((i) =>
                  i.accountId === item.accountId
                    ? { ...i, status: refused ? 'refused' : 'failed', message }
                    : i,
                ),
              }
            : prev,
        );
        pushAudit({
          action: lock ? 'Lock account' : 'Unlock account',
          account: account.username,
          target: targetName(account),
          before,
          after: before,
          result: refused ? 'refused' : 'failed',
          detail: message,
        });
      }
    }

    setBulk((prev) => (prev ? { ...prev, phase: 'done' } : prev));
    pushToast(
      badCount === 0 ? 'ok' : 'refused',
      badCount === 0 ? 'Bulk action complete' : 'Bulk action partly complete',
      `${okCount} succeeded, ${badCount} did not. Every target was verified individually.`,
    );
  }

  // ---------------------------------------------------------------- reset
  async function runReset(request: ResetRequest) {
    setResetRunning(true);
    setRevealedPassword(null);

    const items: BulkItem[] = request.accounts.map((a) => ({
      accountId: a.id,
      username: a.username,
      targetId: a.targetId,
      status: 'pending',
    }));
    setResetResults(items);

    for (const account of request.accounts) {
      const platform = targetById.get(account.targetId)!.platform;

      setResetResults((prev) =>
        prev
          ? prev.map((i) =>
              i.accountId === account.id ? { ...i, status: 'running' } : i,
            )
          : prev,
      );

      try {
        const outcome = await resetPassword(account, platform);
        setResetResults((prev) =>
          prev
            ? prev.map((i) =>
                i.accountId === account.id
                  ? {
                      ...i,
                      status: 'success',
                      before: outcome.before,
                      after: outcome.after,
                      message: outcome.message,
                    }
                  : i,
              )
            : prev,
        );
        pushAudit({
          action: 'Reset password',
          account: account.username,
          target: targetName(account),
          before: 'previous password',
          after: outcome.after,
          result: 'success',
          // The password itself is deliberately never recorded.
          detail: request.mustChange
            ? 'Temporary password set. Change required at next login where supported.'
            : 'Temporary password set. No change-at-next-login requested.',
        });
      } catch (err) {
        const refused = err instanceof PortalRefusal;
        const message = (err as Error).message;
        setResetResults((prev) =>
          prev
            ? prev.map((i) =>
                i.accountId === account.id
                  ? { ...i, status: refused ? 'refused' : 'failed', message }
                  : i,
              )
            : prev,
        );
        pushAudit({
          action: 'Reset password',
          account: account.username,
          target: targetName(account),
          before: 'previous password',
          after: 'unchanged',
          result: refused ? 'refused' : 'failed',
          detail: message,
        });
      }
    }

    setRevealedPassword(request.password);
    setResetRunning(false);
    pushToast(
      'ok',
      'Password reset complete',
      'The temporary password is shown once on screen. It is not in the audit log.',
    );
  }

  // ---------------------------------------------------------------- roles
  async function doGrant(roleId: string) {
    if (!rolesTarget) return;
    const role = catalogueRoles.find((r) => r.id === roleId);
    if (!role) return;
    const account = rolesTarget;
    setRolesBusy(true);

    try {
      const outcome = await grantRole(account, role);
      const updated: Account = {
        ...account,
        roles: account.roles.includes(role.name)
          ? account.roles
          : [...account.roles, role.name],
        lastActionAt: new Date().toISOString(),
      };
      setAccounts((prev) => prev.map((a) => (a.id === account.id ? updated : a)));
      setRolesTarget(updated);
      pushAudit({
        action: `Grant role ${role.name}`,
        account: account.username,
        target: targetName(account),
        before: outcome.before,
        after: outcome.after,
        result: 'success',
        detail: role.ttlHours
          ? `Expires after ${Math.round(role.ttlHours / 24)} days (TTL ${role.ttlHours}h).`
          : undefined,
      });
      pushToast('ok', 'Role granted', outcome.message);
    } catch (err) {
      pushToast('refused', 'Grant refused', (err as Error).message);
    } finally {
      setRolesBusy(false);
    }
  }

  async function doRevoke(roleName: string) {
    if (!rolesTarget) return;
    const account = rolesTarget;
    setRolesBusy(true);

    try {
      const outcome = await revokeRole(account, roleName);
      const updated: Account = {
        ...account,
        roles: account.roles.filter((r) => r !== roleName),
        lastActionAt: new Date().toISOString(),
      };
      setAccounts((prev) => prev.map((a) => (a.id === account.id ? updated : a)));
      setRolesTarget(updated);
      pushAudit({
        action: `Revoke role ${roleName}`,
        account: account.username,
        target: targetName(account),
        before: outcome.before,
        after: outcome.after,
        result: 'success',
      });
      pushToast('ok', 'Role revoked', outcome.message);
    } catch (err) {
      pushToast('refused', 'Revoke refused', (err as Error).message);
    } finally {
      setRolesBusy(false);
    }
  }

  return (
    <>
      <Header user={currentUser} />

      <nav className="tabs">
        <button
          className={`tab ${tab === 'accounts' ? 'active' : ''}`}
          onClick={() => setTab('accounts')}
        >
          Accounts
          <span className="tab-count">{accounts.length}</span>
        </button>
        <button
          className={`tab ${tab === 'password' ? 'active' : ''}`}
          onClick={() => setTab('password')}
        >
          Reset password
        </button>
        <button
          className={`tab ${tab === 'activity' ? 'active' : ''}`}
          onClick={() => setTab('activity')}
        >
          Activity
          <span className="tab-count">{audit.length}</span>
        </button>
        <button
          className={`tab ${tab === 'catalogue' ? 'active' : ''}`}
          onClick={() => setTab('catalogue')}
        >
          Role catalogue
          <span className="tab-count">{catalogueRoles.length}</span>
        </button>
      </nav>

      <main className="page">
        {tab === 'accounts' && (
          <AccountsTab
            accounts={accounts}
            onSingleLock={(a) => {
              setLockState({ phase: 'confirm' });
              setLockTarget(a);
            }}
            onManageRoles={(a) => setRolesTarget(a)}
            onBulk={openBulk}
          />
        )}
        {tab === 'password' && (
          <PasswordTab
            accounts={accounts}
            running={resetRunning}
            results={resetResults}
            revealedPassword={revealedPassword}
            onSubmit={runReset}
            onClear={() => {
              setResetResults(null);
              setRevealedPassword(null);
            }}
          />
        )}
        {tab === 'activity' && <ActivityTab entries={audit} />}
        {tab === 'catalogue' && <CatalogueTab />}
      </main>

      {lockTarget && (
        <ActionDialog
          account={lockTarget}
          lock={lockTarget.status === 'unlocked'}
          state={lockState}
          onConfirm={confirmLock}
          onClose={() => setLockTarget(null)}
        />
      )}

      {bulk && (
        <BulkDialog state={bulk} onConfirm={runBulk} onClose={() => setBulk(null)} />
      )}

      {rolesTarget && (
        <RolesDialog
          account={rolesTarget}
          busy={rolesBusy}
          onGrant={doGrant}
          onRevoke={doRevoke}
          onClose={() => setRolesTarget(null)}
        />
      )}

      <div className="toasts">
        {toasts.map((t) => (
          <div key={t.id} className={`toast ${t.kind}`}>
            <div className="toast-title">{t.title}</div>
            <div>{t.body}</div>
          </div>
        ))}
      </div>
    </>
  );
}
