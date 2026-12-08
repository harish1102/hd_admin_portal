import { useMemo, useState } from 'react';
import { ENV_ORDER, PLATFORM_LABELS, targetById, targets } from '../mockData';
import type { Account, Environment, Platform, Principal } from '../types';
import { EnvBadge, PlatformBadge, StatusBadge, formatWhen } from './Badges';

interface Props {
  accounts: Account[];
  onSingleLock: (account: Account) => void;
  onManageRoles: (account: Account) => void;
  onBulk: (accounts: Account[], lock: boolean) => void;
}

function groupByPrincipal(accounts: Account[]): Principal[] {
  const map = new Map<string, Account[]>();
  for (const a of accounts) {
    const list = map.get(a.username);
    if (list) list.push(a);
    else map.set(a.username, [a]);
  }
  return [...map.entries()]
    .map(([username, list]) => ({
      username,
      owner: list[0].owner,
      accounts: [...list].sort((x, y) => {
        const tx = targetById.get(x.targetId)!;
        const ty = targetById.get(y.targetId)!;
        if (tx.platform !== ty.platform) return tx.platform.localeCompare(ty.platform);
        return ENV_ORDER.indexOf(tx.environment) - ENV_ORDER.indexOf(ty.environment);
      }),
      lockedCount: list.filter((a) => a.status === 'locked').length,
      actionableCount: list.filter((a) => !a.isProtected && !a.isFederated).length,
    }))
    .sort((a, b) => {
      if (b.accounts.length !== a.accounts.length) {
        return b.accounts.length - a.accounts.length;
      }
      return a.username.localeCompare(b.username);
    });
}

export function AccountsTab({
  accounts,
  onSingleLock,
  onManageRoles,
  onBulk,
}: Props) {
  const [query, setQuery] = useState('');
  const [platform, setPlatform] = useState<Platform | 'all'>('all');
  const [environment, setEnvironment] = useState<Environment | 'all'>('all');
  const [status, setStatus] = useState<'all' | 'locked' | 'unlocked'>('all');
  const [expanded, setExpanded] = useState<Set<string>>(new Set(['spatel']));
  const [selected, setSelected] = useState<Set<string>>(new Set());

  const matches = useMemo(() => {
    const q = query.trim().toLowerCase();
    return accounts.filter((a) => {
      const target = targetById.get(a.targetId);
      if (!target) return false;
      if (platform !== 'all' && target.platform !== platform) return false;
      if (environment !== 'all' && target.environment !== environment) return false;
      if (status !== 'all' && a.status !== status) return false;
      if (
        q &&
        !a.username.toLowerCase().includes(q) &&
        !target.name.includes(q) &&
        !a.owner.toLowerCase().includes(q)
      ) {
        return false;
      }
      return true;
    });
  }, [accounts, query, platform, environment, status]);

  const principals = useMemo(() => groupByPrincipal(matches), [matches]);

  const selectedAccounts = useMemo(
    () => accounts.filter((a) => selected.has(a.id)),
    [accounts, selected],
  );

  const totalLocked = accounts.filter((a) => a.status === 'locked').length;
  const distinctPeople = new Set(accounts.map((a) => a.username)).size;

  function toggleExpand(username: string) {
    setExpanded((prev) => {
      const next = new Set(prev);
      if (next.has(username)) next.delete(username);
      else next.add(username);
      return next;
    });
  }

  function toggleSelect(id: string) {
    setSelected((prev) => {
      const next = new Set(prev);
      if (next.has(id)) next.delete(id);
      else next.add(id);
      return next;
    });
  }

  function selectAllFor(principal: Principal, on: boolean) {
    setSelected((prev) => {
      const next = new Set(prev);
      for (const a of principal.accounts) {
        if (a.isProtected || a.isFederated) continue;
        if (on) next.add(a.id);
        else next.delete(a.id);
      }
      return next;
    });
  }

  function runBulk(list: Account[], lock: boolean) {
    setSelected(new Set());
    onBulk(list, lock);
  }

  return (
    <>
      <div className="stats">
        <div className="stat">
          <div className="stat-label">People</div>
          <div className="stat-value">{distinctPeople}</div>
          <div className="stat-foot">{accounts.length} accounts total</div>
        </div>
        <div className="stat">
          <div className="stat-label">Locked accounts</div>
          <div className="stat-value warn">{totalLocked}</div>
          <div className="stat-foot">across all environments</div>
        </div>
        <div className="stat">
          <div className="stat-label">Targets</div>
          <div className="stat-value">{targets.length}</div>
          <div className="stat-foot">5 platforms × dev / test / prod</div>
        </div>
        <div className="stat">
          <div className="stat-label">Protected</div>
          <div className="stat-value">
            {accounts.filter((a) => a.isProtected || a.isFederated).length}
          </div>
          <div className="stat-foot">not manageable here</div>
        </div>
      </div>

      <div className="panel">
        <div className="panel-head">
          <h2>Accounts by person</h2>
          <div className="filters">
            <input
              className="input search"
              placeholder="Search person, owner or target…"
              value={query}
              onChange={(e) => setQuery(e.target.value)}
            />
            <select
              className="select"
              value={platform}
              onChange={(e) => setPlatform(e.target.value as Platform | 'all')}
            >
              <option value="all">All platforms</option>
              {(Object.keys(PLATFORM_LABELS) as Platform[]).map((p) => (
                <option key={p} value={p}>
                  {PLATFORM_LABELS[p]}
                </option>
              ))}
            </select>
            <select
              className="select"
              value={environment}
              onChange={(e) => setEnvironment(e.target.value as Environment | 'all')}
            >
              <option value="all">All environments</option>
              <option value="dev">Dev</option>
              <option value="test">Test</option>
              <option value="prod">Prod</option>
            </select>
            <select
              className="select"
              value={status}
              onChange={(e) =>
                setStatus(e.target.value as 'all' | 'locked' | 'unlocked')
              }
            >
              <option value="all">Any status</option>
              <option value="locked">Locked</option>
              <option value="unlocked">Unlocked</option>
            </select>
          </div>
        </div>

        <div className="table-wrap">
          <table>
            <thead>
              <tr>
                <th style={{ width: 34 }} />
                <th>Person</th>
                <th>Accounts</th>
                <th>Locked</th>
                <th>Platforms</th>
                <th style={{ textAlign: 'right' }}>Quick action</th>
              </tr>
            </thead>
            <tbody>
              {principals.map((p) => {
                const isOpen = expanded.has(p.username);
                const lockedActionable = p.accounts.filter(
                  (a) => a.status === 'locked' && !a.isProtected && !a.isFederated,
                );
                const platformsHeld = [
                  ...new Set(
                    p.accounts.map((a) => targetById.get(a.targetId)!.platform),
                  ),
                ];
                const allSelected =
                  p.actionableCount > 0 &&
                  p.accounts
                    .filter((a) => !a.isProtected && !a.isFederated)
                    .every((a) => selected.has(a.id));

                return [
                  <tr
                    key={p.username}
                    className="group-row"
                    onClick={() => toggleExpand(p.username)}
                  >
                    <td>
                      <span className={`chevron ${isOpen ? 'open' : ''}`}>›</span>
                    </td>
                    <td>
                      <div className="account-name">{p.username}</div>
                      <div className="account-owner">{p.owner}</div>
                    </td>
                    <td>{p.accounts.length}</td>
                    <td>
                      {p.lockedCount > 0 ? (
                        <span className="badge badge-locked">{p.lockedCount} locked</span>
                      ) : (
                        <span className="account-owner">none</span>
                      )}
                    </td>
                    <td>
                      {platformsHeld.map((pf) => (
                        <PlatformBadge key={pf} platform={pf} />
                      ))}
                    </td>
                    <td>
                      <div className="actions-cell">
                        {lockedActionable.length > 1 && (
                          <button
                            className="btn btn-sm btn-primary"
                            onClick={(e) => {
                              e.stopPropagation();
                              runBulk(lockedActionable, false);
                            }}
                          >
                            Unlock all {lockedActionable.length}
                          </button>
                        )}
                        {p.actionableCount > 1 && (
                          <button
                            className="btn btn-sm"
                            onClick={(e) => {
                              e.stopPropagation();
                              if (!isOpen) toggleExpand(p.username);
                              selectAllFor(p, !allSelected);
                            }}
                          >
                            {allSelected ? 'Clear selection' : 'Select all'}
                          </button>
                        )}
                      </div>
                    </td>
                  </tr>,

                  ...(isOpen
                    ? p.accounts.map((a) => {
                        const target = targetById.get(a.targetId)!;
                        const blocked = a.isProtected || a.isFederated;
                        return (
                          <tr key={a.id} className="child-row">
                            <td>
                              <input
                                type="checkbox"
                                checked={selected.has(a.id)}
                                disabled={blocked}
                                onChange={() => toggleSelect(a.id)}
                              />
                            </td>
                            <td>
                              <div className="child-indent">
                                <PlatformBadge platform={target.platform} />{' '}
                                <EnvBadge environment={target.environment} />
                                {a.isProtected && (
                                  <span
                                    className="badge badge-protected"
                                    title="Protected account: refused by the portal and by the database."
                                  >
                                    Protected
                                  </span>
                                )}
                                {a.isFederated && (
                                  <span
                                    className="badge badge-federated"
                                    title="IAM federated: no local database account exists to lock."
                                  >
                                    Federated
                                  </span>
                                )}
                              </div>
                            </td>
                            <td className="mono">{target.name}</td>
                            <td>
                              <StatusBadge status={a.status} />
                            </td>
                            <td>
                              {a.roles.length === 0 ? (
                                <span className="account-owner">—</span>
                              ) : (
                                a.roles.map((r) => (
                                  <span key={r} className="badge badge-role">
                                    {r}
                                  </span>
                                ))
                              )}
                              <div className="account-owner" style={{ marginTop: 2 }}>
                                last action {formatWhen(a.lastActionAt)}
                              </div>
                            </td>
                            <td>
                              <div className="actions-cell">
                                <button
                                  className={`btn btn-sm ${a.status === 'locked' ? 'btn-primary' : ''}`}
                                  disabled={blocked}
                                  onClick={() => onSingleLock(a)}
                                >
                                  {a.status === 'locked' ? 'Unlock' : 'Lock'}
                                </button>
                                <button
                                  className="btn btn-sm"
                                  disabled={blocked}
                                  onClick={() => onManageRoles(a)}
                                >
                                  Roles
                                </button>
                              </div>
                            </td>
                          </tr>
                        );
                      })
                    : []),
                ];
              })}
              {principals.length === 0 && (
                <tr>
                  <td colSpan={6} className="empty">
                    Nothing matches those filters.
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>
      </div>

      <p className="footnote">
        One person normally exists on several platforms in every environment, so the list
        is grouped by person rather than by account. Protected and federated accounts are
        shown rather than hidden, so a search returns an explanation instead of an empty
        result.
      </p>

      {selectedAccounts.length > 0 && (
        <div className="selection-bar">
          <span>
            <strong>{selectedAccounts.length}</strong> account
            {selectedAccounts.length === 1 ? '' : 's'} selected
          </span>
          <div className="selection-actions">
            <button className="btn btn-sm" onClick={() => setSelected(new Set())}>
              Clear
            </button>
            <button
              className="btn btn-sm btn-danger"
              onClick={() => runBulk(selectedAccounts, true)}
            >
              Lock selected
            </button>
            <button
              className="btn btn-sm btn-primary"
              onClick={() => runBulk(selectedAccounts, false)}
            >
              Unlock selected
            </button>
          </div>
        </div>
      )}
    </>
  );
}
