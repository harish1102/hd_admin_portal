import { useState } from 'react';
import { catalogueRoles, targets } from '../mockData';
import type { Account } from '../types';
import { EnvBadge, PlatformBadge } from './Badges';

interface Props {
  account: Account;
  busy: boolean;
  onGrant: (roleId: string) => void;
  onRevoke: (roleName: string) => void;
  onClose: () => void;
}

export function RolesDialog({ account, busy, onGrant, onRevoke, onClose }: Props) {
  const target = targets.find((t) => t.id === account.targetId)!;

  // Only roles that actually have a mapping for this target can be granted.
  const available = catalogueRoles.filter(
    (r) =>
      r.mappings.some((m) => m.targetId === target.id) &&
      !account.roles.includes(r.name),
  );

  const [selected, setSelected] = useState(available[0]?.id ?? '');
  const selectedRole = catalogueRoles.find((r) => r.id === selected);

  return (
    <div className="modal-backdrop" onClick={busy ? undefined : onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <h3>
            Manage roles — <span className="mono">{account.username}</span>
          </h3>
        </div>

        <div className="modal-body">
          <dl className="kv">
            <dt>Target</dt>
            <dd className="mono">{target.name}</dd>
            <dt>Platform</dt>
            <dd>
              <PlatformBadge platform={target.platform} />{' '}
              <EnvBadge environment={target.environment} />
            </dd>
          </dl>

          <span className="field-label">Currently held</span>
          {account.roles.length === 0 ? (
            <p className="account-owner" style={{ marginTop: 0 }}>
              No roles granted.
            </p>
          ) : (
            <ul className="role-list">
              {account.roles.map((r) => (
                <li key={r}>
                  <span className="mono">{r}</span>
                  <button
                    className="btn btn-sm"
                    disabled={busy}
                    onClick={() => onRevoke(r)}
                  >
                    Revoke
                  </button>
                </li>
              ))}
            </ul>
          )}

          <span className="field-label">Grant a predefined role</span>
          {available.length === 0 ? (
            <p className="account-owner" style={{ marginTop: 0 }}>
              No further catalogue roles apply to this target.
            </p>
          ) : (
            <>
              <select
                className="select"
                style={{ width: '100%' }}
                value={selected}
                onChange={(e) => setSelected(e.target.value)}
                disabled={busy}
              >
                {available.map((r) => (
                  <option key={r.id} value={r.id}>
                    {r.name}
                  </option>
                ))}
              </select>

              {selectedRole && (
                <div className="callout callout-info" style={{ marginTop: 12 }}>
                  {selectedRole.description}
                  <div style={{ marginTop: 6 }}>
                    Read-only · owned by {selectedRole.owner}
                    {selectedRole.ttlHours
                      ? ` · expires after ${Math.round(selectedRole.ttlHours / 24)} days`
                      : ''}
                  </div>
                </div>
              )}
            </>
          )}

          <div className="callout callout-warn">
            Only roles published in the catalogue can be granted. The catalogue is
            authored by the DBA team in Git and reviewed by pull request. Production
            entries are read-only by policy.
          </div>
        </div>

        <div className="modal-foot">
          <button className="btn" onClick={onClose} disabled={busy}>
            Close
          </button>
          <button
            className="btn btn-primary"
            disabled={busy || !selected}
            onClick={() => onGrant(selected)}
          >
            {busy ? 'Working…' : 'Grant role'}
          </button>
        </div>
      </div>
    </div>
  );
}
