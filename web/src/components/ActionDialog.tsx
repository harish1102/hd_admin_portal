import { targets } from '../mockData';
import type { Account } from '../types';
import { EnvBadge, PlatformBadge, StatusBadge } from './Badges';

export interface ActionState {
  phase: 'confirm' | 'running' | 'done' | 'refused';
  message?: string;
  before?: string;
  after?: string;
}

interface Props {
  account: Account;
  lock: boolean;
  state: ActionState;
  onConfirm: () => void;
  onClose: () => void;
}

export function ActionDialog({ account, lock, state, onConfirm, onClose }: Props) {
  const target = targets.find((t) => t.id === account.targetId)!;
  const verb = lock ? 'Lock' : 'Unlock';

  return (
    <div className="modal-backdrop" onClick={state.phase === 'running' ? undefined : onClose}>
      <div className="modal" onClick={(e) => e.stopPropagation()}>
        <div className="modal-head">
          <h3>
            {verb} account <span className="mono">{account.username}</span>
          </h3>
        </div>

        <div className="modal-body">
          <dl className="kv">
            <dt>Account</dt>
            <dd className="mono">{account.username}</dd>
            <dt>Target</dt>
            <dd className="mono">{target.name}</dd>
            <dt>Platform</dt>
            <dd>
              <PlatformBadge platform={target.platform} />{' '}
              <EnvBadge environment={target.environment} />
            </dd>
            <dt>Engine</dt>
            <dd>{target.engineLabel}</dd>
            <dt>Current status</dt>
            <dd>
              <StatusBadge status={account.status} />
            </dd>
            <dt>Account owner</dt>
            <dd>{account.owner}</dd>
          </dl>

          {state.phase === 'confirm' && (
            <>
              {target.environment === 'prod' && (
                <div className="callout callout-warn">
                  This is a <strong>production</strong> account. The account owner and the
                  owning DBA are notified automatically.
                </div>
              )}
              <div className="callout callout-info">
                {lock
                  ? 'The account will be prevented from signing in. Existing sessions are reported but not terminated.'
                  : 'The account will be able to sign in again. No password is changed or reset.'}
              </div>
            </>
          )}

          {state.phase === 'running' && (
            <div className="transition">
              <span className="spinner" />
              <span>
                Running on {target.name} and reading the account back to verify…
              </span>
            </div>
          )}

          {state.phase === 'done' && (
            <div className="callout callout-ok">
              <strong>Done.</strong> {state.message}
              <div style={{ marginTop: 6 }}>
                <span className="mono">{state.before}</span> →{' '}
                <span className="mono">{state.after}</span>
              </div>
            </div>
          )}

          {state.phase === 'refused' && (
            <div className="callout callout-danger">
              <strong>Refused.</strong> {state.message}
            </div>
          )}
        </div>

        <div className="modal-foot">
          {state.phase === 'confirm' ? (
            <>
              <button className="btn" onClick={onClose}>
                Cancel
              </button>
              <button
                className={`btn ${lock ? 'btn-danger' : 'btn-primary'}`}
                onClick={onConfirm}
              >
                {verb} account
              </button>
            </>
          ) : (
            <button
              className="btn btn-primary"
              onClick={onClose}
              disabled={state.phase === 'running'}
            >
              Close
            </button>
          )}
        </div>
      </div>
    </div>
  );
}
