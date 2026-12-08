import { ENV_LABELS, PLATFORM_LABELS } from '../mockData';
import type { AccountStatus, AuditResult, Environment, Platform } from '../types';

export function PlatformBadge({ platform }: { platform: Platform }) {
  return <span className="badge badge-platform">{PLATFORM_LABELS[platform]}</span>;
}

export function EnvBadge({ environment }: { environment: Environment }) {
  return (
    <span className={`badge badge-env-${environment}`}>{ENV_LABELS[environment]}</span>
  );
}

export function StatusBadge({ status }: { status: AccountStatus }) {
  return (
    <span className={`badge ${status === 'locked' ? 'badge-locked' : 'badge-unlocked'}`}>
      {status === 'locked' ? 'Locked' : 'Unlocked'}
    </span>
  );
}

export function ResultBadge({ result }: { result: AuditResult }) {
  const cls =
    result === 'success'
      ? 'badge-success'
      : result === 'refused'
        ? 'badge-refused'
        : 'badge-failed';
  const label =
    result === 'success' ? 'Success' : result === 'refused' ? 'Refused' : 'Failed';
  return <span className={`badge ${cls}`}>{label}</span>;
}

export function formatWhen(iso: string | null): string {
  if (!iso) return '—';
  return new Date(iso).toLocaleString(undefined, {
    year: 'numeric',
    month: 'short',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
  });
}
