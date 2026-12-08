export type Platform =
  | 'oracle'
  | 'mssql'
  | 'aurora-pg'
  | 'aurora-mysql'
  | 'redshift';

export type Environment = 'dev' | 'test' | 'prod';

export type AccountStatus = 'unlocked' | 'locked';

export interface Target {
  id: string;
  name: string;
  platform: Platform;
  environment: Environment;
  engineLabel: string;
}

export interface Account {
  id: string;
  username: string;
  targetId: string;
  status: AccountStatus;
  /** Protected accounts can never be managed from the portal. */
  isProtected: boolean;
  /** IAM/Entra federated users have no local DB account to lock. */
  isFederated: boolean;
  roles: string[];
  owner: string;
  lastActionAt: string | null;
}

/** All accounts belonging to one person, across every platform and environment. */
export interface Principal {
  username: string;
  owner: string;
  accounts: Account[];
  lockedCount: number;
  actionableCount: number;
}

export interface RoleMapping {
  targetId: string;
  grantStatement: string;
}

export interface CatalogueRole {
  id: string;
  name: string;
  description: string;
  owner: string;
  readOnly: boolean;
  ttlHours: number | null;
  mappings: RoleMapping[];
}

export type AuditResult = 'success' | 'refused' | 'failed';

export interface AuditEntry {
  id: string;
  at: string;
  actor: string;
  action: string;
  account: string;
  target: string;
  before: string;
  after: string;
  result: AuditResult;
  detail?: string;
}

export interface CurrentUser {
  name: string;
  email: string;
  groups: string[];
  roleLabel: string;
}
