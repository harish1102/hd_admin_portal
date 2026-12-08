import type {
  Account,
  AuditEntry,
  CatalogueRole,
  CurrentUser,
  Environment,
  Platform,
  Target,
} from './types';

export const PLATFORM_LABELS: Record<Platform, string> = {
  oracle: 'Oracle',
  mssql: 'SQL Server',
  'aurora-pg': 'Aurora PostgreSQL',
  'aurora-mysql': 'Aurora MySQL',
  redshift: 'Redshift',
};

export const ENV_LABELS: Record<Environment, string> = {
  dev: 'DEV',
  test: 'TEST',
  prod: 'PROD',
};

export const ENV_ORDER: Environment[] = ['dev', 'test', 'prod'];

export const currentUser: CurrentUser = {
  name: 'Harish Kola',
  email: 'harish.kola@example.com',
  groups: ['ENT-APP-DBPORTAL-HLP'],
  roleLabel: 'Helpdesk',
};

/** 5 platforms x 3 environments = 15 targets. */
const ENGINE_LABELS: Record<Platform, string> = {
  oracle: 'Oracle 19c on EC2 Linux',
  mssql: 'SQL Server 2022 on EC2 Windows',
  'aurora-pg': 'Aurora PostgreSQL 16',
  'aurora-mysql': 'Aurora MySQL 8.0',
  redshift: 'Redshift Serverless',
};

const SHORT: Record<Platform, string> = {
  oracle: 'ora',
  mssql: 'mssql',
  'aurora-pg': 'apg',
  'aurora-mysql': 'amysql',
  redshift: 'rs',
};

export const targets: Target[] = (
  Object.keys(PLATFORM_LABELS) as Platform[]
).flatMap((platform) =>
  ENV_ORDER.map<Target>((environment) => ({
    id: `${SHORT[platform]}-${environment}-01`,
    name: `${SHORT[platform]}-${environment}-01`,
    platform,
    environment,
    engineLabel: ENGINE_LABELS[platform],
  })),
);

export const targetById = new Map(targets.map((t) => [t.id, t]));

const ALL_PLATFORMS = Object.keys(PLATFORM_LABELS) as Platform[];

function tid(platform: Platform, env: Environment): string {
  return `${SHORT[platform]}-${env}-01`;
}

let accountSeq = 0;

function makeAccount(
  username: string,
  owner: string,
  targetId: string,
  opts: Partial<Omit<Account, 'id' | 'username' | 'owner' | 'targetId'>> = {},
): Account {
  accountSeq += 1;
  return {
    id: `a-${String(accountSeq).padStart(3, '0')}`,
    username,
    owner,
    targetId,
    status: opts.status ?? 'unlocked',
    isProtected: opts.isProtected ?? false,
    isFederated: opts.isFederated ?? false,
    roles: opts.roles ?? [],
    lastActionAt: opts.lastActionAt ?? null,
  };
}

/** A person present on every platform in every environment: 15 accounts. */
function fullEstate(
  username: string,
  owner: string,
  lockedOn: string[] = [],
  rolesByTarget: Record<string, string[]> = {},
): Account[] {
  return ALL_PLATFORMS.flatMap((platform) =>
    ENV_ORDER.map((env) => {
      const targetId = tid(platform, env);
      return makeAccount(username, owner, targetId, {
        status: lockedOn.includes(targetId) ? 'locked' : 'unlocked',
        roles: rolesByTarget[targetId] ?? [],
        lastActionAt: lockedOn.includes(targetId) ? '2026-12-06T07:12:00Z' : null,
      });
    }),
  );
}

export const accounts: Account[] = [
  // ---------------------------------------------------------------------
  // spatel — present on all 5 platforms in all 3 environments (15 accounts).
  // Locked out of all three PROD targets after a password expiry: the
  // single most common real request, and the reason bulk action exists.
  // ---------------------------------------------------------------------
  ...fullEstate(
    'spatel',
    'Finance',
    [
      tid('oracle', 'prod'),
      tid('mssql', 'prod'),
      tid('aurora-pg', 'prod'),
      tid('aurora-mysql', 'prod'),
      tid('redshift', 'prod'),
    ],
    {
      [tid('oracle', 'prod')]: ['Finance_ReadOnly'],
      [tid('mssql', 'prod')]: ['Finance_ReadOnly'],
      [tid('aurora-pg', 'prod')]: ['Finance_ReadOnly'],
    },
  ),

  // --- jmorris: Aurora PostgreSQL only, all three environments ----------
  ...ENV_ORDER.map((env) =>
    makeAccount('jmorris', 'HR Systems', tid('aurora-pg', env), {
      status: env === 'prod' ? 'locked' : 'unlocked',
      roles: env === 'prod' ? ['HR_Reporting_ReadOnly'] : [],
      lastActionAt: env === 'prod' ? '2026-12-05T09:14:00Z' : null,
    }),
  ),

  // --- dkhan: Oracle, all three environments ---------------------------
  ...ENV_ORDER.map((env) =>
    makeAccount('dkhan', 'Finance', tid('oracle', env), {
      roles: env === 'prod' ? ['Finance_ReadOnly'] : [],
      lastActionAt: '2026-11-28T11:40:00Z',
    }),
  ),

  // --- rthomas: Aurora MySQL, all three environments -------------------
  ...ENV_ORDER.map((env) =>
    makeAccount('rthomas', 'Order Platform', tid('aurora-mysql', env)),
  ),

  // --- lchen: analytics across Redshift + Aurora PG --------------------
  makeAccount('lchen', 'Data & Analytics', tid('redshift', 'prod'), {
    roles: ['Analytics_ReadOnly'],
    lastActionAt: '2026-12-01T08:20:00Z',
  }),
  makeAccount('lchen', 'Data & Analytics', tid('redshift', 'test')),
  makeAccount('lchen', 'Data & Analytics', tid('aurora-pg', 'prod'), {
    roles: ['Analytics_ReadOnly'],
  }),

  // --- federated: no local DB account exists to lock -------------------
  makeAccount('ewilson', 'Data & Analytics', tid('redshift', 'prod'), {
    isFederated: true,
    roles: ['Analytics_ReadOnly'],
  }),

  // --- protected: refused by the portal AND by the database ------------
  makeAccount('SYS', 'DBA team', tid('oracle', 'prod'), { isProtected: true }),
  makeAccount('sa', 'DBA team', tid('mssql', 'prod'), {
    isProtected: true,
    status: 'locked',
  }),
  makeAccount('rdsadmin', 'AWS managed', tid('aurora-pg', 'prod'), {
    isProtected: true,
  }),
  makeAccount('svc_orderapi', 'Order Platform', tid('aurora-mysql', 'prod'), {
    isProtected: true,
  }),
];

export const catalogueRoles: CatalogueRole[] = [
  {
    id: 'role-hr-ro',
    name: 'HR_Reporting_ReadOnly',
    description: 'Read-only access to HR reporting schemas and views.',
    owner: 'DBA team',
    readOnly: true,
    ttlHours: 720,
    mappings: ENV_ORDER.flatMap((env) => [
      { targetId: tid('aurora-pg', env), grantStatement: 'GRANT hr_readonly TO :user' },
      {
        targetId: tid('mssql', env),
        grantStatement: 'ALTER ROLE db_datareader ADD MEMBER :user',
      },
      { targetId: tid('oracle', env), grantStatement: 'GRANT HR_RO_ROLE TO :user' },
    ]),
  },
  {
    id: 'role-fin-ro',
    name: 'Finance_ReadOnly',
    description: 'Read-only access to the finance ledger schemas.',
    owner: 'DBA team',
    readOnly: true,
    ttlHours: 720,
    mappings: ENV_ORDER.flatMap((env) => [
      { targetId: tid('oracle', env), grantStatement: 'GRANT FIN_RO_ROLE TO :user' },
      {
        targetId: tid('mssql', env),
        grantStatement: 'ALTER ROLE db_datareader ADD MEMBER :user',
      },
      { targetId: tid('aurora-pg', env), grantStatement: 'GRANT fin_readonly TO :user' },
    ]),
  },
  {
    id: 'role-analytics-ro',
    name: 'Analytics_ReadOnly',
    description: 'Read-only access to the analytics warehouse and marts.',
    owner: 'DBA team',
    readOnly: true,
    ttlHours: 168,
    mappings: ENV_ORDER.flatMap((env) => [
      {
        targetId: tid('redshift', env),
        grantStatement: 'GRANT ROLE analytics_ro TO :user',
      },
      {
        targetId: tid('aurora-pg', env),
        grantStatement: 'GRANT analytics_ro TO :user',
      },
    ]),
  },
  {
    id: 'role-app-support-ro',
    name: 'App_Support_ReadOnly',
    description: 'Read-only access used by application support during incidents.',
    owner: 'DBA team',
    readOnly: true,
    ttlHours: 24,
    mappings: ENV_ORDER.flatMap((env) => [
      {
        targetId: tid('aurora-mysql', env),
        grantStatement: 'GRANT app_support_ro TO :user',
      },
      {
        targetId: tid('aurora-pg', env),
        grantStatement: 'GRANT app_support_ro TO :user',
      },
    ]),
  },
];

export const initialAudit: AuditEntry[] = [
  {
    id: 'au-007',
    at: '2026-12-06T08:05:00Z',
    actor: 'harish.kola@example.com',
    action: 'Reset password',
    account: 'spatel',
    target: 'mssql-prod-01',
    before: 'previous password',
    after: 'temporary, must change at next login',
    result: 'success',
    detail:
      'Caller identity verified. Temporary password set, change required at next login. ' +
      'The password itself is not recorded.',
  },
  {
    id: 'au-006',
    at: '2026-12-06T08:04:00Z',
    actor: 'harish.kola@example.com',
    action: 'Reset password',
    account: 'spatel',
    target: 'apg-prod-01',
    before: 'previous password',
    after: 'temporary password set',
    result: 'success',
    detail:
      'Aurora PostgreSQL cannot force a change at next login, so the temporary ' +
      'password stays valid until the user changes it.',
  },
  {
    id: 'au-005',
    at: '2026-12-06T07:58:00Z',
    actor: 'priya.n@example.com',
    action: 'Reset password',
    account: 'ewilson',
    target: 'rs-prod-01',
    before: 'previous password',
    after: 'unchanged',
    result: 'refused',
    detail:
      'IAM-federated user: no database password exists to reset. Handle in Entra ID.',
  },
  {
    id: 'au-004',
    at: '2026-12-05T16:02:00Z',
    actor: 'priya.n@example.com',
    action: 'Lock account',
    account: 'spatel',
    target: 'mssql-prod-01',
    before: 'unlocked',
    after: 'locked',
    result: 'success',
    detail: 'Locked by password-expiry policy sweep.',
  },
  {
    id: 'au-003',
    at: '2026-12-05T11:48:00Z',
    actor: 'harish.kola@example.com',
    action: 'Lock account',
    account: 'rdsadmin',
    target: 'apg-prod-01',
    before: 'unlocked',
    after: 'unlocked',
    result: 'refused',
    detail: 'Protected account. Refused by portal and by database procedure.',
  },
  {
    id: 'au-002',
    at: '2026-12-05T09:14:00Z',
    actor: 'priya.n@example.com',
    action: 'Grant role HR_Reporting_ReadOnly',
    account: 'jmorris',
    target: 'apg-prod-01',
    before: 'no roles',
    after: 'HR_Reporting_ReadOnly',
    result: 'success',
    detail: 'Expires in 30 days (TTL 720h).',
  },
  {
    id: 'au-001',
    at: '2026-12-01T08:20:00Z',
    actor: 'omar.f@example.com',
    action: 'Grant role Analytics_ReadOnly',
    account: 'lchen',
    target: 'rs-prod-01',
    before: 'no roles',
    after: 'Analytics_ReadOnly',
    result: 'success',
  },
];
