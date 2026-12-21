export interface Row {
  [field: string]: string;
}

export interface Rule {
  id: string;
  title: string;
  table: string;
  fields: string[];
  // Encoded query for events at or after `since` ("YYYY-MM-DD HH:MM:SS", UTC).
  query: (since: string) => string;
  technique: { id: string; name: string; tactic: string };
  // Single-actor aggregate threshold: below this many matches, no finding is raised.
  minMatches?: number;
  actor: (row: Row) => string;
  // Never include old/new field values: they can hold secrets (e.g. OAuth client secrets).
  summary: (row: Row) => string;
}

const audit = (tablename: string) => (since: string) => `tablename=${tablename}^sys_created_on>=${since}`;
const auditActor = (r: Row) => r.user || r.sys_created_by || "unknown";
const auditSummary = (r: Row) => `${r.tablename}.${r.fieldname || "(record)"} changed`;
const auditFields = ["user", "sys_created_by", "sys_created_on", "tablename", "fieldname", "documentkey"];
const createdBy = (r: Row) => r.sys_created_by || "unknown";

// shortcut: queries and field names follow stock ServiceNow table schemas but are not yet
// verified against a live instance; syslog has no real actor field, so syslog rules fall back
// to sys_created_by. Upgrade once run against a client instance.
export const RULES: Rule[] = [
  {
    id: "failed-login-burst",
    title: "Burst of failed logins",
    table: "syslog",
    fields: ["sys_created_by", "sys_created_on", "source", "level"],
    query: (since) => `messageLIKEfailed login^sys_created_on>=${since}`,
    technique: { id: "T1110", name: "Brute Force", tactic: "Credential Access" },
    minMatches: 10,
    actor: createdBy,
    summary: (r) => `failed login logged by ${r.source || "unknown source"}`,
  },
  {
    id: "role-grant",
    title: "Role assignment changed",
    table: "sys_audit",
    fields: auditFields,
    query: audit("sys_user_has_role"),
    technique: { id: "T1098", name: "Account Manipulation", tactic: "Privilege Escalation" },
    actor: auditActor,
    summary: auditSummary,
  },
  {
    id: "impersonation",
    title: "User impersonation",
    table: "syslog",
    fields: ["sys_created_by", "sys_created_on", "source"],
    query: (since) => `messageLIKEimpersonat^sys_created_on>=${since}`,
    technique: { id: "T1134", name: "Access Token Manipulation", tactic: "Privilege Escalation" },
    actor: createdBy,
    summary: (r) => `impersonation event logged by ${r.source || "unknown source"}`,
  },
  {
    id: "acl-change",
    title: "Access control (ACL) changed",
    table: "sys_audit",
    fields: auditFields,
    query: audit("sys_security_acl"),
    technique: { id: "T1562", name: "Impair Defenses", tactic: "Defense Evasion" },
    actor: auditActor,
    summary: auditSummary,
  },
  {
    id: "oauth-entity-change",
    title: "OAuth application registration changed",
    table: "sys_audit",
    fields: auditFields,
    query: audit("oauth_entity"),
    technique: { id: "T1098.001", name: "Account Manipulation: Additional Cloud Credentials", tactic: "Persistence" },
    actor: auditActor,
    summary: auditSummary,
  },
  {
    id: "script-change",
    title: "Server-side script changed",
    table: "sys_update_xml",
    fields: ["sys_created_by", "sys_created_on", "type", "target_name"],
    query: (since) => `type=Business Rule^ORtype=Script Include^ORtype=Scheduled Script Execution^sys_created_on>=${since}`,
    technique: { id: "T1546", name: "Event Triggered Execution", tactic: "Persistence" },
    actor: createdBy,
    summary: (r) => `${r.type} '${r.target_name}' updated`,
  },
  {
    id: "new-scheduled-job",
    title: "Scheduled script created",
    table: "sysauto_script",
    fields: ["sys_created_by", "sys_created_on", "name"],
    query: (since) => `sys_created_on>=${since}`,
    technique: { id: "T1053", name: "Scheduled Task/Job", tactic: "Persistence" },
    actor: createdBy,
    summary: (r) => `scheduled script '${r.name}' created`,
  },
];
