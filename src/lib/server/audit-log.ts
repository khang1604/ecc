export type AuditEventType =
  | 'AUTH_REGISTER_SUCCESS'
  | 'AUTH_LOGIN_SUCCESS'
  | 'AUTH_LOGIN_FAILED'
  | 'AUTH_LOGOUT'
  | 'RATE_LIMIT_BLOCKED'
  | 'KEY_RESET'
  | 'OPK_REFILL'
  | 'OPK_DEPLETED'
  | 'BOLA_FORBIDDEN'
  | 'MESSAGE_RELAYED'
  | 'INTERNAL_ERROR'
  | 'HEALTH_CHECK_FAILED';

export interface AuditLogEntry {
  eventType: AuditEventType;
  userId: string | null;
  clientIp: string;
  status: 'ok' | 'denied' | 'error';
  detail?: string;
}

/**
 * Emits structured UTC ISO-8601 JSON audit logs with zero secrets or message content.
 */
export function writeAuditLog(entry: AuditLogEntry): void {
  const record = {
    timestamp: new Date().toISOString(),
    event_type: entry.eventType,
    user_id: entry.userId,
    client_ip: entry.clientIp,
    status: entry.status,
    detail: entry.detail ?? null,
  };
  if (entry.status === 'error') {
    console.error(JSON.stringify(record));
    return;
  }
  console.info(JSON.stringify(record));
}
