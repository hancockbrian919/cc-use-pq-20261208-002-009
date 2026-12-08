// 中心侧对已授予现场份额的保守占用投影。
//
// 关键不变量：
// - 尚未收到任何现场台账包的授权，中心没有证据说明其用量，按整份份额保留；
// - 已归并的授权按经密码核验的记录投影：已送达与已外发未回结果都继续占用，
//   只有有证明的未送达/撤销/过期/未用余数才转为可再分配。
// 这样晚到、重复或旧快照上传都不会把仍可能在途的字节重新发给别人。

export function grantHoldBytes(db, grant, now) {
  if (grant.last_merge === null || grant.last_merge === undefined) {
    return grant.bytes;
  }
  const row = db.prepare(`
    SELECT COALESCE(SUM(CASE
      WHEN observation = 'delivered' THEN bytes
      WHEN observation IN ('departed', 'uncertain') THEN bytes
      WHEN observation = 'reserved' AND expires_at > ? THEN bytes
      ELSE 0
    END), 0) AS held
    FROM site_records WHERE grant_id = ?
  `).get(now, grant.grant_id);
  return row.held;
}

export function siteHoldForRoute(db, route, day, now) {
  const grants = db.prepare('SELECT * FROM site_grants WHERE route = ? AND day = ?').all(route, day);
  return grants.reduce((total, grant) => total + grantHoldBytes(db, grant, now), 0);
}

// 单份授权的值守员视角：已用掉 / 仍未确定 / 在途预留 / 可重新分配，以及实际凭证。
export function grantBoardView(db, grant, now) {
  const body = JSON.parse(grant.body);
  const records = db.prepare(
    'SELECT * FROM site_records WHERE grant_id = ? ORDER BY id'
  ).all(grant.grant_id);
  let used = 0;
  let undetermined = 0;
  let activeReserved = 0;
  const vouchers = records.map(record => {
    if (record.observation === 'delivered') {
      used += record.bytes;
    } else if (record.observation === 'departed' || record.observation === 'uncertain') {
      undetermined += record.bytes;
    } else if (record.observation === 'reserved' && record.expires_at > now) {
      activeReserved += record.bytes;
    }
    return {
      id: record.id,
      route: record.route,
      zone: record.zone,
      state: record.state,
      observation: record.observation,
      bytes: record.bytes,
      charged: record.charged,
      expiresAt: record.expires_at,
      permitHash: record.permit_hash,
      mergedAt: record.last_seen
    };
  });
  const reported = grant.last_merge !== null && grant.last_merge !== undefined;
  const reallocatable = reported
    ? Math.max(0, grant.bytes - used - undetermined - activeReserved)
    : 0;
  return {
    grantId: grant.grant_id,
    route: grant.route,
    zone: grant.zone,
    siteKey: grant.site_key,
    granted: grant.bytes,
    policyVersion: grant.policy_version,
    policyHash: grant.policy_hash,
    fields: body.fields,
    issuedAt: grant.issued_at,
    expiresAt: grant.expires_at,
    reported,
    lastMerge: grant.last_merge ?? null,
    used,
    undetermined,
    activeReserved,
    reallocatable,
    hold: grantHoldBytes(db, grant, now),
    vouchers
  };
}
