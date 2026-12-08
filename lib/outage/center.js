import { atomic, desk, moveClock, policyRow } from '../database.js';
import { canonical, check, digest, ident, instant, integer, RuleError } from '../format.js';
import { append, eventHash, genesis } from '../journal/events.js';
import { usedByRoute } from '../dispatch/quota.js';
import { signDocument, verifyDocument } from '../signature.js';
import { dayMs, routeFor } from '../policy/contract.js';
import {
  GRANT_PURPOSE, LEDGER_PURPOSE, readGrantBody, readGrantRequest,
  readLedgerCheckpoint, readSiteBundle
} from './contract.js';
import { grantBoardView, grantHoldBytes, siteHoldForRoute } from './projection.js';
import { verifySiteEvidence } from './verify.js';

// 中心提前为一处现场签发独立可核验的份额与资料范围。
// 同一线路当日全部已授予份额（含已合并后的保守占用）不得超过合计日额度。
export function issueGrant(db, input, privateKey, now) {
  const request = readGrantRequest(input);
  instant(now, '签发时间');
  return atomic(db, () => {
    const { issuer_key } = moveClock(db, now);
    const { body: policy } = policyRow(db);
    const route = policy.routes.find(item => item.id === request.route);
    check(route, 'blocked_route', '策略未列出该线路');
    const zones = route.zones ?? [route.zone];
    check(zones.includes(request.zone), 'zone_not_listed', '线路策略未列出该现场分区');
    check(request.siteKey !== issuer_key, 'key_reuse', '现场值守钥不得与中心签发钥相同');
    check(request.siteKey !== route.witness, 'key_reuse', '现场值守钥不得与线路见证钥相同');

    const day = request.day ?? Math.floor(now / dayMs);
    integer(day, 'UTC 日编号', 18262, 47480);
    check(now < (day + 1) * dayMs, 'grant_window', '不能为已经结束的 UTC 日签发份额');

    const scopeFields = request.fields ?? route.fields.map(field => field.name);
    const routeNames = new Set(route.fields.map(field => field.name));
    for (const field of scopeFields) check(routeNames.has(field), 'field_not_in_route', `字段 ${field} 不在线路资料范围`);

    const grantBody = {
      grantId: request.grantId,
      route: route.id,
      zone: request.zone,
      siteKey: request.siteKey,
      day,
      bytes: request.bytes,
      policyVersion: policy.version,
      policyHash: digest(policy),
      purpose: route.purpose,
      fields: scopeFields,
      routeSpec: route,
      issuedAt: now,
      expiresAt: (day + 1) * dayMs
    };
    const hash = digest(grantBody);
    const existing = db.prepare('SELECT hash, doc FROM site_grants WHERE grant_id=?').get(grantBody.grantId);
    if (existing) {
      check(existing.hash === hash, 'grant_conflict', '同一授权编号已绑定不同份额内容');
      return JSON.parse(existing.doc);
    }

    const onlineUsed = usedByRoute(db, route.id, day, now);
    const delegatedHold = siteHoldForRoute(db, route.id, day, now);
    const available = route.dailyBytes - onlineUsed - delegatedHold;
    check(request.bytes <= available, 'quota_exceeded',
      '该线路当日合计额度不足：在线申请与已授份额的保守占用已接近上限');

    const doc = signDocument(GRANT_PURPOSE, grantBody, privateKey, issuer_key);
    db.prepare(`
      INSERT INTO site_grants (grant_id,route,zone,site_key,day,bytes,policy_version,policy_hash,
        hash,body,doc,issued_at,expires_at,first_seen,last_merge)
      VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,NULL)
    `).run(grantBody.grantId, grantBody.route, grantBody.zone, grantBody.siteKey, grantBody.day,
      grantBody.bytes, grantBody.policyVersion, grantBody.policyHash, hash,
      canonical(grantBody), canonical(doc), grantBody.issuedAt, grantBody.expiresAt, now);
    append(db, now, 'grant_issued', {
      grantId: grantBody.grantId, route: grantBody.route, zone: grantBody.zone, day,
      bytes: grantBody.bytes, policyVersion: policy.version, hash, availableAfter: available - request.bytes
    });
    return doc;
  });
}

export function listGrants(db, { day = null, route = null } = {}) {
  desk(db);
  return atomic(db, () => {
    let sql = 'SELECT * FROM site_grants WHERE 1=1';
    const params = [];
    if (day !== null) { integer(day, 'UTC 日编号', 18262, 47480); sql += ' AND day=?'; params.push(day); }
    if (route !== null) { ident(route, '线路'); sql += ' AND route=?'; params.push(route); }
    sql += ' ORDER BY day, grant_id';
    return db.prepare(sql).all(...params).map(row => ({
      grantId: row.grant_id, route: row.route, zone: row.zone, siteKey: row.site_key,
      day: row.day, bytes: row.bytes, policyVersion: row.policy_version,
      issuedAt: row.issued_at, expiresAt: row.expires_at, lastMerge: row.last_merge
    }));
  }, true);
}

// 值守员份额看板：按线路汇总在线占用、各现场授权的已用/可再分配/未确定份额与凭证。
export function shareBoard(db, now, { day = null, route = null } = {}) {
  instant(now, '查看时间');
  return atomic(db, () => {
    const center = desk(db);
    check(now >= center.written_at, 'bad_query_time', '看板时间不能早于中心最后写入');
    const { body: policy } = policyRow(db);
    const boardDay = day ?? Math.floor(now / dayMs);
    integer(boardDay, 'UTC 日编号', 18262, 47480);
    if (route !== null) { ident(route, '线路'); routeFor(policy, route); }
    const routes = policy.routes
      .filter(item => route === null || item.id === route)
      .map(item => {
        const onlineUsed = usedByRoute(db, item.id, boardDay, now);
        const grants = db.prepare('SELECT * FROM site_grants WHERE route=? AND day=? ORDER BY grant_id')
          .all(item.id, boardDay);
        const grantViews = grants.map(grant => grantBoardView(db, grant, now));
        const totals = grantViews.reduce((sum, view) => ({
          granted: sum.granted + view.granted,
          used: sum.used + view.used,
          undetermined: sum.undetermined + view.undetermined,
          activeReserved: sum.activeReserved + view.activeReserved,
          reallocatable: sum.reallocatable + view.reallocatable,
          unreported: sum.unreported + (view.reported ? 0 : view.granted)
        }), { granted: 0, used: 0, undetermined: 0, activeReserved: 0, reallocatable: 0, unreported: 0 });
        const siteHeld = grantViews.reduce((sum, view) => sum + view.hold, 0);
        return {
          id: item.id,
          zones: item.zones ?? [item.zone],
          purpose: item.purpose,
          capacity: item.dailyBytes,
          policyVersion: policy.version,
          onlineUsed,
          siteHeld,
          available: Math.max(0, item.dailyBytes - onlineUsed - siteHeld),
          totals,
          grants: grantViews
        };
      });
    return { at: now, day: boardDay, version: policy.version, routes };
  }, true);
}

// 恢复合并：接收一处现场导出的完整签名台账包，逐条核验并幂等投影。
export function mergeSiteBundle(db, bundle, now) {
  instant(now, '归并时间');
  const parsed = readSiteBundle(bundle);
  return atomic(db, () => {
    const center = moveClock(db, now);

    // 1) 检查点签名（现场值守钥）与事件链完整性。
    const checkpoint = verifyDocument(
      LEDGER_PURPOSE, parsed.checkpoint, parsed.checkpoint.body.siteKey, readLedgerCheckpoint
    );
    const events = [...parsed.events].sort((a, b) => a.ordinal - b.ordinal);
    let ordinal = 0;
    let chainTime = 0;
    let root = genesis;
    const eventsByRequest = new Map();
    for (const event of events) {
      const expected = eventHash(event.ordinal, event.request_id, event.time, event.kind, event.detail, root);
      check(expected === event.hash && event.predecessor === root
        && event.ordinal === ordinal + 1 && event.time >= chainTime,
      'ledger_chain', '现场台账事件链断裂或被改写');
      ordinal = event.ordinal;
      root = event.hash;
      chainTime = event.time;
      if (event.request_id !== null) {
        const list = eventsByRequest.get(event.request_id) ?? [];
        list.push(event);
        eventsByRequest.set(event.request_id, list);
      }
    }
    check(ordinal === checkpoint.ordinal && root === checkpoint.hash
      && events.at(-1)?.time === checkpoint.latestAt,
    'ledger_checkpoint', '签名检查点与台账链尾不符');

    // 2) 包内授权必须是本中心签发、登记在册且绑定已激活策略，且属于检查点现场身份。
    const grantMap = new Map();
    for (const doc of parsed.grants) {
      const grant = verifyDocument(GRANT_PURPOSE, doc, center.issuer_key, readGrantBody);
      check(grant.siteKey === checkpoint.siteKey, 'grant_site_mismatch', '授权与导出台账的现场身份不一致');
      const registered = db.prepare('SELECT * FROM site_grants WHERE grant_id=?').get(grant.grantId);
      check(registered && registered.hash === digest(grant), 'unknown_grant', '中心未登记该授权或授权内容不一致');
      const policyRow = db.prepare('SELECT hash FROM policies WHERE version=?').get(grant.policyVersion);
      check(policyRow && policyRow.hash === grant.policyHash, 'unknown_policy', '授权绑定的策略版本未在中心激活');
      grantMap.set(grant.grantId, { doc, body: grant, row: registered });
    }
    check(grantMap.size > 0, 'empty_bundle', '台账包不含任何授权');
    for (const grantId of checkpoint.grantIds) {
      check(grantMap.has(grantId), 'checkpoint_mismatch', `检查点清单缺少授权 ${grantId}`);
    }

    // 3) 整包重复上传直接幂等返回，不再写任何事件或投影。
    const bundleHash = digest(parsed);
    const duplicated = db.prepare('SELECT hash FROM site_bundles WHERE hash=?').get(bundleHash);
    if (duplicated) {
      return { bundleHash, replayed: true, siteKey: checkpoint.siteKey, ordinal, asOf: checkpoint.asOf,
        applied: [], rejected: [], stale: [], grants: [] };
    }

    // 4) 逐条记录密码核验 + 与本地预留事件交叉核对；按台账位置单调合并。
    const applied = [];
    const rejected = [];
    const stale = [];
    parsed.records.forEach((record, index) => {
      try {
        check(record && typeof record === 'object', 'bad_input', '台账记录必须为对象');
        const grant = grantMap.get(record.grant_id);
        check(grant, 'unknown_grant', '记录引用了台账包中缺失的授权');
        const requestEvents = eventsByRequest.get(record.id) ?? [];
        const reservedEvent = requestEvents.find(event => event.kind === 'reserved');
        check(reservedEvent, 'ledger_incomplete', '记录缺少原始预留事件，台账可能不完整');
        const detail = reservedEvent.detail;
        check(detail.grantId === record.grant_id && detail.bytes === record.bytes
          && detail.payloadHash === record.payload_hash && detail.expiry === record.expires
          && detail.day === record.budget_day && detail.version === record.version,
        'ledger_projection', '台账预留事件与记录投影不一致');
        const tipOrdinal = Math.max(...requestEvents.map(event => event.ordinal));

        const evidence = verifySiteEvidence(
          { issuerKey: center.issuer_key, grant: grant.doc, record },
          { issuerKey: center.issuer_key, policyHash: grant.body.policyHash }
        );
        const evidenceHash = digest(record);
        const existing = db.prepare('SELECT * FROM site_records WHERE grant_id=? AND id=?')
          .get(record.grant_id, record.id);
        if (existing) {
          if (existing.tip_ordinal > tipOrdinal) {
            stale.push({ index, id: record.id, reason: 'older_ledger_tip' });
            return;
          }
          if (existing.tip_ordinal === tipOrdinal) {
            check(existing.evidence_hash === evidenceHash, 'receipt_conflict',
              '同一台账位置出现不同的外发证据');
            applied.push({ index, grantId: record.grant_id, id: record.id,
              observation: evidence.observation, charged: existing.charged, replayed: true });
            return;
          }
        }

        const permitHash = record.departure ? digest(record.departure.permit) : null;
        db.prepare(`
          INSERT INTO site_records (grant_id,id,zone,route,version,bytes,charged,state,observation,
            expires_at,permit_hash,tip_ordinal,evidence_hash,bundle,first_seen,last_seen)
          VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
          ON CONFLICT(grant_id,id) DO UPDATE SET
            zone=excluded.zone, route=excluded.route, version=excluded.version, bytes=excluded.bytes,
            charged=excluded.charged, state=excluded.state, observation=excluded.observation,
            expires_at=excluded.expires_at, permit_hash=excluded.permit_hash,
            tip_ordinal=excluded.tip_ordinal, evidence_hash=excluded.evidence_hash,
            bundle=excluded.bundle, last_seen=excluded.last_seen
        `).run(record.grant_id, record.id, record.zone, record.route, record.version, record.bytes,
          record.charged, record.state, evidence.observation, record.expires, permitHash, tipOrdinal,
          evidenceHash, canonical({ grant: grant.doc, record }), now, now);
        append(db, now, 'site_record_merged', {
          grantId: record.grant_id, id: record.id, observation: evidence.observation,
          charged: record.charged, tipOrdinal
        }, null);
        applied.push({ index, grantId: record.grant_id, id: record.id,
          observation: evidence.observation, charged: record.charged, replayed: false });
      } catch (error) {
        if (!(error instanceof RuleError)) throw error;
        rejected.push({ index, id: record?.id ?? null, grantId: record?.grant_id ?? null,
          code: error.code, message: error.message });
      }
    });
    // 只要某授权有一条记录未能通过核验，就不把该授权切换到“已完整合并”投影，
    // 其整份份额继续按未报告的保守占用保留，防止可疑/残缺证据释放额度。
    const rejectedGrantIds = new Set(rejected.map(item => item.grantId).filter(Boolean));

    // 5) 登记台账包与授权合并水位，追加中心事件链。
    db.prepare(`
      INSERT INTO site_bundles (hash,site_key,ordinal,root,as_of,received_at,summary,bundle)
      VALUES (?,?,?,?,?,?,?,?)
    `).run(bundleHash, checkpoint.siteKey, checkpoint.ordinal, root, checkpoint.asOf, now,
      canonical({ applied: applied.length, rejected: rejected.length, stale: stale.length }),
      canonical(parsed));
    for (const grant of grantMap.values()) {
      if (rejectedGrantIds.has(grant.body.grantId)) continue;
      db.prepare('UPDATE site_grants SET last_merge=? WHERE grant_id=?').run(now, grant.body.grantId);
      append(db, now, 'site_grant_merged', { grantId: grant.body.grantId, bundleHash }, null);
    }
    append(db, now, 'site_bundle_merged', {
      bundleHash, siteKey: checkpoint.siteKey, ordinal, asOf: checkpoint.asOf,
      records: parsed.records.length, applied: applied.length, rejected: rejected.length, stale: stale.length
    }, null);

    const grants = [...grantMap.keys()]
      .filter(grantId => !rejectedGrantIds.has(grantId))
      .map(grantId => grantBoardView(db, db.prepare('SELECT * FROM site_grants WHERE grant_id=?').get(grantId), now));
    return {
      bundleHash, replayed: false, siteKey: checkpoint.siteKey, ordinal, asOf: checkpoint.asOf,
      applied, rejected, stale, grants
    };
  });
}

// 中心导出某条已归并现场记录的完整证据包，供 verify-site 离线独立复查。
export function exportSiteRecordEvidence(db, id, grantId = null) {
  ident(id, '请求编号');
  return atomic(db, () => {
    const rows = grantId
      ? db.prepare('SELECT * FROM site_records WHERE id=? AND grant_id=?').all(id, grantId)
      : db.prepare('SELECT * FROM site_records WHERE id=?').all(id);
    check(rows.length > 0, 'unknown_site_record', '中心没有已归并的现场外发记录');
    check(rows.length === 1, 'ambiguous_site_record', '同一请求编号属于多份授权，请指定 --grant');
    const stored = JSON.parse(rows[0].bundle);
    return { issuerKey: desk(db).issuer_key, grant: stored.grant, record: stored.record };
  }, true);
}

// 审计用：重算某授权当前保守占用（供 journal/audit 调用）。
export { grantHoldBytes, siteHoldForRoute };
