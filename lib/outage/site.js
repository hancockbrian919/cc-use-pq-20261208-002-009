import { DatabaseSync } from 'node:sqlite';
import { atomic } from '../database.js';
import { check, canonical, digest, ident, instant, object, RuleError } from '../format.js';
import { append, genesis } from '../journal/events.js';
import { releaseExpired } from '../dispatch/quota.js';
import { normalizeRequest, selectPayload } from '../intake/batch.js';
import { dayMs, allowedAt, prepareWindow } from '../policy/contract.js';
import { parsePublic, signDocument, verifyDocument } from '../signature.js';
import { assertChannel, assertMatch, readChannel, readOutcome, readPermit } from '../dispatch/protocol.js';
import { compareOutcome } from '../dispatch/closeout.js';
import { siteSchema } from './schema.js';
import {
  BUNDLE_FORMAT, GRANT_PURPOSE, LEDGER_PURPOSE,
  readGrantBody, readLedgerCheckpoint
} from './contract.js';

const maxChannelAge = 30000;

export function openSite(path) {
  const db = new DatabaseSync(path);
  try {
    db.exec('PRAGMA foreign_keys=ON; PRAGMA busy_timeout=5000; PRAGMA trusted_schema=OFF');
    atomic(db, () => {
      const { user_version: v } = db.prepare('PRAGMA user_version').get();
      check(v === 0 || v === 903, 'wrong_database', '数据库版本不属于现场值守台账');
      if (v === 0) {
        const { n } = db.prepare("SELECT COUNT(*) n FROM sqlite_schema WHERE name NOT LIKE 'sqlite_%'").get();
        check(n === 0, 'wrong_database', '不能初始化非空数据库');
        db.exec(siteSchema);
        db.exec('PRAGMA user_version=903');
      }
    });
    return db;
  } catch (error) {
    db.close();
    throw error;
  }
}

function siteRow(db) {
  const row = db.prepare('SELECT * FROM site WHERE singleton=1').get();
  check(row, 'not_initialized', '需先初始化现场值守端');
  return row;
}

function moveSiteClock(db, now) {
  instant(now, '当前时间');
  const row = siteRow(db);
  check(row.written_at <= now, 'clock_backwards', '写入时钟早于最后的现场业务事务');
  db.prepare('UPDATE site SET written_at=? WHERE singleton=1').run(now);
  return row;
}

function requestRowSite(db, id) {
  const row = db.prepare('SELECT * FROM requests WHERE id=?').get(id);
  check(row, 'unknown_request', '没有此外发请求');
  return row;
}

function grantRow(db, grantId) {
  const row = db.prepare('SELECT * FROM grants WHERE grant_id=?').get(grantId);
  check(row, 'unknown_grant', '现场未安装该份额授权');
  return { row, body: JSON.parse(row.body) };
}

export function initSite(db, input, now) {
  object(input, ['siteKey', 'centerKey'], '现场值守配置');
  parsePublic(input.siteKey);
  parsePublic(input.centerKey);
  check(input.siteKey !== input.centerKey, 'key_reuse', '现场值守钥不得与中心签发钥相同');
  instant(now, '当前时间');
  return atomic(db, () => {
    const existing = db.prepare('SELECT * FROM site WHERE singleton=1').get();
    if (existing) {
      check(existing.site_key === input.siteKey && existing.center_key === input.centerKey,
        'configuration_conflict', '现场值守端已有不同信任配置');
      return { initialized: false };
    }
    db.prepare('INSERT INTO site VALUES (1,?,?,?)').run(input.siteKey, input.centerKey, now);
    append(db, now, 'site_initialized', { siteKey: input.siteKey, centerKey: input.centerKey });
    return { initialized: true };
  });
}

// 安装中心签发的份额授权；只接受发给本现场值守钥的授权。
export function installGrant(db, doc, now) {
  instant(now, '当前时间');
  return atomic(db, () => {
    const site = siteRow(db);
    const body = verifyDocument(GRANT_PURPOSE, doc, site.center_key, readGrantBody);
    check(body.siteKey === site.site_key, 'grant_not_for_site', '该授权不属于本现场值守身份');
    check(now < body.expiresAt, 'grant_expired', '份额授权已过当日有效期');
    const existing = db.prepare('SELECT hash FROM grants WHERE grant_id=?').get(body.grantId);
    if (existing) {
      check(existing.hash === digest(body), 'grant_conflict', '同一授权编号已绑定不同内容');
      return { grantId: body.grantId, replayed: true };
    }
    moveSiteClock(db, now);
    db.prepare('INSERT INTO grants VALUES (?,?,?,?,?)')
      .run(body.grantId, digest(body), canonical(body), canonical(doc), now);
    append(db, now, 'grant_installed', {
      grantId: body.grantId, route: body.route, zone: body.zone, day: body.day,
      bytes: body.bytes, hash: digest(body)
    });
    return {
      grantId: body.grantId, zone: body.zone, route: body.route, day: body.day,
      bytes: body.bytes, fields: body.fields, replayed: false
    };
  });
}

export function listSiteGrants(db) {
  siteRow(db);
  return db.prepare('SELECT grant_id, received_at, body FROM grants ORDER BY grant_id').all()
    .map(row => ({ grantId: row.grant_id, receivedAt: row.received_at, ...JSON.parse(row.body) }));
}

function chooseGrant(db, request, now, grantId) {
  if (grantId !== undefined && grantId !== null && grantId !== '') {
    ident(grantId, '授权编号');
    return grantRow(db, grantId);
  }
  const day = Math.floor(now / dayMs);
  const matches = db.prepare('SELECT * FROM grants ORDER BY grant_id').all()
    .map(row => ({ row, body: JSON.parse(row.body) }))
    .filter(({ body }) => body.route === request.route
      && body.zone === request.zone
      && body.day === day
      && now >= body.issuedAt
      && now < body.expiresAt);
  check(matches.length > 0, 'no_grant', '没有匹配本请求的已安装有效份额授权');
  check(matches.length === 1, 'grant_ambiguous', '存在多份匹配授权，请指定 --grant');
  return matches[0];
}

function sitePayload(request, grant, now) {
  const spec = grant.routeSpec;
  const { day, expiry } = prepareWindow(spec, now);
  check(day === grant.day, 'grant_day_mismatch', '请求日期不在份额授权覆盖的 UTC 日');
  // 资料范围再收窄：授权 fields 之外的线路字段一律剔除，不随失联样本外发。
  const scopedRoute = {
    ...spec,
    fields: spec.fields.filter(field => grant.fields.includes(field.name))
  };
  const { payload, removed, sampleDeadline } = selectPayload(request, scopedRoute, now);
  const expiresAt = Math.min(expiry, sampleDeadline);
  check(expiresAt > now, 'stale_sample', '批次已无剩余有效外发时间');
  const encoded = canonical(payload);
  return {
    day, expiresAt, encoded, removed,
    bytes: Buffer.byteLength(encoded, 'utf8'),
    payloadHash: digest(payload)
  };
}

function usedByGrant(db, grantId, day, now) {
  const row = db.prepare(`
    SELECT COALESCE(SUM(charged),0) AS total FROM requests
    WHERE grant_id=? AND budget_day=?
      AND (state<>'reserved' OR expires>?)
  `).get(grantId, day, now);
  return row.total;
}

export function siteSummary(row) {
  return {
    id: row.id, grantId: row.grant_id, route: row.route, zone: row.zone, version: row.version,
    day: row.budget_day, createdAt: row.created, expiresAt: row.expires,
    bytes: row.bytes, charged: row.charged, payloadHash: row.payload_hash, state: row.state
  };
}

// 失联期间的现场预留：只受本现场已安装授权的份额约束，天然花不到另一处的份额。
export function siteStage(db, input, now, options = {}) {
  const request = normalizeRequest(input);
  const fingerprint = digest(request);
  return atomic(db, () => {
    const existing = db.prepare('SELECT * FROM requests WHERE id=?').get(request.id);
    if (existing) {
      check(existing.fingerprint === fingerprint, 'request_conflict', '请求编号已用于不同内容');
      return { ...siteSummary(existing), replayed: true };
    }
    moveSiteClock(db, now);
    releaseExpired(db, now, append);
    const { row: grantRowRecord, body: grant } = chooseGrant(db, request, now, options.grant);
    check(request.purpose === grant.purpose, 'wrong_scope', '外发用途与份额授权范围不符');
    const planned = sitePayload(request, grant, now);
    const used = usedByGrant(db, grant.grantId, planned.day, now);
    check(planned.bytes <= grant.bytes - used, 'grant_quota_exceeded',
      '现场份额不足：本授权的剩余用量无法容纳该缩减样本');
    db.prepare(`
      INSERT INTO requests VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)
    `).run(request.id, fingerprint, grant.policyVersion, request.route, grant.grantId, request.zone,
      planned.day, planned.bytes, planned.payloadHash, planned.encoded, now, planned.expiresAt,
      planned.bytes, 'reserved', null, null);
    append(db, now, 'reserved', {
      grantId: grant.grantId, version: grant.policyVersion, route: request.route, zone: request.zone,
      day: planned.day, expiry: planned.expiresAt, bytes: planned.bytes, payloadHash: planned.payloadHash,
      fingerprint, removed: planned.removed
    }, request.id);
    return { ...siteSummary(requestRowSite(db, request.id)), removed: planned.removed, replayed: false };
  });
}

// 失联下现场自行签发外发许可；仍须核对接收端 TLS 见证与线路对端身份。
export function siteDispatch(db, id, proof, privateKey, now) {
  ident(id, '请求编号');
  instant(now, '当前时间');
  object(proof, ['body', 'signature'], '握手材料');
  return atomic(db, () => {
    const row = requestRowSite(db, id);
    const { body: grant } = grantRow(db, row.grant_id);
    const route = grant.routeSpec;
    const body = verifyDocument('channel', proof, route.witness, readChannel);
    assertMatch(row, body);
    assertChannel(route, body);
    const proofHash = digest(proof);
    if (row.state === 'departed') {
      const { permit } = JSON.parse(row.departure);
      check(permit.body.proofHash === proofHash, 'departure_conflict', '本请求已绑定其他连接');
      const site = siteRow(db);
      check(now >= site.written_at && now < row.expires, 'expired_permit', '当前不能重取外发授权');
      return { permit, payload: JSON.parse(row.payload), grantId: row.grant_id, replayed: true };
    }
    check(row.state === 'reserved', 'wrong_state', '当前请求不能外发');
    moveSiteClock(db, now);
    check(now < row.expires && allowedAt(route, now), 'expired_permit', '许可时间窗已关闭');
    check(body.observedAt >= row.created && body.observedAt <= now && now - body.observedAt <= maxChannelAge,
      'stale_channel', '握手证明超过本预留允许的新鲜度');
    const permit = signDocument('permit', {
      id, route: row.route, version: row.version, payloadHash: row.payload_hash,
      endpoint: route.endpoint, port: route.port, pin: route.pin, channel: body.channel,
      proofHash, bytes: row.bytes, issuedAt: now, expiresAt: row.expires
    }, privateKey, siteRow(db).site_key);
    db.prepare("UPDATE requests SET departure=?,state='departed' WHERE id=?")
      .run(canonical({ permit, proof }), id);
    append(db, now, 'departed', {
      grantId: row.grant_id, permitHash: digest(permit), proofHash, channel: body.channel
    }, id);
    const refreshed = requestRowSite(db, id);
    return {
      permit, payload: JSON.parse(refreshed.payload), grantId: row.grant_id, replayed: false
    };
  });
}

export function siteCancel(db, id, now) {
  ident(id, '请求编号');
  return atomic(db, () => {
    const row = requestRowSite(db, id);
    if (row.state === 'cancelled') return { ...siteSummary(row), replayed: true };
    check(row.state === 'reserved', 'wrong_state', '只能撤销尚未发出的预留');
    moveSiteClock(db, now);
    releaseExpired(db, now, append);
    const refreshed = requestRowSite(db, id);
    if (refreshed.state === 'expired') return { ...siteSummary(refreshed), replayed: false };
    db.prepare("UPDATE requests SET state='cancelled',charged=0 WHERE id=?").run(id);
    append(db, now, 'cancelled', { reason: 'operator' }, id);
    return { ...siteSummary(requestRowSite(db, id)), replayed: false };
  });
}

export function siteSweep(db, now) {
  return atomic(db, () => {
    moveSiteClock(db, now);
    return { expired: releaseExpired(db, now, append) };
  });
}

export function siteUncertain(db, id, now) {
  ident(id, '请求编号');
  return atomic(db, () => {
    const row = requestRowSite(db, id);
    if (row.state === 'uncertain') return { ...siteSummary(row), replayed: true };
    check(row.state === 'departed', 'wrong_state', '只可登记已外发请求的结果不确定');
    moveSiteClock(db, now);
    check(now >= row.expires, 'still_in_window', '许可尚未到期');
    db.prepare("UPDATE requests SET state='uncertain' WHERE id=?").run(id);
    append(db, now, 'uncertain', { retained: row.charged }, id);
    return { ...siteSummary(requestRowSite(db, id)), replayed: false };
  });
}

// 现场搬运端签回结果后，现场值守端按原授权快照核验归账。
export function siteSettle(db, id, signed, now) {
  ident(id, '请求编号');
  instant(now, '当前时间');
  object(signed, ['body', 'signature'], '结果证据');
  return atomic(db, () => {
    const row = requestRowSite(db, id);
    check(row.departure, 'no_departure', '请求从未签发外发授权');
    const { body: grant } = grantRow(db, row.grant_id);
    const route = grant.routeSpec;
    const body = verifyDocument('result', signed, route.witness, readOutcome);
    const { permit } = JSON.parse(row.departure);
    const hash = digest(signed);
    if (row.result) {
      check(digest(JSON.parse(row.result)) === hash, 'receipt_conflict', '请求已收到不同的终局证据');
      return { ...siteSummary(row), replayed: true };
    }
    const charged = compareOutcome(row, permit, body, now);
    moveSiteClock(db, now);
    db.prepare('UPDATE requests SET state=?, charged=?, result=? WHERE id=?')
      .run(body.result, charged, canonical(signed), id);
    append(db, now, body.result, { charged, hash, observedAt: body.observedAt }, id);
    return { ...siteSummary(requestRowSite(db, id)), replayed: false };
  });
}

export function siteCollect(db, input, now) {
  object(input, ['observations'], '回收批次');
  instant(now, '当前时间');
  check(Array.isArray(input.observations) && input.observations.length > 0 && input.observations.length <= 100,
    'bad_input', '每批需要 1 至 100 份结果证据');
  const site = siteRow(db);
  check(site.written_at <= now, 'clock_backwards', '归账时间早于最后现场业务写入');
  const applied = [];
  const rejected = [];
  for (const [index, document] of input.observations.entries()) {
    try {
      object(document, ['body', 'signature'], '结果证据');
      const id = ident(document.body?.id, '请求编号');
      const result = siteSettle(db, id, document, now);
      applied.push({ index, id, state: result.state, charged: result.charged, replayed: result.replayed });
    } catch (error) {
      if (!(error instanceof RuleError)) throw error;
      rejected.push({ index, code: error.code, message: error.message });
    }
  }
  return { applied, rejected };
}

export function siteQuota(db, now) {
  instant(now, '查看时间');
  return atomic(db, () => {
    const site = siteRow(db);
    check(now >= site.written_at, 'bad_query_time', '当前状态不能使用早于现场最后写入的时刻');
    const grants = db.prepare('SELECT * FROM grants ORDER BY grant_id').all();
    return {
      at: now, siteKey: site.site_key, centerKey: site.center_key,
      grants: grants.map(row => {
        const grant = JSON.parse(row.body);
        const used = usedByGrant(db, grant.grantId, grant.day, now);
        return {
          grantId: grant.grantId, zone: grant.zone, route: grant.route, day: grant.day,
          granted: grant.bytes, used, available: Math.max(0, grant.bytes - used),
          fields: grant.fields, expiresAt: grant.expiresAt
        };
      })
    };
  }, true);
}

export function siteStatus(db, id, now) {
  ident(id, '请求编号');
  instant(now, '查看时间');
  const row = requestRowSite(db, id);
  const site = siteRow(db);
  check(now >= site.written_at, 'bad_query_time', '当前状态不能使用早于现场最后写入的时刻');
  const effectiveState = row.state === 'reserved' && now >= row.expires ? 'expired_pending_sweep' : row.state;
  return { ...siteSummary(row), effectiveState, hasProof: Boolean(row.departure), hasReceipt: Boolean(row.result) };
}

// 导出可恢复合并的完整现场台账：签名检查点覆盖事件链根，附带全部授权、记录与事件。
export function exportSiteBundle(db, privateKey, now) {
  instant(now, '导出时间');
  return atomic(db, () => {
    const site = siteRow(db);
    check(now >= site.written_at, 'clock_backwards', '导出时间早于现场台账最后写入');
    const grantDocs = db.prepare('SELECT doc FROM grants ORDER BY grant_id').all()
      .map(row => JSON.parse(row.doc));
    const records = db.prepare('SELECT * FROM requests ORDER BY id').all()
      .map(row => ({
        ...row,
        departure: row.departure ? JSON.parse(row.departure) : null,
        result: row.result ? JSON.parse(row.result) : null
      }));
    const eventRows = db.prepare('SELECT * FROM events ORDER BY ordinal').all();
    const events = eventRows.map(row => ({ ...row, detail: JSON.parse(row.detail) }));
    const tail = eventRows.at(-1);
    const checkpointBody = {
      siteKey: site.site_key,
      ordinal: tail?.ordinal ?? 0,
      hash: tail?.hash ?? genesis,
      latestAt: tail?.time ?? site.written_at,
      asOf: now,
      grantIds: grantDocs.map(doc => doc.body.grantId).sort(),
      requestIds: records.map(record => record.id).sort()
    };
    const checkpoint = signDocument(LEDGER_PURPOSE, checkpointBody, privateKey, site.site_key);
    return { format: BUNDLE_FORMAT, checkpoint, grants: grantDocs, records, events };
  }, true);
}

// 供测试/外部复核直接读取检查点契约。
export { readLedgerCheckpoint };
