import { check, hex, ident, integer, instant, object, unique } from '../format.js';
import { parsePublic } from '../signature.js';
import { dayMs, readRoute } from '../policy/contract.js';

// 签名用途前缀与 lib/signature.js 的 purpose 命名一致：telemetry-egress/v1/<purpose>
export const GRANT_PURPOSE = 'grant';
export const LEDGER_PURPOSE = 'site-ledger';
export const BUNDLE_FORMAT = 'telemetry-site-ledger/v1';

const GRANT_KEYS = [
  'grantId', 'route', 'zone', 'siteKey', 'day', 'bytes',
  'policyVersion', 'policyHash', 'purpose', 'fields', 'routeSpec',
  'issuedAt', 'expiresAt'
];

// 中心发给单个现场的有限外发份额授权（中心签发，现场可离线独立核验）。
export function readGrantBody(body) {
  object(body, GRANT_KEYS, '现场份额授权');
  ident(body.grantId, '授权编号');
  ident(body.route, '线路');
  ident(body.zone, '现场分区');
  parsePublic(body.siteKey);
  integer(body.day, 'UTC 日编号', 18262, 47480);
  integer(body.bytes, '份额字节', 1, 1000000000);
  integer(body.policyVersion, '策略版本', 1);
  hex(body.policyHash, '策略摘要');
  ident(body.purpose, '授权用途');
  unique(body.fields, 40, field => {
    ident(field, '获准字段');
    return field;
  }, '授权资料范围');
  instant(body.issuedAt, '授权签发时刻');
  instant(body.expiresAt, '授权截止时刻');
  check(body.issuedAt < body.expiresAt, 'bad_grant', '授权窗口为空');
  check(body.expiresAt === (body.day + 1) * dayMs, 'bad_grant', '授权须覆盖整个 UTC 当日');
  const route = readRoute(body.routeSpec);
  check(route.id === body.route, 'bad_grant', '授权线路标识与策略快照不一致');
  const zones = route.zones ?? [route.zone];
  check(zones.includes(body.zone), 'bad_grant', '授权分区不在共享线路的分区范围内');
  check(body.purpose === route.purpose, 'bad_grant', '授权用途与线路用途不一致');
  const names = new Set(route.fields.map(field => field.name));
  for (const field of body.fields) {
    check(names.has(field), 'bad_grant', `授权字段 ${field} 不在线路策略资料范围`);
  }
  return body;
}

// grant-issue 的输入申请；day/fields 可省略（分别取当前 UTC 日与全部线路字段）。
export function readGrantRequest(value) {
  check(value && typeof value === 'object' && Object.getPrototypeOf(value) === Object.prototype,
    'bad_input', '份额申请必须为 JSON 对象');
  const allowed = ['grantId', 'route', 'zone', 'siteKey', 'bytes', 'day', 'fields'];
  const required = ['grantId', 'route', 'zone', 'siteKey', 'bytes'];
  check(Object.keys(value).every(key => allowed.includes(key))
    && required.every(key => Object.hasOwn(value, key)), 'bad_input', '份额申请的字段与契约不符');
  ident(value.grantId, '授权编号');
  ident(value.route, '线路');
  ident(value.zone, '现场分区');
  parsePublic(value.siteKey);
  integer(value.bytes, '份额字节', 1, 1000000000);
  if (value.day !== undefined) integer(value.day, 'UTC 日编号', 18262, 47480);
  if (value.fields !== undefined) {
    unique(value.fields, 40, field => {
      ident(field, '获准字段');
      return field;
    }, '授权字段范围');
  }
  return value;
}

const CHECKPOINT_KEYS = ['siteKey', 'ordinal', 'hash', 'latestAt', 'asOf', 'grantIds', 'requestIds'];

export function readLedgerCheckpoint(body) {
  object(body, CHECKPOINT_KEYS, '现场台账检查点');
  parsePublic(body.siteKey);
  integer(body.ordinal, '台账条数', 0);
  hex(body.hash, '台账链摘要');
  instant(body.latestAt, '最后台账时间');
  instant(body.asOf, '导出截止时间');
  check(body.latestAt <= body.asOf, 'bad_checkpoint', '检查点最后记录不能晚于导出时间');
  unique(body.grantIds, 80, id => ident(id, '授权编号'), '检查点授权清单');
  unique(body.requestIds, 10000, id => ident(id, '请求编号'), '检查点请求清单');
  return body;
}

const BUNDLE_KEYS = ['format', 'checkpoint', 'grants', 'records', 'events'];

export function readSiteBundle(value) {
  object(value, BUNDLE_KEYS, '现场恢复台账包');
  check(value.format === BUNDLE_FORMAT, 'bad_bundle', '不是受支持的现场台账包格式');
  object(value.checkpoint, ['body', 'signature'], '台账检查点签名');
  check(Array.isArray(value.grants) && value.grants.length > 0 && value.grants.length <= 80,
    'bad_bundle', '台账包需要 1 至 80 份授权凭证');
  check(Array.isArray(value.records) && value.records.length <= 10000, 'bad_bundle', '台账包记录数量超限');
  check(Array.isArray(value.events) && value.events.length <= 20000, 'bad_bundle', '台账包事件数量超限');
  return value;
}
