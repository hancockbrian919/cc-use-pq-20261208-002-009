import assert from 'node:assert/strict';
import { test } from 'node:test';
import { spawn } from 'node:child_process';
import { mkdtempSync, rmSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { openDesk } from '../lib/database.js';
import { initialize, activatePolicy } from '../lib/policy/activate.js';
import { openRelay, installRelay, claimPacket } from '../lib/relay/hub.js';
import { generateIdentity, signDocument, verifyDocument } from '../lib/signature.js';
import { digest } from '../lib/format.js';
import { stage as centerStage } from '../lib/dispatch/stage.js';
import { quotaStatus, policyIdentity } from '../lib/journal/inspect.js';
import { auditDesk } from '../lib/journal/audit.js';
import {
  issueGrant, shareBoard, mergeSiteBundle, exportSiteRecordEvidence
} from '../lib/outage/center.js';
import { verifySiteEvidence } from '../lib/outage/verify.js';
import { readGrantBody } from '../lib/outage/contract.js';
import {
  openSite, initSite, installGrant, siteStage, siteDispatch, siteCancel,
  siteUncertain, siteCollect, siteSettle, siteQuota, exportSiteBundle
} from '../lib/outage/site.js';
import { code, start, tms, route, signedProof, signedResult } from './setup.js';

function outageSetup(t, { durable = false, dailyBytes = 12000 } = {}) {
  const keys = {
    center: generateIdentity(), witness: generateIdentity(),
    siteA: generateIdentity(), siteB: generateIdentity(), extra: generateIdentity()
  };
  const root = durable ? mkdtempSync(join(tmpdir(), 'outage-tests-')) : null;
  const db = openDesk(root ? join(root, 'center.sqlite') : ':memory:');
  const line = route(keys.witness, {
    id: 'analysis', zone: 'plant-a', zones: ['plant-a', 'plant-b'],
    dailyBytes, maxSampleAgeMinutes: 60
  });
  initialize(db, { issuerKey: keys.center.publicKey }, start);
  activatePolicy(db, { version: 1, routes: [line] }, start);
  const sites = {};
  for (const [name, key] of [['a', keys.siteA], ['b', keys.siteB]]) {
    const sdb = openSite(root ? join(root, `site-${name}.sqlite`) : ':memory:');
    initSite(sdb, { siteKey: key.publicKey, centerKey: keys.center.publicKey }, tms(100));
    const relay = openRelay(root ? join(root, `relay-${name}.sqlite`) : ':memory:');
    installRelay(relay, { issuerKey: key.publicKey, witnessKey: keys.witness.publicKey });
    sites[name] = { db: sdb, relay, key };
  }
  const active = [db, sites.a.db, sites.b.db, sites.a.relay, sites.b.relay];
  t.after(() => {
    for (const item of active) { try { item.close(); } catch { /* 已关闭 */ } }
    if (root) rmSync(root, { recursive: true, force: true });
  });
  return { db, keys, line, root, sites };
}

function grant(ctx, name, zone, key, bytes, now = tms(1000), extra = {}) {
  return issueGrant(ctx.db, {
    grantId: `grant-${name}`, route: 'analysis', zone, siteKey: key.publicKey, bytes, ...extra
  }, ctx.keys.center.privateKey, now);
}

function siteRequest(id, zone, changes = {}) {
  return {
    id, route: 'analysis', zone, purpose: 'forecast', required: ['heat'],
    measurements: [{ sensor: 'furnace-a', at: start, metrics: { heat: 86.78, pressure: 18.5, internal: 120 } }],
    ...changes
  };
}

function siteSend(ctx, name, id, zone, opts = {}) {
  const site = ctx.sites[name];
  const reserved = siteStage(site.db, siteRequest(id, zone, opts.requestChanges),
    opts.stageAt ?? tms(5000), opts.stageOptions);
  const proof = signedProof(ctx, reserved, opts.observedAt ?? tms(5050), opts.proofChanges,
    opts.proofKey ?? ctx.keys.witness);
  const envelope = siteDispatch(site.db, id, proof, site.key.privateKey, opts.dispatchAt ?? tms(5200));
  const packet = { permit: envelope.permit, payload: envelope.payload };
  claimPacket(site.relay, packet, envelope.permit.body.channel, opts.claimAt ?? tms(5300));
  let receipt = null;
  let collected = null;
  if (opts.result) {
    receipt = signedResult(ctx, packet, opts.result, opts.resultAt ?? tms(5350));
    collected = siteCollect(site.db, { observations: [receipt] }, opts.collectAt ?? tms(5500));
  }
  return { reserved, proof, envelope, packet, receipt, collected };
}

function bundle(ctx, name, now = tms(127000)) {
  return exportSiteBundle(ctx.sites[name].db, ctx.sites[name].key.privateKey, now);
}

test('中心把同一条线路的合计日额度拆成两份独立可核验份额，超额/跨区/钥复用被拒', t => {
  const ctx = outageSetup(t, { dailyBytes: 12000 });
  const docA = grant(ctx, 'a', 'plant-a', ctx.keys.siteA, 6000);
  const docB = grant(ctx, 'b', 'plant-b', ctx.keys.siteB, 6000);
  const bodyA = verifyDocument('grant', docA, ctx.keys.center.publicKey, readGrantBody);
  assert.equal(bodyA.grantId, 'grant-a');
  assert.equal(bodyA.bytes, 6000);
  assert.deepEqual(bodyA.fields, ['heat', 'pressure']);
  assert.equal(bodyA.routeSpec.zones.join(','), 'plant-a,plant-b');
  // Ed25519 确定性签名：同一申请同一时刻重发得到同一授权凭证且不重复登记。
  assert.deepEqual(grant(ctx, 'a', 'plant-a', ctx.keys.siteA, 6000), docA);
  assert.throws(() => grant(ctx, 'c', 'plant-a', ctx.keys.extra, 1, tms(1100)), code('quota_exceeded'));
  assert.throws(() => issueGrant(ctx.db, {
    grantId: 'grant-z', route: 'analysis', zone: 'plant-c', siteKey: ctx.keys.extra.publicKey, bytes: 1
  }, ctx.keys.center.privateKey, tms(1100)), code('zone_not_listed'));
  assert.throws(() => issueGrant(ctx.db, {
    grantId: 'grant-key-center', route: 'analysis', zone: 'plant-a', siteKey: ctx.keys.center.publicKey, bytes: 1
  }, ctx.keys.center.privateKey, tms(1100)), code('key_reuse'));
  assert.throws(() => issueGrant(ctx.db, {
    grantId: 'grant-key-witness', route: 'analysis', zone: 'plant-a', siteKey: ctx.keys.witness.publicKey, bytes: 1
  }, ctx.keys.center.privateKey, tms(1100)), code('key_reuse'));
  // 字段范围必须是线路资料范围的子集。
  assert.throws(() => grant(ctx, 'f', 'plant-a', ctx.keys.extra, 10, tms(1000),
    { fields: ['internal'] }), code('field_not_in_route'));
  const board = shareBoard(ctx.db, tms(2000));
  assert.equal(board.routes[0].totals.granted, 12000);
  assert.equal(board.routes[0].available, 0);
});

test('现场只安装发给自己的授权；失联预留受本份额封顶，两处份额互不可花', t => {
  const ctx = outageSetup(t);
  const docA = grant(ctx, 'a', 'plant-a', ctx.keys.siteA, 6000);
  const docB = grant(ctx, 'b', 'plant-b', ctx.keys.siteB, 6000);
  const installedA = installGrant(ctx.sites.a.db, docA, tms(2000));
  assert.equal(installedA.grantId, 'grant-a');
  assert.equal(installGrant(ctx.sites.a.db, docA, tms(2001)).replayed, true);
  assert.throws(() => installGrant(ctx.sites.b.db, docA, tms(2000)), code('grant_not_for_site'));
  assert.equal(installGrant(ctx.sites.b.db, docB, tms(2000)).grantId, 'grant-b');
  // 篡改授权签名被现场拒绝。
  const tampered = structuredClone(docA);
  tampered.body.bytes = 1;
  assert.throws(() => installGrant(ctx.sites.a.db, tampered, tms(2002)), code('bad_signature'));

  const a1 = siteStage(ctx.sites.a.db, siteRequest('a1', 'plant-a'), tms(5000));
  assert.equal(a1.grantId, 'grant-a');
  const b1 = siteStage(ctx.sites.b.db, siteRequest('b1', 'plant-b'), tms(5000));
  assert.equal(b1.grantId, 'grant-b');
  assert.notEqual(a1.payloadHash, b1.payloadHash);

  // A 的份额只剩约 5856：构造超大缩减样本必须被本现场份额拒绝，且不产生记录。
  const bigMeasurements = Array.from({ length: 300 }, (_, i) => ({
    sensor: `big-${i}`, at: start, metrics: { heat: 80 }
  }));
  assert.throws(() => siteStage(ctx.sites.a.db, siteRequest('a-big', 'plant-a',
    { measurements: bigMeasurements }), tms(5100)), code('grant_quota_exceeded'));
  assert.throws(() => siteStage(ctx.sites.a.db, siteRequest('a-big', 'plant-a',
    { measurements: bigMeasurements }), tms(5100)), code('grant_quota_exceeded'));
  assert.equal(siteQuota(ctx.sites.a.db, tms(5200)).grants[0].used, a1.bytes);
  assert.equal(siteQuota(ctx.sites.b.db, tms(5200)).grants[0].used, b1.bytes);
  // B 没有安装 A 的授权，也无法指定不存在的授权。
  assert.throws(() => siteStage(ctx.sites.b.db, siteRequest('b2', 'plant-b'), tms(5300),
    { grant: 'grant-a' }), code('unknown_grant'));
});

test('失联外发仍核对接收端见证与现场许可，搬运领取、重复领取和结果链与在线流程同构', t => {
  const ctx = outageSetup(t);
  installGrant(ctx.sites.a.db, grant(ctx, 'a', 'plant-a', ctx.keys.siteA, 6000), tms(2000));
  const sent = siteSend(ctx, 'a', 'a1', 'plant-a', { result: 'delivered' });
  assert.equal(sent.collected.applied[0].state, 'delivered');
  assert.equal(sent.collected.applied[0].charged, sent.reserved.bytes);
  // 许可由现场值守钥签发，搬运库以该公钥验证。
  assert.equal(verifyDocument('permit', sent.envelope.permit, ctx.keys.siteA.publicKey,
    body => body.id).id, 'a1');
  // 连接见证必须来自线路见证身份且对端匹配。
  assert.throws(() => siteDispatch(ctx.sites.a.db, 'a1',
    signedProof(ctx, sent.reserved, tms(100), { port: 8443 }), ctx.keys.siteA.privateKey, tms(200)),
  code('peer_mismatch'));
  const hold = siteStage(ctx.sites.a.db, siteRequest('a2', 'plant-a'), tms(6000));
  assert.throws(() => siteDispatch(ctx.sites.a.db, 'a2',
    signedProof(ctx, hold, tms(100), {}, ctx.keys.extra), ctx.keys.siteA.privateKey, tms(6200)),
  code('bad_signature'));
  // 搬运端重复领取只返回此前占用；篡改载荷不能通过绑定。
  const repeat = claimPacket(ctx.sites.a.relay, sent.packet, sent.envelope.permit.body.channel, tms(6300));
  assert.equal(repeat.replayed, true);
  const tamperedPacket = structuredClone(sent.packet);
  tamperedPacket.payload.samples[0].metrics.heat = 1;
  assert.throws(() => claimPacket(ctx.sites.a.relay, tamperedPacket,
    sent.envelope.permit.body.channel, tms(6400)), code('wrong_binding'));
  // 同一终局结果重复归账幂等，不同终局冲突。
  const again = siteCollect(ctx.sites.a.db, { observations: [sent.receipt] }, tms(7000));
  assert.equal(again.applied[0].replayed, true);
  const other = signedResult(ctx, sent.packet, 'absent', tms(8000));
  assert.throws(() => siteSettle(ctx.sites.a.db, 'a1', other, tms(8100)),
    code('receipt_conflict'));
  const batch = siteCollect(ctx.sites.a.db, { observations: [other] }, tms(8101));
  assert.deepEqual(batch.rejected.map(item => item.code), ['receipt_conflict']);
});

test('恢复合并先认证据齐全现场的未用份额，未回结果的一处份额继续保守保留', t => {
  const ctx = outageSetup(t);
  installGrant(ctx.sites.a.db, grant(ctx, 'a', 'plant-a', ctx.keys.siteA, 6000), tms(2000));
  installGrant(ctx.sites.b.db, grant(ctx, 'b', 'plant-b', ctx.keys.siteB, 6000), tms(2000));

  const a1 = siteSend(ctx, 'a', 'a1', 'plant-a', { result: 'delivered', stageAt: tms(5000) });
  const a2 = siteSend(ctx, 'a', 'a2', 'plant-a', {
    result: 'absent', stageAt: tms(7000), observedAt: tms(7050),
    dispatchAt: tms(7200), claimAt: tms(7300), resultAt: tms(7350), collectAt: tms(7500)
  });
  siteStage(ctx.sites.a.db, siteRequest('a3', 'plant-a'), tms(7600));
  siteCancel(ctx.sites.a.db, 'a3', tms(7700));

  const b1 = siteSend(ctx, 'b', 'b1', 'plant-b', { result: null, stageAt: tms(5000) });
  siteUncertain(ctx.sites.b.db, 'b1', tms(126000));

  const bundleA = bundle(ctx, 'a', tms(127000));
  const bundleB = bundle(ctx, 'b', tms(127000));

  const before = shareBoard(ctx.db, tms(128000)).routes[0];
  assert.equal(before.available, 0);
  assert.deepEqual(before.grants.map(g => [g.grantId, g.reported, g.hold]),
    [['grant-a', false, 6000], ['grant-b', false, 6000]]);

  const mergeA = mergeSiteBundle(ctx.db, bundleA, tms(129000));
  assert.deepEqual(mergeA.rejected, []);
  assert.deepEqual(mergeA.applied.map(item => [item.id, item.observation]).sort(),
    [['a1', 'delivered'], ['a2', 'absent'], ['a3', 'cancelled']]);

  const afterA = shareBoard(ctx.db, tms(130000)).routes[0];
  const viewA = afterA.grants.find(g => g.grantId === 'grant-a');
  const viewB = afterA.grants.find(g => g.grantId === 'grant-b');
  assert.equal(viewA.used, a1.reserved.bytes);
  assert.equal(viewA.reallocatable, 6000 - a1.reserved.bytes);
  assert.equal(viewB.hold, 6000);
  assert.equal(afterA.available, 6000 - a1.reserved.bytes);

  // 中心在线普通申请与失联份额共用同一条线路额度。
  const online = centerStage(ctx.db, {
    id: 'online-1', route: 'analysis', zone: 'plant-a', purpose: 'forecast', required: ['heat'],
    measurements: [{ sensor: 'center-sensor', at: tms(130000), metrics: { heat: 55.5 } }]
  }, tms(131000));
  const q = quotaStatus(ctx.db, tms(131001)).routes[0];
  assert.equal(q.used, online.bytes);
  assert.equal(q.siteHeld, a1.reserved.bytes + 6000);
  const big = Array.from({ length: 900 }, (_, i) => ({ sensor: `big-${i}`, at: tms(131000), metrics: { heat: 80 } }));
  assert.throws(() => centerStage(ctx.db, {
    id: 'online-big', route: 'analysis', zone: 'plant-a', purpose: 'forecast',
    required: ['heat'], measurements: big
  }, tms(131100)), code('quota_exceeded'));

  const mergeB = mergeSiteBundle(ctx.db, bundleB, tms(132000));
  assert.deepEqual(mergeB.applied.map(item => [item.id, item.observation]), [['b1', 'uncertain']]);
  const afterB = shareBoard(ctx.db, tms(133000)).routes[0];
  const viewB2 = afterB.grants.find(g => g.grantId === 'grant-b');
  assert.equal(viewB2.undetermined, b1.reserved.bytes);
  assert.equal(afterB.totals.undetermined, b1.reserved.bytes);
  assert.equal(afterB.available, 12000 - online.bytes - a1.reserved.bytes - b1.reserved.bytes);

  // 有证明的空闲份额可以再安排；把仍未确定的字节也算进去的超额申请必须被拒。
  const free = afterB.available;
  const realloc = grant(ctx, 'realloc', 'plant-a', ctx.keys.extra, free, tms(134000));
  assert.equal(realloc.body.grantId, 'grant-realloc');
  assert.throws(() => grant(ctx, 'over', 'plant-b', ctx.keys.extra, free + 1, tms(134100)),
    code('quota_exceeded'));

  // 重复上传同一包幂等。
  assert.equal(mergeSiteBundle(ctx.db, bundleB, tms(135000)).replayed, true);
  assert.equal(mergeSiteBundle(ctx.db, bundleA, tms(135100)).replayed, true);

  // 晚到的 b1 送达结果：补归账、重新导出、合并后未确定转为已用。
  const lateReceipt = signedResult(ctx, b1.packet, 'delivered', tms(5400));
  const lateCollect = siteCollect(ctx.sites.b.db, { observations: [lateReceipt] }, tms(200100));
  assert.equal(lateCollect.applied[0].state, 'delivered');
  const bundleBLate = bundle(ctx, 'b', tms(200200));
  const mergeLate = mergeSiteBundle(ctx.db, bundleBLate, tms(200300));
  assert.deepEqual(mergeLate.applied.map(item => [item.id, item.observation]), [['b1', 'delivered']]);
  const afterLate = shareBoard(ctx.db, tms(200400)).routes[0]
    .grants.find(g => g.grantId === 'grant-b');
  assert.equal(afterLate.used, b1.reserved.bytes);
  assert.equal(afterLate.undetermined, 0);
});

test('旧快照与重复上传不会回退投影，证据可独立复核且中心审计通过', t => {
  const ctx = outageSetup(t, { durable: true });
  installGrant(ctx.sites.a.db, grant(ctx, 'a', 'plant-a', ctx.keys.siteA, 6000), tms(2000));
  installGrant(ctx.sites.b.db, grant(ctx, 'b', 'plant-b', ctx.keys.siteB, 6000), tms(2000));
  const a1 = siteSend(ctx, 'a', 'a1', 'plant-a', { result: 'delivered' });
  const b1 = siteSend(ctx, 'b', 'b1', 'plant-b', { result: null });
  siteUncertain(ctx.sites.b.db, 'b1', tms(126000));
  const bundleA = bundle(ctx, 'a', tms(127000));
  const bundleB = bundle(ctx, 'b', tms(127000));
  // 同一状态下稍后导出的另一个快照（检查点 asOf/签名不同，链尾相同）。
  const bundleBIntermediate = bundle(ctx, 'b', tms(127500));

  mergeSiteBundle(ctx.db, bundleA, tms(129000));
  mergeSiteBundle(ctx.db, bundleB, tms(131000));

  const lateReceipt = signedResult(ctx, b1.packet, 'delivered', tms(5400));
  siteCollect(ctx.sites.b.db, { observations: [lateReceipt] }, tms(200100));
  const bundleBLate = bundle(ctx, 'b', tms(200200));
  mergeSiteBundle(ctx.db, bundleBLate, tms(200300));

  // 未上传过的旧快照晚到：其台账位置更旧，记录被记为 stale，投影保持 delivered。
  const staleMerge = mergeSiteBundle(ctx.db, bundleBIntermediate, tms(200500));
  assert.deepEqual(staleMerge.stale.map(item => [item.id, item.reason]),
    [['b1', 'older_ledger_tip']]);
  const board = shareBoard(ctx.db, tms(200600)).routes[0]
    .grants.find(g => g.grantId === 'grant-b');
  assert.equal(board.used, b1.reserved.bytes);
  assert.equal(board.undetermined, 0);

  // 证据包离线复核（信任根来自 policy-identity 的独立留存）。
  const trust = policyIdentity(ctx.db, 1);
  const evA = exportSiteRecordEvidence(ctx.db, 'a1');
  assert.deepEqual(verifySiteEvidence(evA, trust),
    { id: 'a1', grantId: 'grant-a', observation: 'delivered', charged: a1.reserved.bytes, observedAt: tms(5350) });
  const evB = exportSiteRecordEvidence(ctx.db, 'b1');
  const verifiedB = verifySiteEvidence(evB, trust);
  assert.equal(verifiedB.observation, 'delivered');
  assert.throws(() => verifySiteEvidence(evA, { ...trust, policyHash: 'b'.repeat(64) }), code('wrong_trust'));
  const tamperedEv = structuredClone(evA);
  tamperedEv.record.payload = '{"changed":true}';
  assert.throws(() => verifySiteEvidence(tamperedEv, trust), code('payload_mismatch'));

  const audit = auditDesk(ctx.db);
  assert.equal(audit.ok, true, JSON.stringify(audit.issues));
  // 三个有效台账包（A、B 首包、B 晚到包）加一个未回退的旧快照包，共 4 个包收据；记录投影仍为 2 条。
  assert.deepEqual(audit.outage, { grants: 2, bundles: 4, records: 2 });
});

test('三类数据库角色隔离，篡改台账链或检查点签名的恢复包被整体拒绝', t => {
  const ctx = outageSetup(t, { durable: true });
  installGrant(ctx.sites.a.db, grant(ctx, 'a', 'plant-a', ctx.keys.siteA, 6000), tms(2000));
  siteSend(ctx, 'a', 'a1', 'plant-a', { result: 'delivered' });
  const good = bundle(ctx, 'a', tms(127000));

  // 角色隔离：现场库不能当中心台账打开，中心库也不能当现场台账打开。
  assert.throws(() => openSite(join(ctx.root, 'center.sqlite')), code('wrong_database'));
  assert.throws(() => openDesk(join(ctx.root, 'site-a.sqlite')), code('wrong_database'));

  // 篡改事件链摘要：合并必须失败且不留任何投影。
  const tamperedChain = structuredClone(good);
  tamperedChain.events[0].hash = 'f'.repeat(64);
  assert.throws(() => mergeSiteBundle(ctx.db, tamperedChain, tms(129000)), code('ledger_chain'));
  assert.equal(shareBoard(ctx.db, tms(129100)).routes[0].grants[0].reported, false);

  // 篡改检查点签名：签名格式仍合法但密码学核验失败。
  const tamperedCheckpoint = structuredClone(good);
  tamperedCheckpoint.checkpoint.signature = 'A'.repeat(85) + 'A' + '==';
  assert.throws(() => mergeSiteBundle(ctx.db, tamperedCheckpoint, tms(129200)), code('bad_signature'));

  // 原始包仍可正常合并，审计通过。
  const merged = mergeSiteBundle(ctx.db, good, tms(129300));
  assert.equal(merged.rejected.length, 0);
  assert.equal(auditDesk(ctx.db).ok, true);
});

test('包内单条凭证失效时该授权保持整份保守占用，不提前释放额度', t => {
  const ctx = outageSetup(t, { dailyBytes: 6000 });
  installGrant(ctx.sites.a.db, grant(ctx, 'a', 'plant-a', ctx.keys.siteA, 6000), tms(2000));
  siteSend(ctx, 'a', 'a1', 'plant-a', { result: 'delivered' });
  siteSend(ctx, 'a', 'a2', 'plant-a', {
    result: null, stageAt: tms(7000), observedAt: tms(7050),
    dispatchAt: tms(7200), claimAt: tms(7300)
  });
  const good = bundle(ctx, 'a', tms(127000));

  const poisoned = structuredClone(good);
  const a2record = poisoned.records.find(record => record.id === 'a2');
  a2record.departure.permit.signature = 'A'.repeat(85) + 'A' + '==';
  const merged = mergeSiteBundle(ctx.db, poisoned, tms(129000));
  assert.equal(merged.rejected.length, 1);
  assert.equal(merged.rejected[0].id, 'a2');
  assert.equal(merged.rejected[0].code, 'bad_signature');
  const board = shareBoard(ctx.db, tms(129100)).routes[0];
  const view = board.grants[0];
  assert.equal(view.reported, false, '存在未核验记录时不切换为合并投影');
  assert.equal(view.hold, 6000, '整份份额继续保留');
  assert.equal(board.available, 0);
  // 原始完好包合并后投影正常，审计仍通过。
  const ok = mergeSiteBundle(ctx.db, good, tms(129200));
  assert.equal(ok.rejected.length, 0);
  assert.equal(auditDesk(ctx.db).ok, true);
});

test('CLI 完整两现场演练脚本退出码为 0 且汇总关键份额', async t => {
  const tool = fileURLToPath(new URL('../tools/acceptance-outage.js', import.meta.url));
  const result = await new Promise(resolve => {
    const child = spawn(process.execPath, [tool], { encoding: 'utf8' });
    let stdout = '';
    let stderr = '';
    child.stdout.on('data', chunk => { stdout += chunk; });
    child.stderr.on('data', chunk => { stderr += chunk; });
    child.on('close', status => resolve({ status, stdout, stderr }));
  });
  assert.equal(result.status, 0, result.stderr);
  const summary = JSON.parse(result.stdout.trim().split('\n').at(-1));
  assert.equal(summary.ok, true);
  assert.equal(summary.boardAfterA.reallocatableA, summary.grants.a - summary.bytesA1);
  assert.equal(summary.boardAfterB.undeterminedB, summary.bytesB1);
  assert.equal(summary.lateB1, 'delivered');
  assert.equal(summary.audit, true);
  assert.deepEqual(summary.outageCounts, { grants: 3, bundles: 3, records: 4 });
});
