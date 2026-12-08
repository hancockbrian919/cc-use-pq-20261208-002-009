import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { digest } from '../lib/format.js';

// 第009题场景演练：同一中心 + 两处独立现场，真实走办
// 分配份额 -> 失联外发（核对接收端与现场许可）-> 恢复合并 -> 有证明未用份额再安排
// -> 未回结果份额保留 -> 晚到/重复上传幂等 -> 值守员看板与凭证复核 -> 在线申请同额约束。

const root = mkdtempSync(join(tmpdir(), 'egress-outage-demo-'));
const file = fileURLToPath(new URL('../bin/egress.js', import.meta.url));
const T0 = Date.UTC(2026, 11, 8, 9);
const at = offset => T0 + offset;
const now = offset => String(T0 + offset);

function jsonFile(name, content) {
  const path = join(root, name + '.json');
  writeFileSync(path, JSON.stringify(content));
  return path;
}

function run(command, ...args) {
  const result = spawnSync(process.execPath, [file, command, ...args], { encoding: 'utf8' });
  assert.equal(result.status, 0, `命令 ${command} 失败:\n${result.stderr}`);
  return JSON.parse(result.stdout);
}

function runFail(command, ...args) {
  const result = spawnSync(process.execPath, [file, command, ...args], { encoding: 'utf8' });
  assert.notEqual(result.status, 0, `命令 ${command} 应当被拒绝`);
  const line = result.stderr.split('\n').find(item => item.startsWith('{'));
  return JSON.parse(line);
}

function key(name) {
  const paths = run('keygen', '--path', join(root, name));
  return {
    publicKey: JSON.parse(readFileSync(paths.publicPath, 'utf8')).publicKey,
    privatePath: paths.privatePath
  };
}

try {
  const centerKey = key('center-keys');
  const witness = key('witness-keys');
  const siteAKey = key('site-a-keys');
  const siteBKey = key('site-b-keys');

  const centerDb = ['--db', join(root, 'center.sqlite')];
  const relayADb = ['--db', join(root, 'relay-a.sqlite')];
  const relayBDb = ['--db', join(root, 'relay-b.sqlite')];
  const siteADb = ['--db', join(root, 'site-a.sqlite')];
  const siteBDb = ['--db', join(root, 'site-b.sqlite')];

  const line = {
    id: 'analysis', zone: 'plant-a', zones: ['plant-a', 'plant-b'], purpose: 'forecast',
    endpoint: 'predictor.example.invalid', port: 443, pin: digest('forecast-line-spki'),
    witness: witness.publicKey,
    fields: [
      { name: 'heat', use: 'rounded', places: 1 },
      { name: 'pressure', use: 'copy', places: 0 }
    ],
    startMinute: 480, endMinute: 720, dailyBytes: 12000, permitMinutes: 2, maxSampleAgeMinutes: 60
  };

  run('init', ...centerDb, '--input', jsonFile('center-profile', { issuerKey: centerKey.publicKey }), '--now', now(0));
  run('activate', ...centerDb, '--now', now(0),
    '--input', jsonFile('policy-one', { version: 1, routes: [line] }));
  const trust = run('policy-identity', ...centerDb, '--version', '1');
  assert.equal(trust.issuerKey, centerKey.publicKey);
  const trustPath = jsonFile('trust', trust);

  // 中心提前把同一条线路的合计 12000 字节拆成两份各 6000 的独立份额。
  const grantAReq = jsonFile('grant-a-req', {
    grantId: 'grant-plant-a', route: 'analysis', zone: 'plant-a',
    siteKey: siteAKey.publicKey, bytes: 6000
  });
  const grantADoc = run('grant-issue', ...centerDb, '--input', grantAReq, '--key', centerKey.privatePath, '--now', now(1000));
  writeFileSync(jsonFile('grant-a', grantADoc), JSON.stringify(grantADoc));
  const grantBReq = jsonFile('grant-b-req', {
    grantId: 'grant-plant-b', route: 'analysis', zone: 'plant-b',
    siteKey: siteBKey.publicKey, bytes: 6000
  });
  const grantBDoc = run('grant-issue', ...centerDb, '--input', grantBReq, '--key', centerKey.privatePath, '--now', now(1000));
  writeFileSync(jsonFile('grant-b', grantBDoc), JSON.stringify(grantBDoc));

  // 合计额度已分完：第三份申请必须被同一条线路额度拒绝。
  const over = runFail('grant-issue', ...centerDb,
    '--input', jsonFile('grant-c-req', {
      grantId: 'grant-plant-c', route: 'analysis', zone: 'plant-a',
      siteKey: key('extra-keys').publicKey, bytes: 1
    }), '--key', centerKey.privatePath, '--now', now(1100));
  assert.equal(over.code, 'quota_exceeded');
  const badZone = runFail('grant-issue', ...centerDb,
    '--input', jsonFile('grant-z-req', {
      grantId: 'grant-plant-z', route: 'analysis', zone: 'plant-c',
      siteKey: siteAKey.publicKey, bytes: 1
    }), '--key', centerKey.privatePath, '--now', now(1100));
  assert.equal(badZone.code, 'zone_not_listed');

  // 两处独立现场各自建库并只安装发给自己的授权；各自的搬运库安装本方值守钥与线路见证钥。
  run('site-init', ...siteADb, '--input',
    jsonFile('site-a-profile', { siteKey: siteAKey.publicKey, centerKey: centerKey.publicKey }), '--now', now(2000));
  run('site-init', ...siteBDb, '--input',
    jsonFile('site-b-profile', { siteKey: siteBKey.publicKey, centerKey: centerKey.publicKey }), '--now', now(2000));
  const installA = run('grant-install', ...siteADb, '--input', jsonFile('grant-a', grantADoc), '--now', now(2000));
  assert.equal(installA.replayed, false);
  const installAReplay = run('grant-install', ...siteADb, '--input', jsonFile('grant-a', grantADoc), '--now', now(2001));
  assert.equal(installAReplay.replayed, true);
  run('grant-install', ...siteBDb, '--input', jsonFile('grant-b', grantBDoc), '--now', now(2000));
  const cross = runFail('grant-install', ...siteBDb, '--input', jsonFile('grant-a-cross', grantADoc), '--now', now(2000));
  assert.equal(cross.code, 'grant_not_for_site');
  run('relay-init', ...relayADb, '--input',
    jsonFile('relay-a-profile', { issuerKey: siteAKey.publicKey, witnessKey: witness.publicKey }));
  run('relay-init', ...relayBDb, '--input',
    jsonFile('relay-b-profile', { issuerKey: siteBKey.publicKey, witnessKey: witness.publicKey }));

  // ---- 失联期间：A 现场完成一份送达、一份未送达、一份撤销 ----
  const batchA1 = jsonFile('batch-a1', {
    id: 'a1', route: 'analysis', zone: 'plant-a', purpose: 'forecast', required: ['heat'],
    measurements: [{ sensor: 'furnace-a', at: at(5000), metrics: { heat: 86.78, pressure: 18.5, internal: 123 } }]
  });
  const resA1 = run('site-reserve', ...siteADb, '--input', batchA1, '--now', now(5000));
  const channelA1 = digest('connection-a1');
  const obsA1 = jsonFile('obs-a1', {
    id: 'a1', route: 'analysis', version: 1, payloadHash: resA1.payloadHash,
    endpoint: line.endpoint, port: 443, pin: line.pin, tls: '1.3', verified: true,
    observedAt: at(5050), channel: channelA1
  });
  const proofA1 = run('relay-attest', ...relayADb, '--input', obsA1, '--key', witness.privatePath, '--now', now(5100));
  const proofA1Path = jsonFile('proof-a1', proofA1);
  const envA1 = run('site-depart', ...siteADb, '--id', 'a1', '--input', proofA1Path,
    '--key', siteAKey.privatePath, '--now', now(5200));
  run('relay-claim', ...relayADb, '--input', jsonFile('packet-a1', { permit: envA1.permit, payload: envA1.payload }),
    '--channel', channelA1, '--now', now(5300));
  const receiptA1 = run('relay-record', ...relayADb, '--id', 'a1',
    '--input', jsonFile('result-a1-raw', { result: 'delivered', observedAt: at(5350) }),
    '--key', witness.privatePath, '--now', now(5400));
  const collectA1 = run('site-collect', ...siteADb, '--input', jsonFile('collect-a1', { observations: [receiptA1] }), '--now', now(5500));
  assert.equal(collectA1.applied[0].state, 'delivered');
  const bytesA1 = resA1.bytes;

  const batchA2 = jsonFile('batch-a2', {
    id: 'a2', route: 'analysis', zone: 'plant-a', purpose: 'forecast', required: ['heat'],
    measurements: [{ sensor: 'furnace-a2', at: at(7000), metrics: { heat: 71.2, pressure: 19.0 } }]
  });
  const resA2 = run('site-reserve', ...siteADb, '--input', batchA2, '--now', now(7000));
  const channelA2 = digest('connection-a2');
  const proofA2 = run('relay-attest', ...relayADb, '--input', jsonFile('obs-a2', {
    id: 'a2', route: 'analysis', version: 1, payloadHash: resA2.payloadHash,
    endpoint: line.endpoint, port: 443, pin: line.pin, tls: '1.3', verified: true,
    observedAt: at(7050), channel: channelA2
  }), '--key', witness.privatePath, '--now', now(7100));
  const envA2 = run('site-depart', ...siteADb, '--id', 'a2', '--input', jsonFile('proof-a2', proofA2),
    '--key', siteAKey.privatePath, '--now', now(7200));
  run('relay-claim', ...relayADb, '--input', jsonFile('packet-a2', { permit: envA2.permit, payload: envA2.payload }),
    '--channel', channelA2, '--now', now(7300));
  const receiptA2 = run('relay-record', ...relayADb, '--id', 'a2',
    '--input', jsonFile('result-a2-raw', { result: 'absent', observedAt: at(7350) }),
    '--key', witness.privatePath, '--now', now(7400));
  const collectA2 = run('site-collect', ...siteADb, '--input', jsonFile('collect-a2', { observations: [receiptA2] }), '--now', now(7500));
  assert.equal(collectA2.applied[0].state, 'absent');
  assert.equal(collectA2.applied[0].charged, 0);

  run('site-reserve', ...siteADb, '--input', jsonFile('batch-a3', {
    id: 'a3', route: 'analysis', zone: 'plant-a', purpose: 'forecast', required: ['heat'],
    measurements: [{ sensor: 'furnace-a3', at: at(7600), metrics: { heat: 60.1 } }]
  }), '--now', now(7600));
  const cancelA3 = run('site-cancel', ...siteADb, '--id', 'a3', '--now', now(7700));
  assert.equal(cancelA3.state, 'cancelled');

  // ---- 失联期间：B 现场发出 b1 后搬运结果一直没有回来，值守员到期登记未明 ----
  const batchB1 = jsonFile('batch-b1', {
    id: 'b1', route: 'analysis', zone: 'plant-b', purpose: 'forecast', required: ['heat'],
    measurements: [{ sensor: 'furnace-b', at: at(5000), metrics: { heat: 92.4, pressure: 22.1, internal: 9 } }]
  });
  const resB1 = run('site-reserve', ...siteBDb, '--input', batchB1, '--now', now(5000));
  const channelB1 = digest('connection-b1');
  const proofB1 = run('relay-attest', ...relayBDb, '--input', jsonFile('obs-b1', {
    id: 'b1', route: 'analysis', version: 1, payloadHash: resB1.payloadHash,
    endpoint: line.endpoint, port: 443, pin: line.pin, tls: '1.3', verified: true,
    observedAt: at(5050), channel: channelB1
  }), '--key', witness.privatePath, '--now', now(5100));
  const envB1 = run('site-depart', ...siteBDb, '--id', 'b1', '--input', jsonFile('proof-b1', proofB1),
    '--key', siteBKey.privatePath, '--now', now(5200));
  run('relay-claim', ...relayBDb, '--input', jsonFile('packet-b1', { permit: envB1.permit, payload: envB1.payload }),
    '--channel', channelB1, '--now', now(5300));
  const bytesB1 = resB1.bytes;
  const uncertainB1 = run('site-uncertain', ...siteBDb, '--id', 'b1', '--now', now(126000));
  assert.equal(uncertainB1.state, 'uncertain');
  assert.equal(uncertainB1.charged, bytesB1);

  // ---- 恢复：两处分别导出完整签名台账包 ----
  const bundleA = run('site-export', ...siteADb, '--key', siteAKey.privatePath, '--now', now(127000));
  const bundleB = run('site-export', ...siteBDb, '--key', siteBKey.privatePath, '--now', now(127000));
  const bundleAPath = jsonFile('bundle-a', bundleA);
  const bundleBPath = jsonFile('bundle-b', bundleB);

  const board0 = run('share-board', ...centerDb, '--now', now(128000));
  const line0 = board0.routes[0];
  assert.equal(line0.available, 0, '未合并前两份授权按整份份额保守占用');
  assert.deepEqual(line0.grants.map(g => [g.grantId, g.reported, g.hold]),
    [['grant-plant-a', false, 6000], ['grant-plant-b', false, 6000]]);

  // 先合并证据齐全的 A：无需等 B 的未回结果，A 的证明未用份额立即成为可分配。
  const mergeA = run('merge-site', ...centerDb, '--input', bundleAPath, '--now', now(129000));
  assert.deepEqual(mergeA.rejected, []);
  assert.deepEqual(mergeA.applied.map(item => [item.id, item.observation]).sort(),
    [['a1', 'delivered'], ['a2', 'absent'], ['a3', 'cancelled']]);
  const boardA = run('share-board', ...centerDb, '--now', now(130000));
  const lineA = boardA.routes[0];
  const viewA = lineA.grants.find(g => g.grantId === 'grant-plant-a');
  const viewBBefore = lineA.grants.find(g => g.grantId === 'grant-plant-b');
  assert.equal(viewA.used, bytesA1);
  assert.equal(viewA.undetermined, 0);
  assert.equal(viewA.reallocatable, 6000 - bytesA1);
  assert.equal(viewBBefore.hold, 6000, 'B 尚无证据，整份份额继续保留');
  assert.equal(lineA.available, 6000 - bytesA1);

  // 中心在线普通申请遵守同一条线路的额度：小额成功。
  const onlineRes = run('reserve', ...centerDb, '--input', jsonFile('online-1', {
    id: 'online-1', route: 'analysis', zone: 'plant-a', purpose: 'forecast', required: ['heat'],
    measurements: [{ sensor: 'center-sensor', at: at(130000), metrics: { heat: 55.5 } }]
  }), '--now', now(131000));
  const onlineBytes = onlineRes.bytes;
  const quotaAfterOnline = run('quota', ...centerDb, '--now', now(131001));
  assert.equal(quotaAfterOnline.routes[0].used, onlineBytes);
  assert.equal(quotaAfterOnline.routes[0].siteHeld, bytesA1 + 6000);

  // 超大在线申请（远超剩余）被同一额度拒绝，且不留业务记录。
  const bigMeasurements = Array.from({ length: 900 }, (_, i) => ({
    sensor: `big-${i}`, at: at(131000), metrics: { heat: 80 }
  }));
  const onlineBig = runFail('reserve', ...centerDb,
    '--input', jsonFile('online-big', {
      id: 'online-big', route: 'analysis', zone: 'plant-a', purpose: 'forecast',
      required: ['heat'], measurements: bigMeasurements
    }), '--now', now(131100));
  assert.equal(onlineBig.code, 'quota_exceeded');

  // 合并 B：b1 仍无终局证据，其字节计入仍未确定并继续保留。
  const mergeB = run('merge-site', ...centerDb, '--input', bundleBPath, '--now', now(132000));
  assert.deepEqual(mergeB.applied.map(item => [item.id, item.observation]), [['b1', 'uncertain']]);
  const boardB = run('share-board', ...centerDb, '--now', now(133000));
  const lineB = boardB.routes[0];
  const viewB = lineB.grants.find(g => g.grantId === 'grant-plant-b');
  assert.equal(viewB.used, 0);
  assert.equal(viewB.undetermined, bytesB1);
  assert.equal(lineB.totals.undetermined, bytesB1);
  assert.equal(lineB.available, 12000 - onlineBytes - bytesA1 - bytesB1);

  // 凭有证明的空闲份额再安排一笔新授权：恰好等于可用量成功，多 1 字节即拒。
  const free = lineB.available;
  const reallocDoc = run('grant-issue', ...centerDb,
    '--input', jsonFile('grant-realloc-req', {
      grantId: 'grant-realloc', route: 'analysis', zone: 'plant-a',
      siteKey: siteAKey.publicKey, bytes: free
    }), '--key', centerKey.privatePath, '--now', now(134000));
  assert.equal(reallocDoc.body.grantId, 'grant-realloc');
  const overRealloc = runFail('grant-issue', ...centerDb,
    '--input', jsonFile('grant-over-req', {
      grantId: 'grant-over', route: 'analysis', zone: 'plant-b',
      siteKey: siteBKey.publicKey, bytes: free + 1
    }), '--key', centerKey.privatePath, '--now', now(134100));
  assert.equal(overRealloc.code, 'quota_exceeded');

  // 重复上传同一台账包幂等，不重复入账、不产生新合并。
  const dupB = run('merge-site', ...centerDb, '--input', bundleBPath, '--now', now(135000));
  assert.equal(dupB.replayed, true);
  const dupA = run('merge-site', ...centerDb, '--input', bundleAPath, '--now', now(135100));
  assert.equal(dupA.replayed, true);

  // 晚到的 b1 送达结果：现场补归账、重新导出、中心再合并，未确定转为已用。
  const lateReceipt = run('relay-record', ...relayBDb, '--id', 'b1',
    '--input', jsonFile('result-b1-late-raw', { result: 'delivered', observedAt: at(5400) }),
    '--key', witness.privatePath, '--now', now(200000));
  const lateCollect = run('site-collect', ...siteBDb,
    '--input', jsonFile('collect-b1-late', { observations: [lateReceipt] }), '--now', now(200100));
  assert.equal(lateCollect.applied[0].state, 'delivered');
  const bundleBNew = run('site-export', ...siteBDb, '--key', siteBKey.privatePath, '--now', now(200200));
  const mergeBLate = run('merge-site', ...centerDb,
    '--input', jsonFile('bundle-b-new', bundleBNew), '--now', now(200300));
  assert.deepEqual(mergeBLate.applied.map(item => [item.id, item.observation]), [['b1', 'delivered']]);
  const boardLate = run('share-board', ...centerDb, '--now', now(200400));
  const viewBLate = boardLate.routes[0].grants.find(g => g.grantId === 'grant-plant-b');
  assert.equal(viewBLate.used, bytesB1);
  assert.equal(viewBLate.undetermined, 0);

  // 旧快照重复上传仍按整包哈希幂等；现场侧额度台账与中心投影一致。
  const oldDup = run('merge-site', ...centerDb, '--input', bundleBPath, '--now', now(200500));
  assert.equal(oldDup.replayed, true);
  const siteQuotaA = run('site-quota', ...siteADb, '--now', now(200500));
  const qa = siteQuotaA.grants.find(g => g.grantId === 'grant-plant-a');
  assert.equal(qa.used, bytesA1);
  assert.equal(qa.available, 6000 - bytesA1);

  // 值守员核对实际外发凭证，并离线独立复核证据链。
  const evidenceA1 = run('site-evidence', ...centerDb, '--id', 'a1');
  const verifiedA1 = run('verify-site', '--input', jsonFile('evidence-a1', evidenceA1), '--trust', trustPath);
  assert.equal(verifiedA1.observation, 'delivered');
  assert.equal(verifiedA1.charged, bytesA1);
  const evidenceB1 = run('site-evidence', ...centerDb, '--id', 'b1');
  const verifiedB1 = run('verify-site', '--input', jsonFile('evidence-b1', evidenceB1), '--trust', trustPath);
  assert.equal(verifiedB1.observation, 'delivered');

  const audit = run('audit', ...centerDb);
  assert.equal(audit.ok, true, JSON.stringify(audit.issues));
  assert.deepEqual(audit.outage, { grants: 3, bundles: 3, records: 4 });

  const summary = {
    ok: true,
    lineCapacity: 12000,
    grants: { a: 6000, b: 6000 },
    bytesA1, bytesA2: resA2.bytes, bytesB1, onlineBytes,
    boardAfterA: { usedA: viewA.used, reallocatableA: viewA.reallocatable, available: lineA.available },
    boardAfterB: { undeterminedB: viewB.undetermined, available: lineB.available },
    reallocatedGrant: reallocDoc.body.grantId,
    lateB1: verifiedB1.observation,
    audit: audit.ok,
    outageCounts: audit.outage
  };
  process.stdout.write(JSON.stringify(summary) + '\n');
} finally {
  rmSync(root, { recursive: true, force: true });
}
