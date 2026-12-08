import { canonical, check, digest, hex, object } from '../format.js';
import { verifyDocument } from '../signature.js';
import { readGrantBody } from './contract.js';
import { assertChannel, assertMatch, readChannel, readOutcome, readPermit } from '../dispatch/protocol.js';
import { compareOutcome } from '../dispatch/closeout.js';

const maxChannelAge = 30000;

// 核验一份中心已归并（或现场导出）的单条现场外发证据：
// 中心授权 -> 现场值守钥签发的 permit -> 线路见证 channel -> 搬运结果 result。
// trust 与 `policy-identity` 的独立留存一致：{ issuerKey, policyHash }。
export function verifySiteEvidence(bundle, trust) {
  object(bundle, ['issuerKey', 'grant', 'record'], '现场外发证据包');
  object(trust, ['issuerKey', 'policyHash'], '可信根');
  hex(trust.policyHash, '策略摘要');
  check(trust.issuerKey === bundle.issuerKey, 'wrong_trust', '证据包中心身份与可信根不符');

  const grant = verifyDocument('grant', bundle.grant, trust.issuerKey, readGrantBody);
  check(grant.policyHash === trust.policyHash, 'wrong_trust', '授权绑定的策略摘要与独立留存不一致');

  const record = bundle.record;
  check(record && typeof record === 'object', 'bad_evidence', '缺少现场记录');
  // 记录行本身携带 id/route/version/payload_hash/bytes/expires，足以参与全部绑定比对。
  const row = record;
  const payload = JSON.parse(record.payload);
  check(digest(payload) === record.payload_hash
    && Buffer.byteLength(canonical(payload), 'utf8') === record.bytes,
  'payload_mismatch', '现场载荷摘要或长度不匹配');

  if (!record.departure) {
    return { id: record.id, grantId: record.grant_id, observation: record.state, charged: 0 };
  }
  const { permit, proof } = object(record.departure, ['permit', 'proof'], '现场外发证据');
  const permitted = verifyDocument('permit', permit, grant.siteKey, readPermit);
  const route = grant.routeSpec;
  const channel = verifyDocument('channel', proof, route.witness, readChannel);
  assertMatch(row, permitted);
  assertMatch(row, channel);
  assertChannel(route, channel);
  check(
    permitted.proofHash === digest(proof)
      && permitted.channel === channel.channel
      && permitted.endpoint === channel.endpoint
      && permitted.port === channel.port
      && permitted.pin === channel.pin
      && permitted.bytes === record.bytes
      && permitted.expiresAt === record.expires
      && channel.observedAt >= record.created
      && channel.observedAt <= permitted.issuedAt
      && permitted.issuedAt - channel.observedAt <= maxChannelAge,
    'bad_evidence', '授权、握手见证与现场记录未指向同一持有材料'
  );

  if (!record.result) {
    return {
      id: record.id,
      grantId: grant.grantId,
      observation: record.state === 'uncertain' ? 'uncertain' : 'departed',
      charged: record.bytes
    };
  }
  const received = verifyDocument('result', record.result, route.witness, readOutcome);
  const charged = compareOutcome(row, permit, received, received.observedAt);
  return { id: record.id, grantId: grant.grantId, observation: received.result, charged, observedAt: received.observedAt };
}
