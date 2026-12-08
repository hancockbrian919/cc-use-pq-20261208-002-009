import { canonical, digest } from '../format.js';
import { eventHash, genesis } from '../journal/events.js';
import { verifyDocument } from '../signature.js';
import {
  GRANT_PURPOSE, LEDGER_PURPOSE, readGrantBody, readLedgerCheckpoint, readSiteBundle
} from './contract.js';
import { verifySiteEvidence } from './verify.js';

// 审计追加项：中心签发的份额授权、现场台账包链、已归并记录的完整证据链。
// 任何一项密码核验或投影不一致都登记为 issue，不抛断审计。
export function auditOutage(db, issuerKey, issues) {
  const grants = db.prepare('SELECT * FROM site_grants ORDER BY grant_id').all();
  for (const grant of grants) {
    try {
      const body = verifyDocument(GRANT_PURPOSE, JSON.parse(grant.doc), issuerKey, readGrantBody);
      if (digest(body) !== grant.hash || canonical(body) !== grant.body) {
        issues.push({ code: 'grant_projection', grantId: grant.grant_id });
      }
    } catch (error) {
      issues.push({ code: error.code ?? 'grant_bad_signature', grantId: grant.grant_id });
    }
  }

  const bundles = db.prepare('SELECT * FROM site_bundles ORDER BY ordinal, hash').all();
  for (const row of bundles) {
    try {
      const bundle = JSON.parse(row.bundle);
      readSiteBundle(bundle);
      if (digest(bundle) !== row.hash) issues.push({ code: 'bundle_hash', hash: row.hash });
      const checkpoint = verifyDocument(
        LEDGER_PURPOSE, bundle.checkpoint, bundle.checkpoint.body.siteKey, readLedgerCheckpoint
      );
      const events = [...bundle.events].sort((a, b) => a.ordinal - b.ordinal);
      let ordinal = 0;
      let time = 0;
      let root = genesis;
      for (const event of events) {
        const expected = eventHash(event.ordinal, event.request_id, event.time, event.kind, event.detail, root);
        if (expected !== event.hash || event.predecessor !== root
          || event.ordinal !== ordinal + 1 || event.time < time) {
          issues.push({ code: 'site_chain_mismatch', bundle: row.hash, ordinal: event.ordinal });
          break;
        }
        ordinal = event.ordinal;
        root = event.hash;
        time = event.time;
      }
      if (ordinal !== checkpoint.ordinal || root !== checkpoint.hash) {
        issues.push({ code: 'site_checkpoint_mismatch', bundle: row.hash });
      }
    } catch (error) {
      issues.push({ code: error.code ?? 'bundle_unreadable', bundle: row.hash });
    }
  }

  const records = db.prepare('SELECT * FROM site_records ORDER BY grant_id, id').all();
  for (const record of records) {
    try {
      const stored = JSON.parse(record.bundle);
      const grant = verifyDocument(GRANT_PURPOSE, stored.grant, issuerKey, readGrantBody);
      const result = verifySiteEvidence(
        { issuerKey, grant: stored.grant, record: stored.record },
        { issuerKey, policyHash: grant.policyHash }
      );
      if (result.observation !== record.observation) {
        issues.push({ code: 'site_record_projection', grantId: record.grant_id, id: record.id,
          expected: result.observation, actual: record.observation });
      }
    } catch (error) {
      issues.push({ code: error.code ?? 'site_evidence_bad', grantId: record.grant_id, id: record.id });
    }
  }

  return { grants: grants.length, bundles: bundles.length, records: records.length };
}
