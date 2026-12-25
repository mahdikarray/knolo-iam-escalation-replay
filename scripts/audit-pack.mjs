import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkKnowledgePublishV5 } from '@knolo/core';

const packRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const EDITIONS = [
  { id: 'edition-a', label: 'Edition A (iam-v1)', imagePath: 'pack/edition-a/files.v5' },
  { id: 'edition-b', label: 'Edition B (iam-v2)', imagePath: 'pack/edition-b/files.v5' },
];

export function auditAllEditions() {
  const results = [];
  for (const edition of EDITIONS) {
    const bytes = new Uint8Array(readFileSync(path.join(packRoot, edition.imagePath)));
    const report = checkKnowledgePublishV5(bytes, { license: 'Apache-2.0', allowPrivate: false });
    assert.equal(report.ok, true);
    assert.equal(report.verified, true);
    assert.equal(report.findings.length, 0);
    assert.deepEqual(report.scopes, ['files']);
    results.push({
      edition: edition.id,
      image: edition.imagePath,
      ok: report.ok,
      verified: report.verified,
      findings: report.findings.length,
      scopes: report.scopes,
      chunks: report.chunks,
      license: report.license,
      byteSha256: report.sha256,
      stateRoot: report.stateRoot,
    });
  }
  return results;
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  console.log(JSON.stringify({ ok: true, editions: auditAllEditions() }, null, 2));
}
