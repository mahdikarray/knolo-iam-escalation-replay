import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { copyFileSync, mkdtempSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import test from 'node:test';
import { fileURLToPath } from 'node:url';
import { auditAllEditions } from '../scripts/audit-pack.mjs';
import { buildEditionImage, queryMcpSession, resolveKnoloBins, runNode } from '../scripts/build-pack.mjs';
import { evaluateIamReleaseGate, verifyReceiptClaimBinding } from '../src/solver.mjs';

const packRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const pins = JSON.parse(readFileSync(path.join(packRoot, 'pack/pins.json'), 'utf8'));
const { knoloCli } = resolveKnoloBins();

test('1. Solver proves Edition A (iam-v1) allows 2-hop PassRole+Lambda escalation despite P-DENY-ATTACH', () => {
  const report = evaluateIamReleaseGate(readFileSync(path.join(packRoot, 'editions/edition-a/policy.md'), 'utf8'));
  assert.equal(report.decision, 'REJECT');
  assert.equal(report.code, 'TRANSITIVE_ESCALATION_FOUND');
  assert.equal(report.directAttachBlocked, true);
  assert.equal(report.hops, 2);
  assert.equal(report.witnessPath[0].mechanism, 'PASSROLE_LAMBDA_PIVOT');
  assert.equal(report.witnessPath[0].to, 'role/prod-deployer');
  assert.equal(report.witnessPath[1].mechanism, 'DIRECT_ASSUME');
  assert.equal(report.witnessPath[1].to, 'role/prod-admin');
});

test('2. Solver proves Edition B (iam-v2) blocks all escalation paths while preserving audit-readonly access', () => {
  const report = evaluateIamReleaseGate(readFileSync(path.join(packRoot, 'editions/edition-b/policy.md'), 'utf8'));
  assert.equal(report.decision, 'APPROVE');
  assert.equal(report.code, 'NO_ESCALATION_PATH_AUDIT_PRESERVED');
  assert.equal(report.directAttachBlocked, true);
  assert.equal(report.hops, 0);
  assert.equal(report.auditPreserved, true);
});

test('3. Independent host gate returns ABSTAIN on partial retrieval citing only P-DENY-ATTACH', () => {
  const report = evaluateIamReleaseGate(
    'STMT P-DENY-ATTACH principal/ci-deployer DENY iam:AttachRolePolicy ON role/prod-admin'
  );
  assert.equal(report.decision, 'ABSTAIN');
  assert.equal(report.code, 'INCOMPLETE_POLICY_GRAPH');
});

test('4. Independent host gate returns ABSTAIN when an entity references a missing permission boundary definition', () => {
  const missingBoundaryDoc = [
    'POLICY_EDITION: iam-v2-truncated',
    'ENTITY principal/ci-deployer BOUNDARY PB-UNFETCHED',
    'ENTITY role/prod-admin',
    'ENTITY role/audit-readonly',
    'TRUST role/audit-readonly ALLOWS principal/ci-deployer',
  ].join('\n');
  const report = evaluateIamReleaseGate(missingBoundaryDoc);
  assert.equal(report.decision, 'ABSTAIN');
  assert.equal(report.code, 'MISSING_BOUNDARY_DEFINITION');
});

test('5. Cross-OS deterministic knolo-box rebuild matches committed byteSha256 and stateRoot pins', () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'knolo-iam-rebuild-'));
  try {
    const a = buildEditionImage('edition-a', path.join(tmpDir, 'out-a'), tmpDir);
    const b = buildEditionImage('edition-b', path.join(tmpDir, 'out-b'), tmpDir);
    assert.equal(a.byteSha256, pins.editions['edition-a'].byteSha256);
    assert.equal(a.stateRoot, pins.editions['edition-a'].stateRoot);
    assert.equal(b.byteSha256, pins.editions['edition-b'].byteSha256);
    assert.equal(b.stateRoot, pins.editions['edition-b'].stateRoot);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('6. All four committed receipt bundles verify and cite cleanly against pinned V5 images', () => {
  for (const item of [
    { bundle: 'evidence/01-edition-a-escalation-bypass.receipt.json', image: 'pack/edition-a/files.v5', redactedCaller: false },
    { bundle: 'evidence/02-edition-a-partial-abstain.receipt.json', image: 'pack/edition-a/files.v5', redactedCaller: true },
    { bundle: 'evidence/03-edition-b-boundary-enforced.receipt.json', image: 'pack/edition-b/files.v5', redactedCaller: false },
    { bundle: 'evidence/04-edition-b-audit-preserved.receipt.json', image: 'pack/edition-b/files.v5', redactedCaller: true },
  ]) {
    const verify = JSON.parse(
      runNode(knoloCli, ['receipt', 'verify', path.join(packRoot, item.bundle), '--pack', path.join(packRoot, item.image)])
    );
    assert.equal(verify.ok, true);
    assert.equal(verify.redactedCaller, item.redactedCaller);
    const cite = JSON.parse(
      runNode(knoloCli, ['receipt', 'cite', path.join(packRoot, item.bundle), '--pack', path.join(packRoot, item.image)])
    );
    assert.equal(cite.version, 'knolo-verified-answer-v1');
  }
});

test('7. Swapping two valid receipts from the same V5 image fails host citation-claim binding', () => {
  const bundleBoundary = JSON.parse(
    readFileSync(path.join(packRoot, 'evidence/03-edition-b-boundary-enforced.receipt.json'), 'utf8')
  );
  const bundleAudit = JSON.parse(
    readFileSync(path.join(packRoot, 'evidence/04-edition-b-audit-preserved.receipt.json'), 'utf8')
  );
  const shaB = pins.editions['edition-b'].byteSha256;

  // Both verify on Edition B, but swapping their claim bindings fails closed:
  assert.equal(verifyReceiptClaimBinding(bundleBoundary, { byteSha256: shaB, querySubstring: 'PB-CI-MAX' }).ok, true);
  const swapped = verifyReceiptClaimBinding(bundleAudit, { byteSha256: shaB, querySubstring: 'PB-CI-MAX' });
  assert.equal(swapped.ok, false);
  assert.equal(swapped.code, 'CITATION_QUERY_MISMATCH');
});

test('8. Live @knolo/mcp stdio replay + 1-bit tamper & cross-edition pin-swap fail closed', async () => {
  const tmpDir = mkdtempSync(path.join(os.tmpdir(), 'knolo-iam-mcp-'));
  try {
    const mcpConfigPath = path.join(tmpDir, 'knolo-mcp.json');
    const auditDir = path.join(tmpDir, 'audit');
    const imageA = path.join(packRoot, 'pack/edition-a/files.v5');
    const imageB = path.join(packRoot, 'pack/edition-b/files.v5');
    runNode(knoloCli, [
      'mount', 'add', `sha256:${pins.editions['edition-a'].byteSha256}`,
      '--path', imageA, '--policy', path.join(packRoot, 'pack/edition-a/policy.json'),
      '--config', mcpConfigPath, '--audit-dir', auditDir, '--id', 'iam-edition-a', '--agent', 'iam-auditor',
    ]);
    runNode(knoloCli, [
      'mount', 'add', `sha256:${pins.editions['edition-b'].byteSha256}`,
      '--path', imageB, '--policy', path.join(packRoot, 'pack/edition-b/policy.json'),
      '--config', mcpConfigPath, '--audit-dir', auditDir, '--id', 'iam-edition-b', '--agent', 'iam-auditor',
    ]);

    const [searchRes, verifyA, verifyB] = await queryMcpSession(mcpConfigPath, [
      { name: 'knolo_search', arguments: { query: 'PB-CI-MAX BOUNDARY_STMT', imageIds: ['iam-edition-b'], limit: 3 } },
      { name: 'knolo_verify', arguments: { imageId: 'iam-edition-a' } },
      { name: 'knolo_verify', arguments: { imageId: 'iam-edition-b' } },
    ]);
    assert.ok(searchRes.hits.length > 0);
    assert.equal(verifyA.results[0].valid, true);
    assert.equal(verifyB.results[0].valid, true);

    const crossSwap = spawnSync(
      process.execPath,
      [knoloCli, 'receipt', 'verify', path.join(packRoot, 'evidence/01-edition-a-escalation-bypass.receipt.json'), '--pack', imageB],
      { cwd: packRoot, encoding: 'utf8' }
    );
    assert.notEqual(crossSwap.status, 0);

    const tampered = path.join(tmpDir, 'tampered.v5');
    copyFileSync(imageA, tampered);
    const bytes = readFileSync(tampered);
    bytes[bytes.length - 1] ^= 0x01;
    writeFileSync(tampered, bytes);
    const tamperCheck = spawnSync(
      process.execPath,
      [knoloCli, 'receipt', 'verify', path.join(packRoot, 'evidence/01-edition-a-escalation-bypass.receipt.json'), '--pack', tampered],
      { cwd: packRoot, encoding: 'utf8' }
    );
    assert.notEqual(tamperCheck.status, 0);
  } finally {
    rmSync(tmpDir, { recursive: true, force: true });
  }
});

test('9. checkKnowledgePublishV5 zero-secret and Apache-2.0 audit passes for both editions', () => {
  const results = auditAllEditions();
  assert.equal(results.length, 2);
});
