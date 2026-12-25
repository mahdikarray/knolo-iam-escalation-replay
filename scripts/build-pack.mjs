import assert from 'node:assert/strict';
import { spawn, spawnSync } from 'node:child_process';
import { cpSync, existsSync, mkdirSync, readFileSync, rmSync, writeFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { checkKnowledgePublishV5 } from '@knolo/core';
import { evaluateIamReleaseGate, verifyReceiptClaimBinding } from '../src/solver.mjs';

const packRoot = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');

export function resolveKnoloBins() {
  const resolveBin = (pkgName, relBin) => path.join(packRoot, 'node_modules', pkgName, relBin);
  return {
    knoloCli: resolveBin('@knolo/cli', 'bin/knolo.mjs'),
    knoloBox: resolveBin('@knolo/box', 'bin/knolo-box.mjs'),
    knoloMcp: resolveBin('@knolo/mcp', 'bin/knolo-mcp.mjs'),
  };
}

export function runNode(script, args, cwd = packRoot) {
  const proc = spawnSync(process.execPath, [script, ...args], { cwd, encoding: 'utf8' });
  if (proc.status !== 0) {
    throw new Error(
      `Command failed (${proc.status}): node ${script} ${args.join(' ')}\nSTDOUT:\n${proc.stdout}\nSTDERR:\n${proc.stderr}`
    );
  }
  return proc.stdout.trim();
}

function waitFor(read, pred, timeoutMs = 20000) {
  const started = Date.now();
  return new Promise((resolve, reject) => {
    const timer = setInterval(() => {
      const hit = read().find(pred);
      if (hit) {
        clearInterval(timer);
        resolve(hit);
      } else if (Date.now() - started > timeoutMs) {
        clearInterval(timer);
        reject(new Error('Timed out waiting for MCP'));
      }
    }, 25);
  });
}

export function buildEditionImage(editionId, outDir, workDir) {
  const { knoloBox } = resolveKnoloBins();
  const stageRoot = path.join(workDir, `stage-${editionId}`);
  const boxOutDir = path.join(workDir, `box-out-${editionId}`);
  const boxConfigPath = path.join(workDir, `knolo-box-${editionId}.json`);
  rmSync(stageRoot, { recursive: true, force: true });
  rmSync(boxOutDir, { recursive: true, force: true });
  mkdirSync(stageRoot, { recursive: true });
  mkdirSync(outDir, { recursive: true });

  cpSync(path.join(packRoot, 'docs'), path.join(stageRoot, 'docs'), { recursive: true });
  cpSync(path.join(packRoot, 'editions', editionId, 'policy.md'), path.join(stageRoot, 'policy.md'));

  writeFileSync(
    boxConfigPath,
    JSON.stringify(
      {
        version: 1,
        output: `./box-out-${editionId}`,
        agents: ['iam-auditor'],
        scopes: {
          files: { roots: [`./stage-${editionId}`] },
          skills: { roots: [] },
          memory: { roots: [] },
          transcripts: { roots: [] },
        },
      },
      null,
      2
    ) + '\n'
  );

  runNode(knoloBox, ['build', '--config', boxConfigPath], workDir);
  const exportReport = JSON.parse(
    runNode(knoloBox, ['export', '--config', boxConfigPath, '--out', outDir, '--license', 'Apache-2.0'], workDir)
  );
  assert.equal(exportReport.ok, true);
  const imageInfo = exportReport.images[0];
  const imagePath = path.join(outDir, 'files.v5');
  const policyPath = path.join(outDir, 'policy.json');
  if (!existsSync(policyPath)) writeFileSync(policyPath, readFileSync(path.join(boxOutDir, 'policy.json')));
  const audit = checkKnowledgePublishV5(new Uint8Array(readFileSync(imagePath)), {
    license: 'Apache-2.0',
    allowPrivate: false,
  });
  assert.equal(audit.ok, true);
  assert.equal(audit.findings.length, 0);
  return { editionId, imagePath, policyPath, byteSha256: imageInfo.sha256, stateRoot: imageInfo.stateRoot };
}

export async function queryMcpSession(mcpConfigPath, calls) {
  const { knoloMcp } = resolveKnoloBins();
  const mcp = spawn(process.execPath, [knoloMcp, '--config', mcpConfigPath], {
    cwd: packRoot,
    stdio: ['pipe', 'pipe', 'pipe'],
  });
  let stdout = '';
  let stderr = '';
  mcp.stdout.setEncoding('utf8');
  mcp.stderr.setEncoding('utf8');
  mcp.stdout.on('data', (d) => (stdout += d));
  mcp.stderr.on('data', (d) => (stderr += d));
  const readMessages = () =>
    stdout
      .split(/\r?\n/)
      .filter((l) => l.startsWith('{'))
      .map((l) => JSON.parse(l));
  const send = (msg) => mcp.stdin.write(`${JSON.stringify(msg)}\n`);
  const responses = [];
  try {
    send({
      jsonrpc: '2.0',
      id: 1,
      method: 'initialize',
      params: {
        protocolVersion: '2025-11-25',
        capabilities: {},
        clientInfo: { name: 'iam-escalation-replay', version: '1.0.0' },
      },
    });
    await waitFor(readMessages, (m) => m.id === 1);
    send({ jsonrpc: '2.0', method: 'notifications/initialized' });
    let nextId = 2;
    for (const call of calls) {
      const id = nextId++;
      send({ jsonrpc: '2.0', id, method: 'tools/call', params: call });
      const res = await waitFor(readMessages, (m) => m.id === id);
      assert.notEqual(res.result.isError, true, `MCP error: ${stderr}`);
      responses.push(res.result.structuredContent);
    }
  } finally {
    mcp.kill();
  }
  return responses;
}

async function main() {
  const { knoloCli } = resolveKnoloBins();
  const workDir = path.join(packRoot, '.tmp-work');
  const packDir = path.join(packRoot, 'pack');
  const evidenceDir = path.join(packRoot, 'evidence');
  rmSync(workDir, { recursive: true, force: true });
  mkdirSync(workDir, { recursive: true });
  mkdirSync(evidenceDir, { recursive: true });
  try {
    const editionA = buildEditionImage('edition-a', path.join(packDir, 'edition-a'), workDir);
    const editionB = buildEditionImage('edition-b', path.join(packDir, 'edition-b'), workDir);
    const pins = {
      pack: 'knolo-iam-escalation-replay',
      license: 'Apache-2.0',
      editions: {
        'edition-a': {
          label: 'iam-v1',
          image: 'pack/edition-a/files.v5',
          byteSha256: editionA.byteSha256,
          stateRoot: editionA.stateRoot,
        },
        'edition-b': {
          label: 'iam-v2',
          image: 'pack/edition-b/files.v5',
          byteSha256: editionB.byteSha256,
          stateRoot: editionB.stateRoot,
        },
      },
    };
    writeFileSync(path.join(packDir, 'pins.json'), JSON.stringify(pins, null, 2) + '\n');

    const mcpConfigPath = path.join(workDir, 'knolo-mcp.json');
    const auditDir = path.join(workDir, 'audit');
    runNode(knoloCli, [
      'mount',
      'add',
      `sha256:${editionA.byteSha256}`,
      '--path',
      editionA.imagePath,
      '--policy',
      editionA.policyPath,
      '--config',
      mcpConfigPath,
      '--audit-dir',
      auditDir,
      '--id',
      'iam-edition-a',
      '--agent',
      'iam-auditor',
    ]);
    runNode(knoloCli, [
      'mount',
      'add',
      `sha256:${editionB.byteSha256}`,
      '--path',
      editionB.imagePath,
      '--policy',
      editionB.policyPath,
      '--config',
      mcpConfigPath,
      '--audit-dir',
      auditDir,
      '--id',
      'iam-edition-b',
      '--agent',
      'iam-auditor',
    ]);

    const [resA, resPartial, resB, resAudit] = await queryMcpSession(mcpConfigPath, [
      {
        name: 'knolo_search',
        arguments: { query: 'P-DENY-ATTACH P-CI-PASSROLE prod-admin', imageIds: ['iam-edition-a'], limit: 5 },
      },
      {
        name: 'knolo_search',
        arguments: { query: 'P-DENY-ATTACH AttachRolePolicy', imageIds: ['iam-edition-a'], limit: 1 },
      },
      {
        name: 'knolo_search',
        arguments: { query: 'PB-CI-MAX BOUNDARY_STMT breakglass-ops', imageIds: ['iam-edition-b'], limit: 5 },
      },
      {
        name: 'knolo_search',
        arguments: { query: 'P-AUDIT-READ audit-readonly audit-logs', imageIds: ['iam-edition-b'], limit: 3 },
      },
    ]);

    const exportsPlan = [
      {
        name: '01-edition-a-escalation-bypass.receipt.json',
        receiptId: resA.receipts[0].receiptId,
        image: editionA.imagePath,
        byteSha256: editionA.byteSha256,
        querySubstring: 'P-CI-PASSROLE',
        redact: false,
      },
      {
        name: '02-edition-a-partial-abstain.receipt.json',
        receiptId: resPartial.receipts[0].receiptId,
        image: editionA.imagePath,
        byteSha256: editionA.byteSha256,
        querySubstring: 'P-DENY-ATTACH',
        redact: true,
      },
      {
        name: '03-edition-b-boundary-enforced.receipt.json',
        receiptId: resB.receipts[0].receiptId,
        image: editionB.imagePath,
        byteSha256: editionB.byteSha256,
        querySubstring: 'PB-CI-MAX',
        redact: false,
      },
      {
        name: '04-edition-b-audit-preserved.receipt.json',
        receiptId: resAudit.receipts[0].receiptId,
        image: editionB.imagePath,
        byteSha256: editionB.byteSha256,
        querySubstring: 'P-AUDIT-READ',
        redact: true,
      },
    ];

    const verifiedOutputs = {};
    for (const item of exportsPlan) {
      const outFile = path.join(evidenceDir, item.name);
      const args = ['receipt', 'export', item.receiptId, '--config', mcpConfigPath, '--out', outFile];
      if (item.redact) args.push('--redact');
      runNode(knoloCli, args);
      const verify = JSON.parse(runNode(knoloCli, ['receipt', 'verify', outFile, '--pack', item.image]));
      const cite = JSON.parse(runNode(knoloCli, ['receipt', 'cite', outFile, '--pack', item.image]));
      assert.equal(verify.ok, true);
      assert.equal(cite.version, 'knolo-verified-answer-v1');
      const bundle = JSON.parse(readFileSync(outFile, 'utf8'));
      const bind = verifyReceiptClaimBinding(bundle, {
        byteSha256: item.byteSha256,
        querySubstring: item.querySubstring,
      });
      assert.equal(bind.ok, true);
      verifiedOutputs[item.name] = { verify, cite };
    }

    const gateA = evaluateIamReleaseGate(readFileSync(path.join(packRoot, 'editions/edition-a/policy.md'), 'utf8'));
    const gatePartial = evaluateIamReleaseGate(
      'STMT P-DENY-ATTACH principal/ci-deployer DENY iam:AttachRolePolicy ON role/prod-admin'
    );
    const gateB = evaluateIamReleaseGate(readFileSync(path.join(packRoot, 'editions/edition-b/policy.md'), 'utf8'));

    assert.equal(gateA.decision, 'REJECT');
    assert.equal(gateA.directAttachBlocked, true);
    assert.equal(gateA.hops, 2);
    assert.equal(gatePartial.decision, 'ABSTAIN');
    assert.equal(gatePartial.code, 'INCOMPLETE_POLICY_GRAPH');
    assert.equal(gateB.decision, 'APPROVE');
    assert.equal(gateB.hops, 0);
    assert.equal(gateB.auditPreserved, true);

    writeFileSync(
      path.join(evidenceDir, 'verified-outputs.json'),
      JSON.stringify(
        { pins, gates: { editionA: gateA, partialAbstain: gatePartial, editionB: gateB }, receipts: verifiedOutputs },
        null,
        2
      ) + '\n'
    );
    console.log(JSON.stringify({ ok: true, pins, gates: { editionA: gateA.code, partial: gatePartial.code, editionB: gateB.code } }, null, 2));
  } finally {
    rmSync(workDir, { recursive: true, force: true });
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  await main();
}
