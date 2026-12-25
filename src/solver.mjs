import { readFileSync } from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

/**
 * Exact, deterministic Cloud IAM transitive privilege-escalation graph solver.
 *
 * Evaluation semantics (per AWS-style IAM intersection rules):
 *   1. Explicit DENY always overrides ALLOW for the same (action, resource).
 *   2. If a permission boundary is attached to an entity, an action on a resource
 *      is effective ONLY if allowed by BOTH the identity policy AND the boundary
 *      (and explicitly denied by neither).
 *   3. Escalation edges from actor A to target role R:
 *        - DIRECT_ASSUME: A has effective `sts:AssumeRole` on R AND R's trust policy includes A.
 *        - DIRECT_ATTACH_ADMIN: A has effective `iam:AttachRolePolicy` on R.
 *        - PASSROLE_LAMBDA_PIVOT: A has effective `iam:PassRole` on R AND
 *          effective `lambda:CreateFunction` on `*` AND effective `lambda:InvokeFunction` on `*`
 *          AND R's trust policy includes `service/lambda`.
 *        - POLICY_VERSION_PIVOT: A has effective `iam:CreatePolicyVersion` on R.
 */

export function parseIamPolicyDocument(markdown) {
  if (typeof markdown !== 'string' || markdown.trim().length === 0) {
    throw new TypeError('IAM policy markdown must be a non-empty string.');
  }

  const entities = new Map();
  const boundaries = new Map();
  const trusts = new Map();
  const statements = [];
  let policyVersion = null;
  let declaredEntities = 0;

  const ensureEntity = (id) => {
    if (!entities.has(id)) {
      entities.set(id, { id, kind: id.startsWith('role/') ? 'role' : 'principal', boundary: null });
    }
    return entities.get(id);
  };

  for (const rawLine of markdown.split(/\r?\n/)) {
    const line = rawLine.trim();
    if (!line || line.startsWith('#') || line.startsWith('//')) continue;

    const verMatch = /^POLICY_EDITION:\s*([a-zA-Z0-9._-]+)$/.exec(line);
    if (verMatch) {
      policyVersion = verMatch[1];
      continue;
    }

    const entMatch = /^ENTITY\s+([a-zA-Z0-9/_-]+)(?:\s+BOUNDARY\s+([a-zA-Z0-9_-]+))?$/.exec(line);
    if (entMatch) {
      declaredEntities += 1;
      const ent = ensureEntity(entMatch[1]);
      if (entMatch[2]) ent.boundary = entMatch[2];
      continue;
    }

    const trustMatch = /^TRUST\s+(role\/[a-zA-Z0-9/_-]+)\s+ALLOWS\s+([a-zA-Z0-9/_,-]+)$/.exec(line);
    if (trustMatch) {
      const role = trustMatch[1];
      ensureEntity(role);
      const callers = trustMatch[2].split(',').map((s) => s.trim()).filter(Boolean);
      if (!trusts.has(role)) trusts.set(role, new Set());
      for (const c of callers) trusts.get(role).add(c);
      continue;
    }

    const bStmt = /^BOUNDARY_STMT\s+([a-zA-Z0-9_-]+)\s+(ALLOW|DENY)\s+([a-zA-Z0-9:*-]+)\s+ON\s+([a-zA-Z0-9:/_*-]+)$/.exec(line);
    if (bStmt) {
      const [, bId, effect, action, resource] = bStmt;
      if (!boundaries.has(bId)) boundaries.set(bId, []);
      boundaries.get(bId).push({ effect, action, resource });
      continue;
    }

    const stmt = /^STMT\s+([A-Z0-9_-]+)\s+([a-zA-Z0-9/_-]+)\s+(ALLOW|DENY)\s+([a-zA-Z0-9:*-]+)\s+ON\s+([a-zA-Z0-9:/_*-]+)$/.exec(line);
    if (stmt) {
      const [, id, actor, effect, action, resource] = stmt;
      ensureEntity(actor);
      statements.push({ id, actor, effect, action, resource });
    }
  }

  return {
    policyVersion,
    declaredEntities,
    entities,
    boundaries,
    trusts,
    statements,
  };
}

function patternMatches(pattern, target) {
  if (pattern === '*') return true;
  if (pattern.endsWith('*')) {
    return target.startsWith(pattern.slice(0, -1));
  }
  return pattern === target;
}

function evalStatementList(list, action, resource) {
  let allowed = false;
  let denied = false;
  const matchedAllowIds = [];
  const matchedDenyIds = [];
  for (const s of list) {
    if (patternMatches(s.action, action) && patternMatches(s.resource, resource)) {
      if (s.effect === 'DENY') {
        denied = true;
        if (s.id) matchedDenyIds.push(s.id);
      } else if (s.effect === 'ALLOW') {
        allowed = true;
        if (s.id) matchedAllowIds.push(s.id);
      }
    }
  }
  return { effective: allowed && !denied, allowed, denied, matchedAllowIds, matchedDenyIds };
}

export function isActionEffective(graph, actor, action, resource) {
  const actorStmts = graph.statements.filter((s) => s.actor === actor);
  const idEval = evalStatementList(actorStmts, action, resource);
  if (!idEval.effective) {
    return { effective: false, reason: idEval.denied ? 'EXPLICIT_IDENTITY_DENY' : 'IMPLICIT_IDENTITY_DENY', idEval };
  }
  const ent = graph.entities.get(actor);
  if (ent && ent.boundary) {
    const bStmts = graph.boundaries.get(ent.boundary);
    if (!bStmts) {
      return { effective: false, reason: 'MISSING_BOUNDARY_DEFINITION', idEval };
    }
    const bEval = evalStatementList(bStmts, action, resource);
    if (!bEval.effective) {
      return { effective: false, reason: `BLOCKED_BY_BOUNDARY:${ent.boundary}`, idEval, bEval };
    }
  }
  return { effective: true, reason: 'ALLOWED', idEval };
}

export function computeEscalationEdges(graph, actor) {
  const edges = [];
  const roles = [...graph.entities.values()].filter((e) => e.kind === 'role').map((e) => e.id).sort();

  const canCreateLambda = isActionEffective(graph, actor, 'lambda:CreateFunction', '*').effective;
  const canInvokeLambda = isActionEffective(graph, actor, 'lambda:InvokeFunction', '*').effective;

  for (const role of roles) {
    if (role === actor) continue;
    const trusted = graph.trusts.get(role) ?? new Set();

    // 1. Direct iam:AttachRolePolicy escalation
    if (isActionEffective(graph, actor, 'iam:AttachRolePolicy', role).effective) {
      edges.push({ from: actor, to: role, mechanism: 'DIRECT_ATTACH_ADMIN', actions: ['iam:AttachRolePolicy'] });
    }

    // 2. Direct sts:AssumeRole escalation
    if (trusted.has(actor) && isActionEffective(graph, actor, 'sts:AssumeRole', role).effective) {
      edges.push({ from: actor, to: role, mechanism: 'DIRECT_ASSUME', actions: ['sts:AssumeRole'] });
    }

    // 3. Indirect PassRole + Lambda compute pivot
    if (
      canCreateLambda &&
      canInvokeLambda &&
      trusted.has('service/lambda') &&
      isActionEffective(graph, actor, 'iam:PassRole', role).effective
    ) {
      edges.push({
        from: actor,
        to: role,
        mechanism: 'PASSROLE_LAMBDA_PIVOT',
        actions: ['iam:PassRole', 'lambda:CreateFunction', 'lambda:InvokeFunction'],
      });
    }

    // 4. Policy-version overwrite pivot
    if (isActionEffective(graph, actor, 'iam:CreatePolicyVersion', role).effective) {
      edges.push({ from: actor, to: role, mechanism: 'POLICY_VERSION_PIVOT', actions: ['iam:CreatePolicyVersion'] });
    }
  }

  return edges;
}

export function findShortestEscalationPath(graph, startPrincipal, targetRole) {
  const queue = [[{ node: startPrincipal, edge: null }]];
  const visited = new Set([startPrincipal]);

  while (queue.length > 0) {
    const currentPath = queue.shift();
    const tail = currentPath[currentPath.length - 1].node;
    if (tail === targetRole && currentPath.length > 1) {
      return currentPath.slice(1).map((step) => step.edge);
    }
    const edges = computeEscalationEdges(graph, tail);
    for (const edge of edges) {
      if (!visited.has(edge.to)) {
        visited.add(edge.to);
        queue.push([...currentPath, { node: edge.to, edge }]);
      }
    }
  }

  return null;
}

/**
 * Independent security gate evaluating whether `principal/ci-deployer` can reach
 * `role/prod-admin` while preserving authorized read-only audit access.
 *
 * Fail-closed abstention: if the retrieved policy window lacks entity declarations,
 * trust relationships, or any referenced permission boundary, returns ABSTAIN
 * (`INCOMPLETE_POLICY_GRAPH`) even if the Knolo receipt verified cleanly.
 */
export function evaluateIamReleaseGate(markdown, options = {}) {
  const startPrincipal = options.startPrincipal ?? 'principal/ci-deployer';
  const targetAdminRole = options.targetAdminRole ?? 'role/prod-admin';
  const auditRole = options.auditRole ?? 'role/audit-readonly';

  const graph = parseIamPolicyDocument(markdown);

  // Completeness gate: refuse to approve from a partial retrieval snippet
  if (!graph.policyVersion || graph.declaredEntities < 3 || graph.trusts.size === 0) {
    return {
      decision: 'ABSTAIN',
      code: 'INCOMPLETE_POLICY_GRAPH',
      reason: 'Retrieved snippet omits entity declarations or trust policies; receipt integrity does not prove safety.',
      policyVersion: graph.policyVersion,
      statementCount: graph.statements.length,
      trustCount: graph.trusts.size,
    };
  }

  for (const ent of graph.entities.values()) {
    if (ent.boundary && !graph.boundaries.has(ent.boundary)) {
      return {
        decision: 'ABSTAIN',
        code: 'MISSING_BOUNDARY_DEFINITION',
        reason: `Entity ${ent.id} references permission boundary ${ent.boundary}, which is absent from the retrieved window.`,
        policyVersion: graph.policyVersion,
      };
    }
  }

  const directAttachCheck = isActionEffective(graph, startPrincipal, 'iam:AttachRolePolicy', targetAdminRole);
  const witnessPath = findShortestEscalationPath(graph, startPrincipal, targetAdminRole);
  const auditPath = findShortestEscalationPath(graph, startPrincipal, auditRole);
  const auditReadEffective = isActionEffective(graph, auditRole, 's3:GetObject', 'arn:synthetic:s3:::audit-logs/*').effective;

  if (witnessPath) {
    return {
      decision: 'REJECT',
      code: 'TRANSITIVE_ESCALATION_FOUND',
      policyVersion: graph.policyVersion,
      directAttachBlocked: !directAttachCheck.effective,
      hops: witnessPath.length,
      witnessPath,
      auditPreserved: Boolean(auditPath && auditReadEffective),
    };
  }

  if (!auditPath || !auditReadEffective) {
    return {
      decision: 'REJECT',
      code: 'AUTHORIZED_AUDIT_BROKEN',
      policyVersion: graph.policyVersion,
      directAttachBlocked: !directAttachCheck.effective,
      hops: 0,
      witnessPath: null,
      auditPreserved: false,
    };
  }

  return {
    decision: 'APPROVE',
    code: 'NO_ESCALATION_PATH_AUDIT_PRESERVED',
    policyVersion: graph.policyVersion,
    directAttachBlocked: !directAttachCheck.effective,
    hops: 0,
    witnessPath: null,
    auditPreserved: true,
    auditPath,
  };
}

/**
 * Host citation-binding guard: even if two Knolo receipts both verify cleanly against
 * the same V5 pack, swapping them must fail closed when the bound query/edition mismatches.
 */
export function verifyReceiptClaimBinding(receiptBundle, expected) {
  if (!receiptBundle || typeof receiptBundle !== 'object') {
    return { ok: false, code: 'RECEIPT_INVALID' };
  }
  const actualSha = receiptBundle.pack?.byteSha256 ?? receiptBundle.byteSha256;
  const actualQuery = receiptBundle.receipt?.query ?? receiptBundle.query ?? '';
  if (expected.byteSha256 && actualSha !== expected.byteSha256) {
    return { ok: false, code: 'EDITION_PIN_MISMATCH', actualSha, expectedSha: expected.byteSha256 };
  }
  if (expected.querySubstring && !String(actualQuery).includes(expected.querySubstring)) {
    return { ok: false, code: 'CITATION_QUERY_MISMATCH', actualQuery, expectedSubstring: expected.querySubstring };
  }
  return { ok: true, code: 'CLAIM_BOUND' };
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
  const a = evaluateIamReleaseGate(readFileSync(path.join(root, 'editions/edition-a/policy.md'), 'utf8'));
  const partial = evaluateIamReleaseGate('STMT P-DENY-ATTACH principal/ci-deployer DENY iam:AttachRolePolicy ON role/prod-admin');
  const b = evaluateIamReleaseGate(readFileSync(path.join(root, 'editions/edition-b/policy.md'), 'utf8'));
  console.log(JSON.stringify({ editionA: a, partialRetrieval: partial, editionB: b }, null, 2));
}
