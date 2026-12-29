import {createPublicKey, verify} from 'node:crypto';
import {verifyAssertion, verifyAttestation} from 'node-app-attest';

function check(ok) {
  if (!ok) throw new Error('Apple evidence rejected');
}

function decode(value, max) {
  check(typeof value === 'string' && value.length > 0 && value.length <= max * 2);
  const bytes = Buffer.from(value, 'base64');
  check(bytes.length <= max && bytes.toString('base64') === value);
  return bytes;
}

function size(n) {
  const result = Buffer.alloc(4);
  result.writeUInt32BE(n);
  return result;
}

// Rebuild the SDK's ordered framing using bank-owned operation state.
export function enrollmentBytes(op, keyId, approval) {
  const entries = [
    ['operation_type','apple_enrollment_v1'],
    ['environment',op.environment], ['operation_id',op.id],
    ['account_binding_id',op.account], ['key_reference',op.reference],
    ['challenge',op.challenge], ['expires_at_epoch_ms',String(op.expiry)],
    ['intended_action',op.action], ['attest_key',keyId], ['approval_x963',approval],
  ];
  const parts = [Buffer.from('FBS-PROOF-V1\n'), size(entries.length)];
  for (const [name, value] of entries) {
    check(typeof value === 'string' && value.trim().length && value.length <= 4096);
    const bytes = Buffer.from(value);
    parts.push(size(name.length), Buffer.from(name), Buffer.of(1), size(bytes.length), bytes);
  }
  return Buffer.concat(parts);
}

function identity(policy, environment) {
  check(['staging','production'].includes(environment) && policy.environment === environment &&
    typeof policy.bundleIdentifier === 'string' && policy.bundleIdentifier.trim() &&
    typeof policy.teamIdentifier === 'string' && policy.teamIdentifier.trim());
  return {bundleIdentifier:policy.bundleIdentifier,teamIdentifier:policy.teamIdentifier};
}

// Load op by authenticated session and one-time operation ID. The persistence
// adapter must atomically check expiry, uniqueness and account authorization.
export async function enrollApple(bank, op, proof) {
  const policy = bank.applePolicy;
  const app = identity(policy, op.environment);
  check(op.id === proof.operationId && Number.isSafeInteger(op.expiry) && op.expiry > Date.now());
  const point = decode(proof.approvalPublicKey,65);
  check(point.length === 65 && point[0] === 4 && decode(proof.attestKeyId,32).length === 32);
  const bytes = enrollmentBytes(op, proof.attestKeyId, proof.approvalPublicKey);
  const publicKey = createPublicKey({format:'jwk',key:{
    kty:'EC',crv:'P-256',x:point.subarray(1,33).toString('base64url'),
    y:point.subarray(33).toString('base64url'),
  }});
  check(verify('sha256', bytes, publicKey, decode(proof.signatureBase64,80)));
  const result = verifyAttestation({
    ...app, keyId:proof.attestKeyId, attestation:decode(proof.attestation,65536),
    challenge:bytes,
    allowDevelopmentEnvironment:op.environment === 'staging' && policy.allowDevelopment === true,
  });
  check(result.keyId === proof.attestKeyId && op.expiry > Date.now());
  check(await bank.activateApple(op, {
    platform:'ios',reference:op.reference,account:op.account,environment:op.environment,
    attestKey:result.publicKey,attestKeyId:result.keyId,publicKey,counter:0,
    receipt:result.receipt,appleEnvironment:result.environment,
  }) === true);
  return {active:true,operationId:op.id,keyReference:op.reference,attestKeyId:result.keyId};
}

// Supply canonical bytes directly. node-app-attest hashes the payload internally.
export function checkAppleAssertion(policy, key, bytes, assertion) {
  const app = identity(policy, key.environment);
  check(Number.isSafeInteger(key.counter) && key.counter >= 0 && Buffer.isBuffer(bytes) && bytes.length);
  const result = verifyAssertion({...app,publicKey:key.attestKey,signCount:key.counter,
    payload:bytes,assertion:decode(assertion,8192)});
  return {valid:true,counter:result.signCount};
}
