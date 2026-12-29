import {checkAppleAssertion} from './apple.mjs';
// Node 22+. Run exclusively in a trusted server. All policy and operation
// values come from bank state. Never pass a client's operation as bank state.
import { createHash, verify } from 'node:crypto';

function requireValid(ok) {
  if (!ok) throw new Error('Evidence rejected');
}

export async function decodePlay(packageName, token, accessToken) {
  requireValid(/^[\w.]+$/.test(packageName) && accessToken && token);
  const response = await fetch(
    'https://playintegrity.googleapis.com/v1/' + packageName + ':decodeIntegrityToken',
    {
      method: 'POST', redirect: 'error', signal: AbortSignal.timeout(8000),
      headers: { Authorization: 'Bearer ' + accessToken, 'Content-Type': 'application/json' },
      body: JSON.stringify({ integrity_token: token }),
    },
  );
  requireValid(response.ok);
  return (await response.json()).tokenPayloadExternal;
}

function signature(key, message, base64) {
  requireValid(key?.type === 'public' && key.asymmetricKeyType === 'ec' &&
    key.asymmetricKeyDetails.namedCurve === 'prime256v1' &&
    typeof base64 === 'string' &&
    verify('sha256', message, key, Buffer.from(base64, 'base64')));
}

function checkPlay(verdict, hash, policy, now) {
  const {requestDetails: r, appIntegrity: app, deviceIntegrity: device,
    accountDetails: account} = verdict;
  const age = now - Number(r.timestampMillis);
  requireValid(age >= -5000 && age <= 120000 &&
    r.requestHash === hash && r.requestPackageName === policy.packageName &&
    app.packageName === policy.packageName && app.appRecognitionVerdict === 'PLAY_RECOGNIZED' &&
    Array.isArray(policy.versions) && policy.versions.includes(String(app.versionCode)) &&
    Array.isArray(app.certificateSha256Digest) && app.certificateSha256Digest.length > 0 &&
    Array.isArray(policy.certificates) && app.certificateSha256Digest.every(
      d => typeof d === 'string' && policy.certificates.includes(d)) &&
    account.appLicensingVerdict === 'LICENSED' &&
    Array.isArray(device.deviceRecognitionVerdict) &&
    device.deviceRecognitionVerdict.includes('MEETS_DEVICE_INTEGRITY') &&
    (!policy.strong || device.deviceRecognitionVerdict.includes('MEETS_STRONG_INTEGRITY')));
}

// For already enrolled keys. The bank resolves key and operation from authenticated
// session state. consume must recheck expiry, binding, version, revocation and
// monotonic Apple counter in the SAME transaction as the business decision.
export async function authorize(bank, operation, proof) {
  const op = operation;
  const key = op.key;
  const role = {refresh: 'identity', payment: 'approval', biometricLogin: 'approval',
    login: 'identity', reset: 'approval'}[op.action];
  requireValid(typeof role === 'string' && key.active === true && key.role === role &&
    key.account && key.account === op.account && key.environment === op.environment &&
    op.id && op.id === proof.operationId && key.reference && key.reference === proof.keyReference &&
    Number.isSafeInteger(op.expiry) && op.expiry > Date.now() &&
    Buffer.isBuffer(op.canonical) && op.canonical.length > 0);
  const bytes = Buffer.from(op.canonical);
  const digest = createHash('sha256').update(bytes).digest();
  let counter = null;
  if (key.platform === 'android') {
    signature(key.publicKey, bytes, proof.signatureBase64);
    const policy = bank.androidPolicy;
    const verdict = await decodePlay(policy.packageName, proof.playIntegrityToken,
      await bank.playAccessToken());
    checkPlay(verdict, digest.toString('base64url'), policy, Date.now());
  } else if (key.platform === 'ios') {
    if (role === 'approval') signature(key.publicKey, bytes, proof.signatureBase64);
    // Adapter must verify Apple's assertion signature, app identity and digest
    // against the registered App Attest key. Never accept a client counter.
    const checked = bank.applePolicy
      ? checkAppleAssertion(bank.applePolicy, key, bytes, proof.assertion)
      : await bank.verifyAppleAssertion(key.attestKey, digest, proof.assertion);
    requireValid(checked.valid === true && Number.isSafeInteger(checked.counter) &&
      Number.isSafeInteger(key.counter) && checked.counter > key.counter);
    counter = checked.counter;
  } else {
    throw new Error('Unsupported enrollment');
  }
  requireValid(op.expiry > Date.now());
  requireValid(await bank.consume(op, counter) === true);
  return true;
}

// The trusted store issues both challenges in one enrollment batch after
// step-up. It must authenticate the caller before loading this batch.
export async function enrollPair(bank, batch, proofs) {
  const {identity, approval} = batch;
  requireValid(batch.account && batch.environment && batch.id &&
    identity.id && approval.id && identity.id !== approval.id &&
    identity.challenge && approval.challenge && identity.challenge !== approval.challenge &&
    Buffer.isBuffer(identity.nonce) && Buffer.isBuffer(approval.nonce) &&
    !identity.nonce.equals(approval.nonce) &&
    proofs.identity.keyReference !== proofs.approval.keyReference);
  const verified = {};
  for (const role of ['identity', 'approval']) {
    const op = batch[role];
    const p = proofs[role];
    const reference = p.keyReference;
    requireValid(typeof reference === 'string' && /^key_v1_[a-f0-9]{32}$/.test(reference) &&
      p.operationId === op.id && op.expiry > Date.now() &&
      op.nonce.length >= 16 && op.nonce.length <= 64 &&
      Array.isArray(p.certificateChainBase64) &&
      p.certificateChainBase64.length > 0 && p.certificateChainBase64.length <= 12 &&
      p.certificateChainBase64.every(c => typeof c === 'string' && c.length <= 32768));
    // This adapter validates the entire chain, roots, revocation, application,
    // boot state and hardware-enforced key properties against the bank policy.
    const attested = await bank.verifyAndroidChain(p.certificateChainBase64, op.nonce, role);
    requireValid(attested.valid === true && attested.role === role &&
      ['TEE', 'StrongBox'].includes(attested.hardware));
    const bytes = await bank.canonicalRegistration(batch, role, reference);
    requireValid(Buffer.isBuffer(bytes) && bytes.length > 0);
    signature(attested.publicKey, bytes, p.signatureBase64);
    const policy = bank.androidPolicy;
    const verdict = await decodePlay(policy.packageName, p.playIntegrityToken,
      await bank.playAccessToken());
    checkPlay(verdict, createHash('sha256').update(bytes).digest('base64url'), policy, Date.now());
    verified[role] = {publicKey:attested.publicKey, reference, role};
  }
  requireValid(!verified.identity.publicKey.equals(verified.approval.publicKey) &&
    identity.expiry > Date.now() && approval.expiry > Date.now());
  // The implementation must atomically consume both challenges, revoke
  // superseded bindings and activate both new keys or roll everything back.
  requireValid(await bank.activatePair(batch, verified) === true);
  return {active:true,accountBindingId:batch.account,identityOperation:identity.id,
    approvalOperation:approval.id,identity:verified.identity.reference,
    approval:verified.approval.reference};
}
