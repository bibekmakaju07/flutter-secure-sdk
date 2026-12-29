import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync, createHash, sign} from 'node:crypto';
import {encode} from 'cbor2';
import {authorize} from './authorize.mjs';
import {enrollApple, enrollmentBytes} from './apple.mjs';

const hash = data=>createHash('sha256').update(data).digest();
const policy = {teamIdentifier:'TEAM123456',bundleIdentifier:'org.example.lab',environment:'staging'};
const attest = generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const approval = generateKeyPairSync('ec',{namedCurve:'prime256v1'});
const appID = hash(policy.teamIdentifier+'.'+policy.bundleIdentifier);
const bytes = Buffer.from('server-bound test operation');
const auth = Buffer.concat([appID,Buffer.of(0,0,0,0,7)]);
const signature = sign('sha256',hash(Buffer.concat([auth,hash(bytes)])),attest.privateKey);
const assertion = Buffer.from(encode({signature:new Uint8Array(signature),authenticatorData:new Uint8Array(auth)})).toString('base64');

test('Apple assertion verifier uses canonical payload, app identity and stored counter',async()=>{
  const key = {platform:'ios',environment:'staging',account:'user',active:true,
    reference:'generation',role:'approval',publicKey:approval.publicKey,
    attestKey:attest.publicKey.export({format:'pem',type:'spki'}),counter:6};
  const op = {id:'one',action:'payment',key,account:'user',environment:'staging',
    canonical:bytes,expiry:Date.now()+60000};
  const proof = {operationId:'one',keyReference:'generation',assertion,
    signatureBase64:sign('sha256',bytes,approval.privateKey).toString('base64')};
  let committed = 0;
  const bank = {applePolicy:policy,consume:async(_,counter)=>{committed=counter;return true}};
  assert.equal(await authorize(bank,op,proof),true);
  assert.equal(committed,7);
  await assert.rejects(authorize(bank,{...op,key:{...key,counter:7}},proof));
  await assert.rejects(authorize({...bank,applePolicy:{...policy,bundleIdentifier:'wrong'}},op,proof));
  await assert.rejects(authorize(bank,op,{...proof,assertion:'AA=='}));
  await assert.rejects(authorize(bank,op,{...proof,signatureBase64:'AA=='}));
});

test('invalid Apple attestation cannot activate an otherwise signed key',async()=>{
  const op = {id:'one',account:'user',environment:'staging',reference:'gen',
    challenge:'nonce',expiry:Date.now()+60000,action:'POST /pair'};
  const jwk = approval.publicKey.export({format:'jwk'});
  const approvalPublicKey = Buffer.concat([Buffer.of(4),Buffer.from(jwk.x,'base64url'),
    Buffer.from(jwk.y,'base64url')]).toString('base64');
  const attestKeyId = hash('demo').toString('base64');
  const payload = enrollmentBytes(op,attestKeyId,approvalPublicKey);
  const proof = {operationId:op.id,attestKeyId,approvalPublicKey,attestation:'AA==',
    signatureBase64:sign('sha256',payload,approval.privateKey).toString('base64')};
  let activated = false;
  await assert.rejects(enrollApple({applePolicy:policy,activateApple:async()=>{activated=true;return true}},op,proof));
  assert.equal(activated,false);
});

test('enrollment bytes match the Flutter channel vector',()=>{
  const data = enrollmentBytes({id:'one',account:'user',environment:'staging',
    reference:'gen',challenge:'nonce',expiry:4102444800000,action:'POST /pair'},
    'attest-key',Buffer.alloc(65,4).toString('base64'));
  assert.equal(hash(data).toString('base64url'),'KR8BJVNaw_qEN_DaD4iPk6QeltwBoSdtS8oWw76D5QQ');
});
