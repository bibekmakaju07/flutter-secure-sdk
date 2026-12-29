import {test} from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync, sign, createHash} from 'node:crypto';
import {authorize} from './authorize.mjs';

const {publicKey, privateKey} = generateKeyPairSync('ec', {namedCurve:'prime256v1'});
const canonical = Buffer.from('server fixture');
const key = {active:true,reference:'ref',role:'approval',platform:'ios',
  account:'account',environment:'staging',publicKey,counter:5,attestKey:'apple'};
const op = {id:'op',account:key.account,environment:key.environment,key,action:'payment',
  expiry:Date.now()+60000,canonical};
const proof = {operationId:'op',keyReference:'ref',assertion:'fixture',
  signatureBase64:sign('sha256',canonical,privateKey).toString('base64')};
const bank = {verifyAppleAssertion: async () => ({valid:true,counter:6}),consume:async()=>true};

test('enforce operation, active key, role, approved bytes and counter',async()=>{
  assert.equal(await authorize(bank,op,proof),true);
  for (const change of [{id:'other'},{account:'wrong'},{expiry:0},{action:'refresh'},
      {key:{...key,active:false}},{key:{...key,counter:6}},{canonical:Buffer.from('other')}]) {
    await assert.rejects(authorize(bank,{...op,...change},proof));
  }
  await assert.rejects(authorize({...bank,consume:async()=>false},op,proof));
  await assert.rejects(authorize({...bank,verifyAppleAssertion:undefined},op,proof));
});

test('Play decode and verdict policy with mocked external service',async t=>{
  const pkg='org.example.bank';
  const expected = createHash('sha256').update(canonical).digest('base64url');
  const requestDetails={requestPackageName:pkg,timestampMillis:Date.now(),requestHash:expected};
  const appIntegrity={packageName:pkg,versionCode:'42',certificateSha256Digest:['cert'],
    appRecognitionVerdict:'PLAY_RECOGNIZED'};
  const payload={requestDetails,appIntegrity,accountDetails:{appLicensingVerdict:'LICENSED'},
    deviceIntegrity:{deviceRecognitionVerdict:['MEETS_DEVICE_INTEGRITY']}};
  t.mock.method(globalThis,'fetch',async(url,req)=>{
    assert.equal(url,'https://playintegrity.googleapis.com/v1/'+pkg+':decodeIntegrityToken');
    assert.equal(JSON.parse(req.body).integrity_token,'token');
    return Response.json({tokenPayloadExternal:payload});
  });
  const android = {...bank,playAccessToken:async()=>'test',
    androidPolicy:{packageName:pkg,versions:['42'],certificates:['cert']}};
  const run=()=>authorize(android,{...op,key:{...key,platform:'android'}},
    {...proof,playIntegrityToken:'token'});
  assert.equal(await run(),true);
  for (const [target,field,bad] of [[requestDetails,'requestHash','wrong'],
      [requestDetails,'timestampMillis',0],[appIntegrity,'versionCode','23'],
      [appIntegrity,'certificateSha256Digest',[]],[payload,'deviceIntegrity',{}],
      [payload,'accountDetails',{}]]) {
    const old=target[field];
    target[field]=bad;
    await assert.rejects(run());
    target[field]=old;
  }
});
