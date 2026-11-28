import {generateKeyPairSync,randomBytes} from 'node:crypto';
const k=generateKeyPairSync('ec',{namedCurve:'prime256v1',publicKeyEncoding:{type:'spki',format:'pem'},privateKeyEncoding:{type:'pkcs8',format:'pem'}});
console.log('KEY_PEPPER='+randomBytes(32).toString('hex'));
console.log('SIGNING_PRIVATE_KEY_B64='+Buffer.from(k.privateKey).toString('base64'));
console.log('SIGNING_PUBLIC_KEY_B64='+Buffer.from(k.publicKey).toString('base64'));
