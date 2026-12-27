# transform_hash_check.py <TransformTool.exe>: checks the steps md5, sha1, sha256, sha512, hmac, the key arguments (sha256:@text, pbkdf2:...) and AES in counter mode
# against hashlib, hmac and the cryptography package. TransformTool.exe is built from TransformTool.pas.
import subprocess,hashlib,hmac,os,sys
T=sys.argv[1]
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
def run(inp,chain):
    r=subprocess.run([T,inp,chain],capture_output=True,text=True).stdout.strip().split('\n')[0]
    return r
fails=0
def check(name,got,exp):
    global fails
    ok=got==exp
    if not ok: fails+=1
    print('ok  ' if ok else 'FAIL',name, '' if ok else f'\n  got {got[:80]}\n  exp {exp[:80]}')
msg=b'The quick brown fox jumps over the lazy dog'
for n in ('md5','sha1','sha256','sha512'):
    for m in (b'',b'abc',msg,bytes(range(256))*3,b'a'*55,b'a'*56,b'a'*64,b'a'*111,b'a'*112,b'a'*128):
        check(f'{n} len {len(m)}',run(m.hex() or '""',n) if m else run('',n),hashlib.new(n,m).hexdigest())
for alg in ('md5','sha1','sha256','sha512'):
    for key in (b'k',b'key',b'K'*70,b'Z'*200):
        check(f'hmac {alg} key {len(key)}',run(msg.hex(),f'hmac {alg} {key.hex()}'),hmac.new(key,msg,alg).hexdigest())
check('hmac @text',run(msg.hex(),'hmac sha256 @secret'),hmac.new(b'secret',msg,'sha256').hexdigest())
# key specs through rc4: rc4 with key sha256:@pw equals rc4 with that key in hex
def rc4(k,d):
    S=list(range(256));j=0
    for i in range(256):
        j=(j+S[i]+k[i%len(k)])&255;S[i],S[j]=S[j],S[i]
    i=j=0;o=bytearray()
    for b in d:
        i=(i+1)&255;j=(j+S[i])&255;S[i],S[j]=S[j],S[i];o.append(b^S[(S[i]+S[j])&255])
    return bytes(o)
data=os.urandom(100)
check('rc4 key sha256:@pw',run(data.hex(),'rc4 sha256:@pw'),rc4(hashlib.sha256(b'pw').digest(),data).hex())
dk=hashlib.pbkdf2_hmac('sha1',b'MasterKey',bytes.fromhex('0102030405060708'),1000,32)
check('rc4 key pbkdf2 sha1',run(data.hex(),'rc4 pbkdf2:@MasterKey:0102030405060708:1000:32'),rc4(dk,data).hex())
dk2=hashlib.pbkdf2_hmac('sha256',b'pw2',b'salt!',777,48)
check('rc4 key pbkdf2 sha256 48',run(data.hex(),'rc4 pbkdf2:@pw2:@salt!:777:48:sha256'),rc4(dk2,data).hex())
dk3=hashlib.pbkdf2_hmac('sha512',b'pw3',b'salt',3,100)
check('rc4 key pbkdf2 sha512 100',run(data.hex(),'rc4 pbkdf2:@pw3:@salt:3:100:sha512'),rc4(dk3,data).hex())
# aes ctr
for klen in (16,32):
    key=os.urandom(klen); iv=os.urandom(16)
    for n in (1,15,16,17,100,1000):
        d=os.urandom(n)
        enc=Cipher(algorithms.AES(key),modes.CTR(iv)).encryptor(); exp=(enc.update(d)+enc.finalize()).hex()
        check(f'aes{klen*8} ctr {n}',run(d.hex(),f'aes {key.hex()} {iv.hex()} ctr'),exp)
# aes cbc with key from pbkdf2 spec
key=hashlib.pbkdf2_hmac('sha1',b'pw',b'saltsalt',50,32); iv=os.urandom(16); d=os.urandom(64)
enc=Cipher(algorithms.AES(key),modes.CBC(iv)).encryptor(); ct=enc.update(d)+enc.finalize()
check('aes cbc key pbkdf2',run(ct.hex(),f'aes pbkdf2:@pw:@saltsalt:50:32 {iv.hex()} nopad'),d.hex())
print('failures',fails)
sys.exit(1 if fails else 0)
