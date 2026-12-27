# SPDX-License-Identifier: MIT
# Copyright (c) 2026 Selahattin Erkoc
"""Checks the cipher steps of NativeLens.TransformCrypto against the cryptography package (AES, 3DES and DES, ChaCha20) and against published test vectors
(RFC 2268 for RC2, ECRYPT for Salsa20, the zero vectors of TEA and XTEA). Build TransformTool.pas first; usage: python -I transform_crypto_check.py <TransformTool.exe>"""
import subprocess,os,sys
from cryptography.hazmat.primitives.ciphers import Cipher,algorithms,modes
TOOL=sys.argv[1]
def tf(data_hex,chain):
    r=subprocess.run([TOOL,data_hex,chain],capture_output=True,text=True)
    return r.stdout.strip().split('\n')[0]
fails=0;n=0
def check(name,got,exp):
    global fails,n
    n+=1
    if got!=exp:
        fails+=1; print('FAIL',name,'\n got',got[:80],'\n exp',exp[:80])
os.urandom
import random
random.seed(7)
def rb(k): return bytes(random.randrange(256) for _ in range(k))
# AES
for kl in (16,24,32):
    for ln in (16,48,100):
        key=rb(kl);iv=rb(16);data=rb(ln)
        pad=16-len(data)%16
        pd=data+bytes([pad])*pad
        for mode,args in ((modes.ECB(),''),(modes.CBC(iv),' '+iv.hex())):
            c=Cipher(algorithms.AES(key),mode).encryptor();ct=c.update(pd)+c.finalize()
            check(f'aes{kl*8} enc len{ln} {args[:4]}',tf(data.hex(),f'aes {key.hex()}{args} enc'),ct.hex())
            check(f'aes{kl*8} dec len{ln}',tf(ct.hex(),f'aes {key.hex()}{args}'),data.hex())
# DES / 3DES
for kl,name in ((8,'des'),(16,'3des'),(24,'3des')):
    key=rb(kl);iv=rb(8);data=rb(37)
    pad=8-len(data)%8;pd=data+bytes([pad])*pad
    k3=key if kl!=16 else key+key[:8]
    for mode,args in ((modes.ECB(),''),(modes.CBC(iv),' '+iv.hex())):
        c=Cipher(algorithms.TripleDES(k3),mode).encryptor();ct=c.update(pd)+c.finalize()
        check(f'{name}{kl} enc',tf(data.hex(),f'{name} {key.hex()}{args} enc'),ct.hex())
        check(f'{name}{kl} dec',tf(ct.hex(),f'{name} {key.hex()}{args}'),data.hex())
# ChaCha20 (nonce 16 = counter le + 12 nonce)
for ln in (1,64,200):
    key=rb(32);nonce=rb(12);data=rb(ln)
    c=Cipher(algorithms.ChaCha20(key,(7).to_bytes(4,'little')+nonce),mode=None).encryptor();ct=c.update(data)
    check(f'chacha20 len{ln}',tf(data.hex(),f'chacha20 {key.hex()} {nonce.hex()} 7'),ct.hex())
# known vectors
check('tea zero',tf('0000000000000000','tea 00000000000000000000000000000000 nopad enc be'),'41ea3a0a94baa940')
check('xtea zero',tf('0000000000000000','xtea 00000000000000000000000000000000 nopad enc be'),'dee9d4d8f7131ed9')
check('rc2 rfc1',tf('0000000000000000','rc2 0000000000000000 nopad enc'),'ebb773f993278eff')
check('rc2 rfc2',tf('ffffffffffffffff','rc2 ffffffffffffffff nopad enc'),'278b27e42e2f0d49')
check('rc2 rfc3',tf('1000000000000001','rc2 3000000000000000 nopad enc'),'30649edf9be7d2c2')
check('rc2 dec',tf('ebb773f993278eff','rc2 0000000000000000 nopad'),'0000000000000000')
sal=tf('00'*64,'salsa20 80000000000000000000000000000000 0000000000000000')
check('salsa20 ecrypt set1 v0',sal,'4dfa5e481da23ea09a31022050859936da52fcee218005164f267cb65f5cfd7f2b4f97e0ff16924a52df269515110a07f9e460bc65ef95da58f740b7d1dbb0aa')
# Sosemanuk: eSTREAM vector (set 1, #0) and outputs of the reference implementations for several key and IV lengths
SOS=(('8000000000000000000000000000000000000000000000000000000000000000','00000000000000000000000000000000',64,'1782fabff497a0e89e16e1bcf22f0fe8aa8c566d293aa35b2425e4f26e31c3e7701c08a0d614af3d3861a7dff7d6a38a0efe84a29fadf68d390a3d15b75c972d'),
('a7c083feb7','00112233445566778899aabbccddeeff',160,'fe81d2162c9a100d04895c454a77515bbe6a431a935cb90e2221ebb7ef502328943539492eff6310c871054c2889cc728f82e86b1afff4334b6127a13a155c75151630bd482eb673ff5db477fa6c53ebe1a4ec38c23c5400c315455d93a2aced9598604727fa340d5f2a8bd757b77833f74bd2bc049313c80616b4a06268ae350db92eec4fa56c171374a67a80c006d0ead048ce7b640f17d3d5a62d1f251c21'),
('00112233445566778899aabbccddeeff','8899aabbccddeeff0011223344556677',45,'fa61dbeb71178131a77c714bd2eabf4e1394207a25698aa1308f2f063a0f760604cf67569ba59a3dfad7f00145'),
('01','',33,'48fceb1063f03dc18968ad58104f6f22d46eb59ffad42edc72ef99dc4390cee71b'),
('ff'*31,'aa'*7,17,'5bf79cb4a746caf47b871dd5056e342419'))
for k,iv,cnt,exp in SOS:
    check(f'sosemanuk key{len(k)//2} iv{len(iv)//2} len{cnt}',tf('00'*cnt,f'sosemanuk {k} {iv}'.rstrip()),exp)
key=rb(32);data=rb(77)
check('sosemanuk roundtrip',tf(tf(data.hex(),f'sosemanuk {key.hex()} 0102'),f'sosemanuk {key.hex()} 0102'),data.hex())
# subst
tab=list(range(256));random.shuffle(tab);th=bytes(tab).hex()
data=rb(50)
check('subst table',tf(data.hex(),'subst '+th),bytes(tab[b] for b in data).hex())
check('subst table inv',tf(bytes(tab[b] for b in data).hex(),'subst '+th+' inv'),data.hex())
check('subst lists',tf('414243','subst 4142 6162'),'616243')
check('subst lists inv',tf('616243','subst 4142 6162 inv'),'414243')
check('subst bad length',tf('41','subst 4142 61'),'ERROR: step 1 (subst): subst: the two lists differ in length (2 and 1)')
# Blowfish: vectors of Eric Young, then ECB/CBC against the cryptography package where it has the cipher
for k,pt,ct in (('0000000000000000','0000000000000000','4ef997456198dd78'),('ffffffffffffffff','ffffffffffffffff','51866fd5b85ecb8a'),
                ('3000000000000000','1000000000000001','7d856f9a613063f2'),('0123456789abcdef','1111111111111111','61f9c3802281b096')):
    check('blowfish vector '+k,tf(pt,f'blowfish {k} nopad enc'),ct)
    check('blowfish vector dec '+k,tf(ct,f'blowfish {k} nopad'),pt)
try:
    from cryptography.hazmat.decrepit.ciphers.algorithms import Blowfish as BF
except Exception:
    try:
        from cryptography.hazmat.primitives.ciphers.algorithms import Blowfish as BF
    except Exception:
        BF=None
if BF:
    for kl in (4,16,56):
        key=rb(kl);iv=rb(8);data=rb(37);pad=8-len(data)%8;pd=data+bytes([pad])*pad
        for mode,args in ((modes.ECB(),''),(modes.CBC(iv),' '+iv.hex())):
            c=Cipher(BF(key),mode).encryptor();ct=c.update(pd)+c.finalize()
            check(f'blowfish{kl} enc',tf(data.hex(),f'blowfish {key.hex()}{args} enc'),ct.hex())
            check(f'blowfish{kl} dec',tf(ct.hex(),f'blowfish {key.hex()}{args}'),data.hex())
# little endian words: swap the bytes of each word of the block around the big endian cipher
def swap4(b): return b''.join(b[i:i+4][::-1] for i in range(0,len(b),4))
key=rb(16);data=rb(16)
check('blowfish le',tf(data.hex(),f'blowfish {key.hex()} nopad enc le'),swap4(bytes.fromhex(tf(swap4(data).hex(),f'blowfish {key.hex()} nopad enc'))).hex())
# XXTEA, reference written from the paper (Wheeler, Needham)
def xxtea_ref(v,k,enc):
    n=len(v);d=0x9E3779B9;M=0xFFFFFFFF
    def mx(s,y,z,p,e): return ((((z>>5)^(y<<2))+((y>>3)^(z<<4)))^((s^y)+(k[(p&3)^e]^z)))&M
    q=6+52//n
    if enc:
        s=0;z=v[n-1]
        for _ in range(q):
            s=(s+d)&M;e=(s>>2)&3
            for p in range(n-1):
                y=v[p+1];v[p]=(v[p]+mx(s,y,z,p,e))&M;z=v[p]
            y=v[0];v[n-1]=(v[n-1]+mx(s,y,z,n-1,e))&M;z=v[n-1]
    else:
        s=(q*d)&M;y=v[0]
        for _ in range(q):
            e=(s>>2)&3
            for p in range(n-1,0,-1):
                z=v[p-1];v[p]=(v[p]-mx(s,y,z,p,e))&M;y=v[p]
            z=v[n-1];v[0]=(v[0]-mx(s,y,z,0,e))&M;y=v[0];s=(s-d)&M
    return v
import struct
for ln in (8,12,40,100):
    key=rb(16);data=rb(ln)
    kw=list(struct.unpack('<4I',key));vw=list(struct.unpack('<%dI'%(ln//4),data))
    ct=struct.pack('<%dI'%(ln//4),*xxtea_ref(list(vw),kw,True))
    check(f'xxtea enc {ln}',tf(data.hex(),f'xxtea {key.hex()} enc'),ct.hex())
    check(f'xxtea dec {ln}',tf(ct.hex(),f'xxtea {key.hex()}'),data.hex())
kb=list(struct.unpack('>4I',key));vb=list(struct.unpack('>%dI'%(ln//4),data))
check('xxtea be',tf(data.hex(),f'xxtea {key.hex()} enc be'),struct.pack('>%dI'%(ln//4),*xxtea_ref(vb,kb,True)).hex())
# xorprev
check('xorprev',tf('0102030405','xorprev'),'0103010701'[0:0]+'01'+'03'+'01'+'07'+'01')
check('xorprev first',tf('0102','xorprev 10'),'1103')
check('xorprev chain',tf('0103010701','xorprev chain'),'0102030405')
# base64 with another alphabet
import base64
alph='./ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789'
std='ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/'
for ln in (1,2,3,10,31):
    data=rb(ln)
    e=base64.b64encode(data).decode().translate(str.maketrans(std,alph))
    check(f'base64 alphabet len{ln}',bytes.fromhex(tf(data.hex(),'base64 '+alph)).decode(),e)
    check(f'unbase64 alphabet len{ln}',tf(e.encode().hex(),'unbase64 '+alph),data.hex())
check('base64 pad char',bytes.fromhex(tf('61','base64 '+alph+' ~')).decode(),'YQ'.translate(str.maketrans(std,alph))+'~~')
check('unbase64 alphabet bad length',tf('41','unbase64 abc'),'ERROR: step 1 (unbase64): base64: the alphabet has 64 characters (and optionally the padding character); 3 given')
# round trips of the rest
for nm,kl,bs in (('tea',16,8),('xtea',16,8),('rc2',5,8),('rc2',16,8)):
    key=rb(kl);iv=rb(8);data=rb(29)
    enc=tf(data.hex(),f'{nm} {key.hex()} {iv.hex()} enc')
    check(f'{nm}{kl} roundtrip',tf(enc,f'{nm} {key.hex()} {iv.hex()}'),data.hex())
key=rb(16);data=rb(100)
check('salsa20 roundtrip',tf(tf(data.hex(),f'salsa20 {key.hex()} 0102030405060708'),f'salsa20 {key.hex()} 0102030405060708'),data.hex())
# sized ops
check('xor32',tf('0102030405060708','xor32 ff00ff00'),'01fd03fb05f907f7')
check('add16 value',tf('ff000100aa','add16 1'),'00 01 02 00 aa'.replace(' ',''))
check('rol32',tf('01000000','rol32 4'),'10000000')
check('ror16',tf('0100','ror16 1'),'0080')
check('mul',tf('010203','mul 3'),'030609')
check('xorstr',tf('4142','xorstr A'),'0003')
print(n,'checks',fails,'failed')
