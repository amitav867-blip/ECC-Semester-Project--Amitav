import time, statistics, json, platform, os
from pathlib import Path
import cryptography
from cryptography.hazmat.primitives.asymmetric import ec,rsa,padding
from cryptography.hazmat.primitives import hashes,serialization
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.exceptions import InvalidSignature, InvalidTag
from cryptography.hazmat.backends import default_backend

def run():
 a=ec.generate_private_key(ec.SECP256R1()); b=ec.generate_private_key(ec.SECP256R1())
 sa=a.exchange(ec.ECDH(),b.public_key()); sb=b.exchange(ec.ECDH(),a.public_key())
 def derive(s): return HKDF(algorithm=hashes.SHA256(),length=32,salt=None,info=b'ECC classroom demo').derive(s)
 ka,kb=derive(sa),derive(sb); msg=b'Cyber Security I'; nonce=os.urandom(12)
 ct=AESGCM(ka).encrypt(nonce,msg,None); assert AESGCM(kb).decrypt(nonce,ct,None)==msg
 sig=a.sign(msg,ec.ECDSA(hashes.SHA256())); a.public_key().verify(sig,msg,ec.ECDSA(hashes.SHA256()))
 try: a.public_key().verify(sig,msg+b' altered',ec.ECDSA(hashes.SHA256())); raise AssertionError('tamper accepted')
 except InvalidSignature: pass
 def avg(f,n):
  f(); t=[]
  for _ in range(n):
   s=time.perf_counter(); f(); t.append((time.perf_counter()-s)*1000)
  return round(statistics.mean(t),5)
 result={'environment':f'{platform.platform()}; Python {platform.python_version()}; cryptography {cryptography.__version__}; {default_backend().openssl_version_text()}', 'checks':{'ECDH secrets match':sa==sb,'HKDF keys match':ka==kb,'AES-GCM round trip':True,'ECDSA original accepted':True,'ECDSA altered rejected':True},'benchmark':{}}
 for name,gen in [('ECC P-256',lambda:ec.generate_private_key(ec.SECP256R1())),('RSA 3072',lambda:rsa.generate_private_key(public_exponent=65537,key_size=3072))]:
  k=gen(); pub=k.public_key(); args=(ec.ECDSA(hashes.SHA256()),) if name.startswith('ECC') else (padding.PSS(mgf=padding.MGF1(hashes.SHA256()),salt_length=32),hashes.SHA256())
  sign=lambda:k.sign(msg,*args); signature=sign(); verify=lambda:pub.verify(signature,msg,*args)
  result['benchmark'][name]={'Key generation (ms)':avg(gen,20),'Signing (ms)':avg(sign,100),'Verification (ms)':avg(verify,100),'Public key (DER bytes)':len(pub.public_bytes(serialization.Encoding.DER,serialization.PublicFormat.SubjectPublicKeyInfo)),'Signature (bytes)':len(signature)}
 return result
if __name__=='__main__':
 result=run(); output=json.dumps(result,indent=2); print(output); Path(__file__).with_name('results.json').write_text(output)
