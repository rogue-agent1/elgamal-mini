#!/usr/bin/env python3
"""ElGamal encryption from scratch."""
import sys,random

def is_prime(n,k=20):
    if n<2: return False
    if n<4: return True
    if n%2==0: return False
    d,r=n-1,0
    while d%2==0: d//=2; r+=1
    for _ in range(k):
        a=random.randrange(2,n-1); x=pow(a,d,n)
        if x==1 or x==n-1: continue
        for _ in range(r-1):
            x=pow(x,2,n)
            if x==n-1: break
        else: return False
    return True

def gen_prime(bits=32):
    while True:
        n=random.getrandbits(bits)|1|(1<<(bits-1))
        if is_prime(n): return n

def keygen(bits=32):
    p=gen_prime(bits); g=2
    x=random.randrange(2,p-1); h=pow(g,x,p)
    return (p,g,h), x

def encrypt(pub, m):
    p,g,h=pub; y=random.randrange(2,p-1)
    c1=pow(g,y,p); s=pow(h,y,p); c2=(m*s)%p
    return c1,c2

def decrypt(pub, priv, c1, c2):
    p=pub[0]; s=pow(c1,priv,p)
    return (c2*pow(s,p-2,p))%p

def main():
    random.seed(42)
    pub,priv=keygen(32)
    msg=12345
    c1,c2=encrypt(pub,msg)
    dec=decrypt(pub,priv,c1,c2)
    print(f"Public key: p={pub[0]}, g={pub[1]}, h={pub[2]}")
    print(f"Private key: {priv}")
    print(f"\nMessage:   {msg}")
    print(f"Encrypted: ({c1}, {c2})")
    print(f"Decrypted: {dec}")
    print(f"Match: {'✓' if dec==msg else '✗'}")
if __name__=="__main__": main()
