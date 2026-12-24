#!/usr/bin/env python3
# minimal read-only QNX6 reader: qnx6read.py img start_sector ls|extract [path] [dest]
import sys,struct,os
img,start=sys.argv[1],int(sys.argv[2])*512
f=open(img,'rb')
def rd(off,n): f.seek(start+off); return f.read(n)
sb=rd(0x2000,512)
magic,=struct.unpack_from('<I',sb,0)
assert magic==0x68191122,hex(magic)
# find blocksize: offset 4+4+8+4+4+4+2+2+16 = 48
bs,ninodes,freeinodes,nblocks,freeblocks=struct.unpack_from('<IIIII',sb,48)
def root(o):
    size,=struct.unpack_from('<Q',sb,o); ptrs=struct.unpack_from('<16I',sb,o+8); lv=sb[o+72]; return size,ptrs,lv
inode_root=root(72); long_root=root(72+80*2)  # inodes, bitmap, longfile
BASE=0x3000
import functools
@functools.lru_cache(maxsize=20000)
def blk(n): return rd(BASE+n*bs,bs)
PER=bs//4
def getptr(ptrs,lv,idx):
    span=PER**lv
    top=idx//span
    if top>=16: return 0xffffffff
    p=ptrs[top]; idx%=span
    for l in range(lv):
        if p==0xffffffff: return p
        arr=struct.unpack('<%dI'%PER,blk(p)); span//=PER
        p=arr[idx//span]; idx%=span
    return p
def readfile(size,ptrs,lv):
    out=bytearray()
    for i in range((size+bs-1)//bs):
        p=getptr(ptrs,lv,i)
        out+= b'\0'*bs if p==0xffffffff else blk(p)
    return bytes(out[:size])
def readrange(size,ptrs,lv,fo):
    for i in range((size+bs-1)//bs):
        p=getptr(ptrs,lv,i)
        fo.write(b'\0'*bs if p==0xffffffff else blk(p))
    fo.truncate(size)
_ic={}
def inode(n):
    per=bs//128; b=(n-1)//per
    p=getptr(inode_root[1],inode_root[2],b)
    d=blk(p)[((n-1)%per)*128:][:128]
    size,uid,gid,ft,mt,at,ct,mode,ext=struct.unpack_from('<QIIIIIIHH',d,0)
    ptrs=struct.unpack_from('<16I',d,36); lv=d[100]
    return dict(size=size,mode=mode,ptrs=ptrs,lv=lv,mtime=mt)
longcache=None
def longname(idx):
    global longcache
    if longcache is None: longcache=readfile(long_root[0],long_root[1],long_root[2])
    return None
def listdir(n):
    ino=inode(n); data=readfile(ino['size'],ino['ptrs'],ino['lv']); res=[]
    for i in range(0,len(data),32):
        num,ln=struct.unpack_from('<IB',data,i)
        if num==0: continue
        name=data[i+5:i+5+min(ln,27)].decode('latin1')
        if ln==0xff: name='LONG%d'%num
        res.append((name,num))
    return res
def walk(n,path,cb):
    for name,num in listdir(n):
        if name in('.','..'): continue
        ino=inode(num); p=path+'/'+name; t=ino['mode']&0o170000
        cb(p,ino,t,num)
        if t==0o040000: walk(num,p,cb)
cmd=sys.argv[3]
if cmd=='cat':
    parts=[x for x in sys.argv[4].strip('/').split('/') if x]; n=1
    for pt in parts:
        d=dict(listdir(n)); n=d[pt]
    ino=inode(n); sys.stdout.buffer.write(readfile(ino['size'],ino['ptrs'],ino['lv'])); sys.exit(0)
if cmd=='ls':
    def cb(p,ino,t,num): print('%s %10d %s'%({0o040000:'d',0o100000:'-',0o120000:'l'}.get(t,'?'),ino['size'],p))
    walk(1,'',cb)
elif cmd=='extract':
    dest=sys.argv[4]
    def cb(p,ino,t,num):
        d=dest+p
        if t==0o040000: os.makedirs(d,exist_ok=True)
        elif t==0o100000:
            with open(d,'wb') as fo: readrange(ino['size'],ino['ptrs'],ino['lv'],fo)
            os.chmod(d,ino['mode']&0o7777|0o600)
        elif t==0o120000:
            tgt=readfile(ino['size'],ino['ptrs'],ino['lv']).decode('latin1')
            if os.path.lexists(d): os.remove(d)
            os.symlink(tgt,d)
    os.makedirs(dest,exist_ok=True); walk(1,'',cb)
print('bs',bs,'inodes',ninodes,'free',freeinodes,'blocks',nblocks,'free',freeblocks,file=sys.stderr)
