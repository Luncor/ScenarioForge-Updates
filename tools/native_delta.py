"""Create bounded byte-copy recipes. The target archive digest remains authoritative."""
import hashlib, struct, zipfile, pathlib

def span(stream, info):
    stream.seek(info.header_offset)
    header=stream.read(30)
    if header[:4]!=b'PK\x03\x04': raise ValueError('Invalid local ZIP header')
    name,extra=struct.unpack_from('<HH',header,26)
    return info.header_offset+30+name+extra,info.compress_size

def generate(old,new,out):
    old,new,out=map(pathlib.Path,(old,new,out))
    def digest(path):
        with path.open('rb') as f: return hashlib.file_digest(f,'sha256').digest()
    size=new.stat().st_size
    if size>2**31-1: return False
    with zipfile.ZipFile(old) as a,zipfile.ZipFile(new) as b,old.open('rb') as src,new.open('rb') as dst,out.open('xb') as patch:
        patch.write(b'SFD1'+digest(old)+digest(new))
        cursor=0
        check=hashlib.sha256()
        def emit(offset,length):
            nonlocal cursor
            if not length:return
            if length<0 or cursor+length>size: raise ValueError('Invalid range')
            patch.write(struct.pack('<qi',offset,length))
            data=dst if offset<0 else src
            data.seek(cursor if offset<0 else offset)
            cursor+=length
            while length:
                block=data.read(min(length,1048576))
                if not block:raise ValueError('Truncated ZIP')
                length-=len(block)
                check.update(block)
                if offset<0:patch.write(block)
        for item in sorted(b.infolist(),key=lambda e:e.header_offset):
            try: prev=a.getinfo(item.filename)
            except KeyError:continue
            if item.compress_size<32 or (prev.CRC,prev.compress_size,prev.file_size)!=(item.CRC,item.compress_size,item.file_size):continue
            pos,length=span(dst,item)
            start,_=span(src,prev)
            src.seek(start);dst.seek(pos)
            if any(src.read(min(1048576,length-i))!=dst.read(min(1048576,length-i)) for i in range(0,length,1048576)):continue
            emit(-1,pos-cursor)
            emit(start,length)
        emit(-1,size-cursor)
        if check.digest()!=digest(new):raise ValueError('Delta roundtrip failed')
    return out.stat().st_size<min(size,192*1024*1024)

if __name__=='__main__':
    import sys
    if not generate(*sys.argv[1:]):raise SystemExit('No smaller recipe')
