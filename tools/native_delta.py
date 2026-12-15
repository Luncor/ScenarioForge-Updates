"""Create bounded byte-copy recipes. The target archive digest remains authoritative."""
import hashlib, struct, zipfile, pathlib, re

def span(stream, info):
    stream.seek(info.header_offset)
    header=stream.read(30)
    if header[:4]!=b'PK\x03\x04': raise ValueError('Invalid local ZIP header')
    name,extra=struct.unpack_from('<HH',header,26)
    return info.header_offset+30+name+extra,info.compress_size

def shared_runs(older,newer):
    # Resynchronize on content after an insertion. Already compressed artwork
    # embedded in a changed DLL often survives verbatim inside deflate blocks.
    def chunks(data):
        start=0
        for match in re.finditer(rb'[\x00-\x1f]\x00',data):
            end=match.end()
            if end-start<1024:continue
            yield start,end
            start=end
        if len(data)>start:yield start,len(data)
    index={older[a:b]:a for a,b in chunks(older)}
    runs=[]
    for a,b in chunks(newer):
        i=index.get(newer[a:b])
        if i is None:continue
        if runs and runs[-1][0]+runs[-1][2]==i and runs[-1][1]+runs[-1][2]==a:
            runs[-1][2]+=b-a
        else:runs.append([i,a,b-a])
    # Extend each anchor to the maximal contiguous equal span.
    result=[]
    end=0
    for x,y,n in runs:
        if y+n<=end:continue
        if y<end:
            x+=end-y;n-=end-y;y=end
        step=16384
        while step:
            while x>=step and y-end>=step and older[x-step:x]==newer[y-step:y]:
                x-=step;y-=step;n+=step
            while x+n+step<=len(older) and y+n+step<=len(newer) and older[x+n:x+n+step]==newer[y+n:y+n+step]:
                n+=step
            step//=2
        result.append((x,y,n))
        end=y+n
    return result

def generate(old,new,out):
    old,new,out=map(pathlib.Path,(old,new,out))
    def digest(path):
        with path.open('rb') as f: return hashlib.file_digest(f,'sha256').digest()
    size=new.stat().st_size
    if size>2**31-1: return False
    with zipfile.ZipFile(old) as a,zipfile.ZipFile(new) as b,old.open('rb') as src,new.open('rb') as dst,out.open('xb') as patch:
        patch.write(b'SFD1'+digest(old)+digest(new))
        cursor=0
        budget=3800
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
            if item.compress_size<32 or budget<=0:continue
            pos,length=span(dst,item)
            start,old_length=span(src,prev)
            src.seek(start);dst.seek(pos)
            if (prev.CRC,old_length,prev.file_size)==(item.CRC,length,item.file_size):
                if not any(src.read(min(1048576,length-i))!=dst.read(min(1048576,length-i)) for i in range(0,length,1048576)):
                    emit(-1,pos-cursor)
                    emit(start,length)
                    budget-=1
                    continue
            if min(length,old_length)<262144 or max(length,old_length)>128*1024*1024:continue
            src.seek(start);dst.seek(pos)
            for i,j,n in shared_runs(src.read(old_length),dst.read(length))[:budget]:
                emit(-1,pos+j-cursor)
                emit(start+i,n)
                budget-=1
        emit(-1,size-cursor)
        if check.digest()!=digest(new):raise ValueError('Delta roundtrip failed')
    return out.stat().st_size<min(size,192*1024*1024)

if __name__=='__main__':
    import sys
    if not generate(*sys.argv[1:]):raise SystemExit('No smaller recipe')
