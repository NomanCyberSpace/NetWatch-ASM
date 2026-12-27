"""Execute the freshly built x64 PE in Unicorn with deterministic Win32 test doubles.
Optional developer test only. No Python code runs inside the Windows application.
Run from project root with python tests/check_pe.py
"""
import csv, io, json, os, re, struct
from pathlib import Path
from ipaddress import IPv4Address
import pefile
from unicorn import Uc, UC_ARCH_X86, UC_MODE_64, UC_HOOK_CODE
from unicorn.x86_const import *

def arp(ip, mac, idx=7, kind=3):
    return struct.pack('<II8s4sI',idx,6,bytes.fromhex(mac),IPv4Address(ip).packed,kind)
def route(ip, idx=7):
    return struct.pack('<12x4sII32x',IPv4Address(ip).packed,idx,4)
def table(rows):
    return struct.pack('<I',len(rows)) + b''.join(rows)

GW='10.1.2.1'
BASE='02aabbccdd01'
OTHER='02456789ab12'
class Win:
    def __init__(self, screen=(1366,728), args=(), expected=0, err=0, empty=False, dpi=96):
        self.screen=screen
        self.dpi=dpi
        self.bitmaps=[]
        self.blits=[]
        self.aware=False
        self.created_fonts=0
        self.no_buffer=False
        self.reject_blit=False
        self.arp=[arp(GW,BASE),arp('10.1.2.15','02aabbccdd02')]
        self.routes=[route(GW)]
        self.arp_err=self.route_err=0
        self.dialogs=[]
        self.beep=0
        self.fonts={}
        self.trace=[]
        self.answer=7
        self.saved=b''
        self.write_ok=True
        self.save_ok=True
        self.calls=0
        self.value=''
        self.dialog=None
        self.switch=False
        self.args=['C:\\Demo folder\\NetWatch.exe',*args]
        self.arp_err=err
        if empty:self.arp=[]
        self.ticks=0
        pe=pefile.PE('build/NetWatch.exe')
        self.base=pe.OPTIONAL_HEADER.ImageBase
        self.uc=u=Uc(UC_ARCH_X86,UC_MODE_64)
        self.read=u.mem_read
        self.put=u.mem_write
        u.mem_map(self.base,pe.OPTIONAL_HEADER.SizeOfImage)
        self.put(self.base,pe.get_memory_mapped_image())
        u.mem_map(0x900000,0x10000)
        u.mem_map(0xa00000,0x100000)
        self.api={}
        for dll in pe.DIRECTORY_ENTRY_IMPORT:
            for sym in dll.imports:
                p=0x900000+16*len(self.api)
                self.api[p]=sym.name.decode()
                self.put(p,b'\xc3')
                self.put(sym.address,struct.pack('<Q',p))
        u.hook_add(UC_HOOK_CODE,self.mock,begin=0x900000,end=0x90ff00)
        self.run(self.base+pe.OPTIONAL_HEADER.AddressOfEntryPoint)
        assert self.exit==expected,(self.exit,self.saved)
    def u64(self,p):
        return struct.unpack('<Q',self.read(p,8))[0]
    def string(self,p):
        return bytes(self.read(p,1024)).split(b'\0')[0].decode('ascii')
    def mock(self,u,pc,size,_):
        name=self.api[pc]
        sp=u.reg_read(UC_X86_REG_RSP)
        assert sp%16==8,(name,hex(sp))
        a,b,c,d=[u.reg_read(i) for i in (UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9)]
        def arg(n): return self.u64(sp+8*n)
        ret=1
        if name=='CommandLineToArgvW':
            self.put(b,struct.pack('<I',len(self.args)))
            ret=0xa00100
            for i,val in enumerate(self.args):
                ptr=0xa01000+i*512
                self.put(ptr,(val+chr(0)).encode('utf-16le'))
                self.put(ret+i*8,struct.pack('<Q',ptr))
        elif name=='lstrcmpiW':
            def wide(p):
                return bytes(self.read(p,128)).decode('utf-16le',errors='replace').split(chr(0),1)[0].lower()
            ret=int(wide(a)!=wide(b))
        elif name=='Sleep':
            assert a==2000
            self.ticks+=1
            if self.ticks==1:self.arp[0]=arp(GW,OTHER)
            if self.ticks==3:self.arp[0]=arp(GW,BASE)
            if self.ticks==4:
                self.exit=0
                u.emu_stop()
        elif name=='GetMessageA': ret=0
        elif name=='ExitProcess':
            self.exit=a
            u.emu_stop()
        elif name=='RegisterClassExA':
            self.proc=self.u64(a+8)
            assert self.string(self.u64(a+64))=='NetWatchASMWindow'
        elif name=='SetProcessDpiAwarenessContext':
            assert a==(1<<64)-4
            self.aware=True
        elif name=='GetDpiForSystem':
            assert self.aware
            ret=self.dpi
        elif name=='AdjustWindowRectExForDpi':
            assert arg(5)==self.dpi
            self.frame=(round(self.dpi*16/96),round(self.dpi*39/96))
            self.put(a,struct.pack('<iiii',0,0,*self.frame))
        elif name=='GetClientRect':
            self.put(b,struct.pack('<iiii',0,0,self.width,self.height))
        elif name=='CreateCompatibleBitmap':
            assert (b,c)==(self.width,self.height)
            self.bitmaps.append((b,c))
            ret=0 if self.no_buffer else 123
        elif name=='BitBlt':
            assert (b,c,d,arg(5),arg(7),arg(8),arg(9))==(0,0,self.width,self.height,0,0,0xCC0020)
            self.blits.append((d,arg(5)))
            ret=int(not self.reject_blit)
        elif name in ('StretchBlt','SetStretchBltMode'):
            raise AssertionError('unexpected bitmap scaling')
        elif name=='SetWindowPos':
            self.suggested=(c&0xffffffff,d&0xffffffff,arg(5),arg(6))
            assert arg(7)==0x14
        elif name=='SystemParametersInfoA': self.put(c,struct.pack('<4i',0,0,*self.screen))
        elif name=='CreateWindowExA':
            self.width,self.height=arg(7)-self.frame[0],arg(8)-self.frame[1]
            assert arg(7)<=self.screen[0] and arg(8)<=self.screen[1]
            assert self.width<=self.screen[0] and self.height<=self.screen[1]
        elif name=='SetTimer': assert c==2000
        elif name=='GetLocalTime': self.put(a,struct.pack('<8H',2026,12,3,23,14,7,9,8))
        elif name in ('GetIpNetTable','GetIpForwardTable'):
            assert struct.unpack('<I',self.read(b,4))[0]==1048576
            if name=='GetIpNetTable':
                self.calls+=1
                ret=self.arp_err
                data=table(self.arp)
            else:
                ret=self.route_err
                data=table(self.routes)
            if not ret: self.put(a,data)
        elif name=='wsprintfA':
            fmt=self.string(b)
            vals=[c,d]+[arg(i) for i in range(5,15)]
            params=[self.string(v) if t=='s' else v&0xffffffff for t,v in zip(re.findall(r'%[-0-9]*([suX])',fmt),vals)]
            out=(fmt%tuple(params)).encode()
            self.put(a,out+b'\0')
            ret=len(out)
        elif name=='CreateFontA':
            self.created_fonts+=1
            ret=1000+self.created_fonts
            self.fonts[ret]=[(-a)&0xffffffff,arg(5),self.string(arg(14))]
        elif name=='DeleteObject' and a in self.fonts:
            del self.fonts[a]
        elif name=='SelectObject' and b in self.fonts: self.font=self.fonts[b]
        elif name=='SetDCBrushColor': self.brush=b
        elif name=='SetTextColor': self.ink=b
        elif name in ('Rectangle','RoundRect'):
            self.trace.append(['rect',b,c,d,arg(5),self.brush,arg(6) if name=='RoundRect' else 0])
        elif name=='DrawTextA':
            rect=struct.unpack('<4i',self.read(d,16))
            self.trace.append(['text',*rect,self.ink,self.string(b),self.font,arg(5)&3])
        elif name=='MessageBoxA':
            self.dialogs.append(self.string(b))
            ret=self.answer
        elif name=='MessageBeep': self.beep+=1
        elif name=='DialogBoxIndirectParamA':
            assert struct.unpack('<H',self.read(b+8,2))[0]==6
            self.dialog=d
            u.emu_stop()
            return
        elif name=='GetDlgItemTextA':
            assert b==111 and d==64
            self.put(c,self.value.encode()+b'\0')
            ret=len(self.value)
        elif name=='SetDlgItemTextA':
            assert 'Gateway 10.1.2.1' in self.string(c)
        elif name=='EndDialog': self.end=b
        elif name=='GetSaveFileNameW':
            assert self.u64(a)==152
            assert bytes(self.read(self.u64(a+48),26)).decode('utf-16-le')=='NetWatch.csv\0'
            ret=int(self.save_ok)
        elif name=='CommDlgExtendedError': ret=0
        elif name=='CreateFileW': self.saved=b''
        elif name=='lstrlenA': ret=len(self.string(a))
        elif name=='WriteFile':
            self.saved+=bytes(self.read(b,c))
            self.put(d,struct.pack('<I',c if self.write_ok else c-1))
        # Caller must tolerate volatile register destruction at an API boundary.
        for r in [UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9,UC_X86_REG_R10,UC_X86_REG_R11]:
            u.reg_write(r,0xbeeffeed12345678)
        u.reg_write(UC_X86_REG_RAX,ret)
    def run(self,pc,*args):
        u=self.uc
        sp=0xaffef8 if not self.dialog else 0xaefef8
        u.reg_write(UC_X86_REG_RSP,sp)
        self.put(sp,struct.pack('<Q',0x90fff0))
        for r,v in zip((UC_X86_REG_RCX,UC_X86_REG_RDX,UC_X86_REG_R8,UC_X86_REG_R9),args):
            u.reg_write(r,v)
        u.emu_start(pc,0x90fff0,count=15000000)
        if self.dialog and pc!=self.dialog:
            ctx=u.context_save()
            self.end=None
            self.run(self.dialog,2,0x110,0,0)
            self.run(self.dialog,2,0x111,1 if self.value else 2,0)
            if self.end is None:
                assert 'Enter six hex' in self.dialogs[-1]
                self.run(self.dialog,2,0x111,2,0)
            self.dialog=None
            if self.switch: self.routes=[]
            u.context_restore(ctx)
            u.reg_write(UC_X86_REG_RAX,self.end)
            saved_sp=u.reg_read(UC_X86_REG_RSP)
            u.reg_write(UC_X86_REG_RSP,saved_sp+8)
            u.emu_start(self.u64(saved_sp),0x90fff0,count=15000000)
        if args:
            assert u.reg_read(UC_X86_REG_RIP)==0x90fff0
            assert u.reg_read(UC_X86_REG_RSP)==sp+8
    def msg(self,msg,w=0,l=0): self.run(self.proc,1,msg,w,l)
    def key(self,k): self.msg(256,ord(k) if isinstance(k,str) else k)
    def click(self,x,y): self.msg(0x201,0,int(x*self.width/1040)+(int(y*self.height/640)<<16))
    def tick(self): self.msg(0x113,1)
    def draw(self,label=None):
        self.trace=[]
        self.msg(15)
        if label and os.getenv('TRACE_DIR'):
            Path(os.environ['TRACE_DIR'],label+'.json').write_text(json.dumps(self.trace))
        return [e[6] for e in self.trace if e[0]=='text']
    def export(self):
        self.key('E')
        return list(csv.DictReader(io.StringIO(self.saved.decode())))

w=Win()
assert 'No changes detected' in w.draw('live')
w.key(120)
assert '8 of 8' in w.dialogs[-1],w.dialogs
print('PASS   Built-in F9 detector suite (8 checks)')
w.click(892,30)
assert '6' in w.draw('initial')
w.click(936,590)
assert 'Possible ARP spoofing' in w.draw('demo')
assert '02:16:3E:4C:AD:DE' in w.draw()
w.key(32)
assert 'Shared MAC' in w.draw('shared')
w.click(488,310)
assert 'Gateway changed' in w.dialogs[-1] and 'Yes' in w.dialogs[-1] and '192.0.2.1' in w.dialogs[-1]
w.click(310,350)
assert 'Shared MAC' in w.dialogs[-1] and '192.0.2.23' in w.dialogs[-1]
w.key(32)
assert 'MAC changed' in w.draw()
w.key(32)
assert 'No changes detected' in w.draw()
w.click(225,240)
assert '1 / 2' in w.draw('history')
w.click(979,522)
assert '2 / 2' in w.draw()
w.key(37)
assert '1 / 2' in w.draw()
rows=w.export()
assert len(rows)==13 and all(x['mode']=='Demo' for x in rows)
assert [x['status'] for x in rows[6:]]==['Restored','Restored','MAC changed','Restored','Shared MAC','Gateway changed','Gateway changed']
assert rows[-1]['local_date']=='2026-12-23' and rows[-1]['local_time']=='14:07:09'
assert rows[-1]['baseline_mac']=='02:16:3E:4C:80:01'
if os.getenv('TRACE_DIR'): Path(os.environ['TRACE_DIR'],'demo.csv').write_bytes(w.saved)
w.tick()
assert w.calls==1
print('PASS   Five replay steps, mouse, keys, paging, differences, CSV and isolation')
w.arp[0]=arp(GW,OTHER)
w.key('L')
assert 'Possible ARP spoofing' in w.draw()
w.key(32)
w.arp=[]
w.tick()
assert 'Possible ARP spoofing' in w.draw()
w.key(32)
assert 'Waiting for ARP entries' in w.draw()
w.arp=[arp(GW,OTHER)]
w.tick()
assert len(w.export())==2
w.arp=[arp(GW,BASE)]
w.tick()
assert w.export()[1]['status']=='Restored'
w.arp=[arp(GW,OTHER)]
w.tick()
assert w.beep==1
w.key('R')
assert 'Possible ARP spoofing' in w.draw()
w.answer=6
w.key('R')
assert 'No changes detected' in w.draw() and len(w.export())==1
print('PASS   Live transitions, pause, empty cache, retention, beep, cancel and reset')
w.arp_err=5
w.tick()
assert 'ARP snapshot unavailable' in w.draw()
w.arp_err=232
w.tick()
assert 'Waiting for ARP entries' in w.draw()
w.arp_err=0
w.route_err=5
w.tick()
assert 'Limited coverage' in w.draw()
w.route_err=0
w.routes=[route(GW,99)]
w.tick()
assert 'Gateway not observed' in w.draw()
w.write_ok=False
w.key('E')
assert 'Could not finish' in w.dialogs[-1]
n=len(w.dialogs)
w.save_ok=False
w.key('E')
assert n==len(w.dialogs)
print('PASS   Win32 errors, unmatched adapter, short writes and cancellation')
w=Win((900,565))
w.click(892,30)
w.click(936,590)
assert 'Possible ARP spoofing' in w.draw()
w.key('L')
w.arp=[arp(str(IPv4Address('10.0.0.1')+i),f'02{i+1:010x}') for i in range(4097)]
w.tick()
assert 'Limited coverage' in w.draw() and '4094' in w.draw()
w=Win()
for i in range(515):
    w.arp=[arp(GW,BASE if i%2 else OTHER)]
    w.tick()
rows=w.export()
assert len(rows)==513 and rows[1]['status']=='Gateway changed' and rows[-1]['status']=='Restored'
print('PASS   Scaled controls, 4,096-key capacity and 512-event ring wrap')

w=Win()
for invalid in ('','00:00:00:00:00:00','01:aa:bb:cc:dd:ee','02:00:00:00:00:0X','02-00:00:00:00:00','22:ee'):
    w.value=invalid
    w.key('V')
    assert w.end==0
    assert w.export()[0]['manual_reference']=='0'
w.value='02-C0-d2-f3-11-88'
w.click(760,240)
assert 'Possible ARP spoofing' in w.draw('verified')
rows=w.export()
assert rows[0]['manual_reference']=='1' and rows[0]['baseline_mac']=='02:C0:D2:F3:11:88'
assert rows[-1]['status']=='Reference set' and rows[-1]['manual_reference']=='1'
assert rows[2]['status']=='Gateway changed'
w.value='02:AA:BB:CC:DD:01'
w.key('V')
assert 'No changes detected' in w.draw()
w.switch=True
w.value='02:00:11:22:33:44'
w.key('V')
assert w.export()[0]['baseline_mac']=='02:AA:BB:CC:DD:01'
print('PASS   Reference dialog, invalid MACs, cancellation, pin mismatch, correction and route loss')

def run(*args,expected=0,**kwargs):
    result=Win(args=args,expected=expected,**kwargs)
    if args and args[0] in ('demo','test','demo-json','help'):
        assert result.calls==0
    return result.saved.decode('ascii')

assert '8/8' in run('test')
assert 'netwatch check' in run('help')
assert 'netwatch help' in run('badarg',expected=2)
assert '10.1.2.1' in run('sCaN')
demo=run('demo')
assert re.findall('flagged ([0-9]+)',demo)==list('01210')
assert demo.count('Gateway changed')==2 and 'events 7' in demo
if os.getenv('TRACE_DIR'): Path(os.environ['TRACE_DIR'],'demo.txt').write_text(demo)
watch=run('watch')
assert watch.count('Gateway changed')==1 and watch.count('Restored')==1
assert 'MATCH ' in run('check','02:aa:bb:cc:dd:01')
assert 'MISMATCH' in run('check','02-aa-bb-cc-dd-03',expected=4)
assert 'unicast' in run('check','ff-ff-ff-ff-ff-ff',expected=2)
assert 'unicast' in run('check','02:aa',expected=2)
assert 'required' in run('check','02:aa:bb:cc:dd:01',empty=True,expected=3)
live=json.loads(run('json'))
assert live['mode']=='Live' and live['rows']==2 and live['gateways']==1
assert json.loads(run('json',empty=True))['neighbors']==[]
assert json.loads(run('json',err=5,expected=3))=={'arp_error':5}
j=json.loads(run('demo-json'))
assert j['mode']=='Demo' and j['flagged']==2 and j['neighbors'][0]['shared']==1
assert j['neighbors'][0]['observed']==j['neighbors'][1]['observed']
assert j['local_time']=='2026-12-23T14:07:09'
print('PASS   Evidence inspector, command parsing, terminal watch, exit codes and JSON')

for dpi in (96,120,144,168,192,240):
    w=Win(screen=(3840,2112),dpi=dpi)
    assert (w.width,w.height)==(1040*dpi//96,640*dpi//96)
    assert 'Dark mode' in w.draw('light-'+str(dpi))
    assert w.bitmaps==w.blits==[(w.width,w.height)]
    assert len(w.fonts)==7
    text=[v for v in w.trace if v[0]=='text' and v[6]==GW][0]
    assert text[7][0]==int(17*dpi/96+.5)
    assert text[1]==round(48*dpi/96)
    w.click(612,33)
    assert 'Light mode' in w.draw()
    w.key('T')
    w.click(890,30)
    w.click(931,597)
    w.key(32)
    assert 'Shared MAC' in w.draw('day-demo-'+str(dpi))
    w.click(612,33)
    assert 'Light mode' in w.draw('dark-demo-'+str(dpi))
    w.click(343,310)
    assert 'Gateway changed' in w.dialogs[-1]
    assert len(w.fonts)==7 and w.created_fonts==7
    w.msg(2)
    assert len(w.fonts)==0
print('PASS   DPI 100%, 125%, 150%, 175%, 200%, 250%, font heights, themes, row selection and cleanup')

w=Win((1920,1008),dpi=144)
w.draw()
w.msg(5,1,0)
w.click(900,34)
assert '6' in w.draw()
for width,height in [(1366,680),(1600,900),(1920,1008),(1040,640),(853,544),(3000,1730)]:
    w.width,w.height=width,height
    w.msg(5,0,width+(height<<16))
    w.draw()
    assert len(w.fonts)==7
    assert w.blits[-1]==(width,height)
    for item in w.trace:
        _,x,y,x2,y2=item[:5]
        assert 0<=x<x2<=width and 0<=y<y2<=height,item
    w.click(80,242)
    w.click(490,312)
    assert '192.0.2.1' in w.dialogs[-1]
w.put(0xa12300,struct.pack('<4i',-1800,30,-240,990))
w.msg(0x2e0,144+(144<<16),0xa12300)
assert w.suggested==((-1800)&0xffffffff,30,1560,960)
w.width,w.height=1560,960
w.msg(5,0,1560+(960<<16))
w.draw()
assert w.blits[-1]==(1560,960)
w.msg(0x200,0,600+(470<<16))
assert 'Matches' in w.draw()
w.msg(0x2a3)
w.no_buffer=True
assert 'Matches' in w.draw()
w.no_buffer=False
w.reject_blit=True
assert 'Matches' in w.draw()
print('PASS   Resize, minimize, monitor change, pointer hover, no-buffer fallback and 1:1 display copy')
