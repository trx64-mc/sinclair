# T387 S12, the board test of the folder card: writes the NextBASIC program autoexec.bas and the test files into a directory.
#   python3 -I t387_card.py <dir>
# Copy t387/ into the card's folder and autoexec.bas into its nextzxos/, remove autoexec.1st there, mount the folder. Expected afterwards in t387/: saved.bin,
# renamed.txt (= rename.txt), no delete.txt, newdir/copy.bin (= in.bin), done.bin; keep.txt and the long name unchanged.
import struct,sys,random,os
D=sys.argv[1]; o=D+'/t387'; os.makedirs(o,exist_ok=True)
def num(n): return str(n).encode()+b'\x0e\x00\x00'+struct.pack('<H',n)+b'\x00'
Q=lambda s:b'"'+s.encode()+b'"'
P='c:/t387/'
L=[b'\xf8'+Q(P+'saved.bin')+b'\xaf'+num(0)+b','+num(8192),      # SAVE CODE: a new file from the ROM
   b'\xd1'+Q(P+'rename.txt')+b'\xcc'+Q(P+'renamed.txt'),        # MOVE a TO b
   b'\xd2'+Q(P+'delete.txt'),                                   # ERASE
   b'.mkdir '+Q(P+'newdir'),
   b'.cp '+Q(P+'in.bin')+b' '+Q(P+'newdir/copy.bin'),
   b'\xf8'+Q(P+'done.bin')+b'\xaf'+num(0)+b','+num(16)]
prog=b''
for i,l in enumerate(L):
    l+=b'\r'; prog+=struct.pack('>H',10*(i+1))+struct.pack('<H',len(l))+l
h=bytearray(128); h[0:8]=b'PLUS3DOS'; h[8]=0x1a; h[9]=1
h[11:15]=struct.pack('<I',len(prog)+128); h[15]=0; h[16:18]=struct.pack('<H',len(prog)); h[18:20]=struct.pack('<H',10); h[20:22]=struct.pack('<H',len(prog))
h[127]=sum(h[:127])&255
open(D+'/autoexec.bas','wb').write(h+prog)
random.seed(387)
open(o+'/in.bin','wb').write(random.randbytes(300001))
for n in('rename','delete','keep'): open(o+f'/{n}.txt','w').write(f'file {n} of the T387 board test\r\n'*40)
open(o+'/A long name that stays.txt','w').write('untouched\r\n')
