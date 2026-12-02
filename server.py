#!/usr/bin/env python3
"""ELN server - serves the portal pages and keeps ALL data in the "data" folder next to index.html.
Needs Python 3.8+ (standard library only, nothing to install). Start it with start-server.bat / start-server.sh."""
import base64, datetime, hashlib, hmac, html as html_lib, io, json, os, queue, re, secrets, shutil, socket, ssl, struct, threading, time, traceback, zipfile, zlib
from html.parser import HTMLParser
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import quote, unquote, urlparse

ROOT = os.path.dirname(os.path.abspath(__file__))
DATA = os.environ.get('ELN_DATA_DIR') or os.path.join(ROOT, 'data')  # a mounted disk/volume path when running in the cloud
PORT = int(os.environ.get('PORT', 8443))  # HTTPS port
HTTP_PORT = int(os.environ.get('HTTP_PORT', 8080))  # only redirects to https (0 = off)
HTTPS_ON = os.environ.get('ELN_HTTPS', '1') != '0'  # 0 = plain http behind a cloud host's own HTTPS
TRUST_PROXY = os.environ.get('ELN_TRUST_PROXY') == '1'  # 1 = a cloud host's proxy sits in front
PAGES = {'/': 'index.html', '/index.html': 'index.html', '/student.html': 'student.html', '/teacher.html': 'teacher.html'}
DIRS = {'teachers': os.path.join(DATA, 'accounts', 'teachers'), 'students': os.path.join(DATA, 'accounts', 'students'),
        'experiments': os.path.join(DATA, 'experiments')}
ADMIN_FILE = os.path.join(DATA, 'accounts', 'admin.json')
USER_RE, ID_RE = re.compile(r'^[a-z0-9]{1,40}$'), re.compile(r'^[A-Za-z0-9_-]{1,80}$')
CSP = "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'; img-src 'self' data: blob:; font-src 'self' data:; connect-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"
SUBJECTS, MAX_BODY, SESSION_TTL = ('Chemistry', 'Biology', 'Physics'), 100 * 1024 * 1024, 12 * 3600
LOCK, SESSIONS, FAILS = threading.RLock(), {}, {}
REV = [time.time_ns() // 1000]  # changes whenever any data changes (clients poll it)


# ---------------- storage (one JSON file per record) ----------------
def hash_pw(pw, salt=None):
    salt = salt or secrets.token_hex(16)
    return {'salt': salt, 'hash': hashlib.pbkdf2_hmac('sha256', pw.encode(), bytes.fromhex(salt), 200000).hex()}

def check_pw(pw, rec):
    return bool(rec and rec.get('pw')) and hmac.compare_digest(hash_pw(pw, rec['pw']['salt'])['hash'], rec['pw']['hash'])

def read_json(path):
    try:
        with open(path, encoding='utf-8') as f: return json.load(f)
    except (OSError, ValueError): return None

def write_json(path, obj):
    tmp = path + '.tmp'
    with open(tmp, 'w', encoding='utf-8') as f: json.dump(obj, f, ensure_ascii=False, indent=1)
    os.replace(tmp, path)
    REV[0] += 1

def rec_path(coll, key): return os.path.join(DIRS[coll], key + '.json')

def load_all(coll):
    out = []
    for n in sorted(os.listdir(DIRS[coll])):
        if n.endswith('.json'):
            r = read_json(os.path.join(DIRS[coll], n))
            if r: out.append(r)
    return out

def seed():
    for d in DIRS.values(): os.makedirs(d, exist_ok=True)  # folders are created automatically
    admin_pw = os.environ.get('ELN_ADMIN_PASSWORD')
    if not os.path.exists(ADMIN_FILE):
        write_json(ADMIN_FILE, {'username': 'admin', 'mustChangePassword': not admin_pw, 'pw': hash_pw(admin_pw or '12345')})
    if os.environ.get('ELN_SAMPLE_DATA', '0' if admin_pw else '1') != '0' and not any(os.listdir(d) for d in DIRS.values()):  # first run: starter accounts + one sample report
        write_json(rec_path('teachers', 'mkim'), {'name': 'Mr. Musong Kim', 'username': 'mkim', 'subjects': ['Chemistry'],
                                                  'mustChangePassword': True, 'pw': hash_pw('12345')})
        write_json(rec_path('students', 'jdow'), {'name': 'Jane Dow', 'username': 'jdow', 'mustChangePassword': True, 'pw': hash_pw('12345')})
        write_json(rec_path('experiments', 'exp_1'), {
            'id': 'exp_1', 'studentName': 'Jane Dow', 'studentUsername': 'jdow', 'expNumber': 'CHEM-EXP-2026-101',
            'title': 'Acid-Base Titration Analysis', 'class': 'Chemistry', 'period': 'Period 1', 'submitTo': 'Mr. Musong Kim (mkim)',
            'date': '2026-06-06', 'secExperiment': 'Investigating neutralization stoichiometry using standardized NaOH and unknown HCl.',
            'secProcedure': '1. Pipette 25.0 mL of HCl into Erlenmeyer flask.\n2. Add 2 drops phenolphthalein indicator.\n3. Titrate with 0.1M NaOH until permanent pale pink color is achieved.',
            'secData': 'Trial 1: 24.2 mL NaOH\nTrial 2: 24.0 mL NaOH\nTrial 3: 24.1 mL NaOH',
            'secDiscussion': 'The average volume of NaOH was 24.1 mL. Calculated concentration of HCl is 0.0964 M.',
            'attachments': {'secExperiment': [], 'secProcedure': [], 'secData': [], 'secDiscussion': []},
            'status': 'Submitted', 'grade': '', 'comment': '', 'archivePath': ''})


# ---------------- rules: who may see / change what ----------------
def public(rec): return {k: v for k, v in rec.items() if k != 'pw'}

def sees_exp(u, e):
    if u['role'] == 'admin': return True
    if u['role'] == 'student': return str(e.get('studentUsername', '')).lower() == u['username']
    return u['name'] in str(e.get('submitTo', ''))

class HttpError(Exception):
    def __init__(self, code, msg): self.code, self.msg = code, msg

def put_record(u, coll, key, rec):
    if not isinstance(rec, dict): raise HttpError(400, 'Invalid record.')
    if coll in ('teachers', 'students'):
        if u['role'] != 'admin': raise HttpError(403, 'Only the administrator can change accounts.')
        if not USER_RE.match(key): raise HttpError(400, 'Invalid username.')
        old = read_json(rec_path(coll, key))
        new = {'name': str(rec.get('name', ''))[:100], 'username': key, 'mustChangePassword': bool(rec.get('mustChangePassword'))}
        if coll == 'teachers': new['subjects'] = [s for s in rec.get('subjects', []) if s in SUBJECTS]
        if rec.get('password'): new['pw'] = hash_pw(str(rec['password']))
        elif old and old.get('pw'): new['pw'] = old['pw']
        else: raise HttpError(400, 'A password is required for new accounts.')
    else:
        if not ID_RE.match(key): raise HttpError(400, 'Invalid report id.')
        old = read_json(rec_path('experiments', key))
        if u['role'] == 'student':
            mine = lambda r: str(r.get('studentUsername', '')).lower() == u['username']
            if not mine(rec) or (old and not mine(old)): raise HttpError(403, 'You can only change your own reports.')
            if old and old.get('status') != 'Draft': raise HttpError(403, 'Submitted reports are locked.')
            if rec.get('status') not in ('Draft', 'Submitted'): raise HttpError(403, 'Not allowed.')
            for f in ('grade', 'comment', 'archivePath'): rec[f] = (old or {}).get(f, '')  # students cannot grade
        elif not sees_exp(u, rec) or (old and not sees_exp(u, old)):
            raise HttpError(403, 'This report is not assigned to you.')
        elif u['role'] == 'teacher' and old and old.get('status') == 'Graded':
            raise HttpError(403, 'This report has already been graded and is final. Only the administrator can change it.')
        rec['id'] = key
        rec['archivePath'] = (old or {}).get('archivePath', '')  # set by the server only
        for k in SECTION_KEYS:  # tables / images / formatting are stored as safe HTML
            rec[k] = to_rich(rec.get(k, ''))
            if len(rec[k]) > 14 * 1024 * 1024: raise HttpError(413, 'One section is too large (images are limited to about 14 MB per section).')
        rec['submittedAt'] = (old or {}).get('submittedAt', '')
        if rec.get('status') == 'Submitted' and (not old or old.get('status') == 'Draft'):  # the student is submitting now
            m = re.search(r'\(([a-z0-9]+)\)\s*$', str(rec.get('submitTo', '')))
            t = read_json(rec_path('teachers', m.group(1))) if m else None
            if not t or rec.get('class') not in t.get('subjects', []): raise HttpError(400, 'Please select the teacher for this class before submitting.')
            rec['submittedAt'] = now_stamp()  # the time the report went to the teacher (server clock)
        rec['gradedAt'], rec['gradedBy'] = (old or {}).get('gradedAt', ''), (old or {}).get('gradedBy', '')
        if u['role'] != 'student' and rec.get('status') == 'Graded' and (not old or old.get('status') != 'Graded' or str(old.get('grade', '')) != str(rec.get('grade', '')) or str(old.get('comment', '')) != str(rec.get('comment', ''))):
            rec['gradedAt'], rec['gradedBy'] = now_stamp(), u['name']  # stamped when the teacher submits the grade
        new = rec
    with LOCK: write_json(rec_path(coll, key), new)
    if coll == 'experiments' and new.get('status') in ('Submitted', 'Graded'): PDF_Q.put(key)

def delete_record(u, coll, key):
    if u['role'] != 'admin': raise HttpError(403, 'Only the administrator can delete records.')
    if not ID_RE.match(key): raise HttpError(400, 'Invalid id.')
    with LOCK:
        old = read_json(rec_path(coll, key)) if coll == 'experiments' else None
        try: os.remove(rec_path(coll, key))
        except OSError: pass
        REV[0] += 1
    if old and old.get('archivePath'): remove_pdf(old['archivePath'])


# ---------------- PDF reports (pure Python - no libraries needed) ----------------
PDF_ROOT = os.environ.get('ELN_PDF_DIR') or (os.path.join(DATA, 'PDF-Reports') if os.environ.get('ELN_DATA_DIR') else os.path.join(ROOT, 'PDF-Reports'))
PDF_LOCK, PDF_Q = threading.RLock(), queue.Queue()
SECTIONS = (('secExperiment', '1. Experiment & Background', 'F1'), ('secProcedure', '2. Procedure & Methods', 'F1'),
            ('secData', '3. Data & Observations', 'F3'), ('secDiscussion', '4. Discussion & Conclusion', 'F1'))
HELV = ([278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278] + [556] * 10 + [278, 278, 584, 584, 584, 556, 1015] +
        [667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667, 556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611] +
        [278, 278, 278, 469, 556, 333] + [556, 556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722, 500, 500, 500] +
        [334, 260, 334, 584])
assert len(HELV) == 95

def pdf_text(s):  # text -> bytes in the PDF's Latin-1 style encoding (other characters become '?')
    s = str(s or '').replace('\r\n', '\n').replace('\r', '\n').replace('\t', '    ')
    return s.encode('cp1252', 'replace').decode('cp1252')

def esc(s): return s.encode('cp1252', 'replace').replace(b'\\', b'\\\\').replace(b'(', b'\\(').replace(b')', b'\\)')

def tw(s, font, size):
    if font == 'F3': return 0.6 * size * len(s)
    w = sum(HELV[ord(c) - 32] if 32 <= ord(c) <= 126 else 556 for c in s)
    return w * size / 1000 * (1.08 if font in ('F2', 'F5') else 1)

def wrap(text, font, size, width):
    lines = []
    for para in pdf_text(text).split('\n'):
        if font == 'F3':  # keep spacing exactly (data tables)
            n = max(1, int(width / (0.6 * size)))
            lines += [para[i:i + n] for i in range(0, max(len(para), 1), n)]
            continue
        cur = ''
        for word in para.split(' '):
            while tw(word, font, size) > width:  # very long word: break it
                k = max(1, int(len(word) * width / tw(word, font, size)))
                if cur: lines.append(cur); cur = ''
                lines.append(word[:k]); word = word[k:]
            test = (cur + ' ' + word) if cur else word
            if tw(test, font, size) <= width: cur = test
            else: lines.append(cur); cur = word
        lines.append(cur)
    return lines

def png_unfilter(raw, w, h, bpp):
    stride, out, prev, pos = w * bpp, bytearray(), bytearray(w * bpp), 0
    for _ in range(h):
        ft, row = raw[pos], bytearray(raw[pos + 1:pos + 1 + stride]); pos += 1 + stride
        if ft == 1:
            for i in range(bpp, stride): row[i] = (row[i] + row[i - bpp]) & 255
        elif ft == 2: row = bytearray([(x + y) & 255 for x, y in zip(row, prev)])
        elif ft == 3:
            for i in range(stride): row[i] = (row[i] + (((row[i - bpp] if i >= bpp else 0) + prev[i]) >> 1)) & 255
        elif ft == 4:
            for i in range(stride):
                a, b, c = (row[i - bpp] if i >= bpp else 0), prev[i], (prev[i - bpp] if i >= bpp else 0)
                pa, pb, pc = abs(b - c), abs(a - c), abs(a + b - 2 * c)
                row[i] = (row[i] + (a if pa <= pb and pa <= pc else b if pb <= pc else c)) & 255
        out += row; prev = row
    return out

def load_image(att):  # attachment {name, data:"data:image/..;base64,.."} -> image info, or None if unsupported
    try:
        raw = base64.b64decode(str(att.get('data', '')).split(',', 1)[1])
        if raw[:3] == b'\xff\xd8\xff':
            i = 2
            while i + 9 < len(raw):
                if raw[i] != 0xFF: i += 1; continue
                m = raw[i + 1]
                if m == 0xFF: i += 1; continue
                if m in (0xD8, 0x01) or 0xD0 <= m <= 0xD7: i += 2; continue
                if 0xC0 <= m <= 0xCF and m not in (0xC4, 0xC8, 0xCC):
                    h, w = struct.unpack('>HH', raw[i + 5:i + 9])
                    return {'kind': 'jpeg', 'w': w, 'h': h, 'comps': raw[i + 9], 'data': raw}
                i += 2 + struct.unpack('>H', raw[i + 2:i + 4])[0]
        elif raw[:8] == b'\x89PNG\r\n\x1a\n':
            pos, idat, pal, hdr = 8, b'', b'', None
            while pos + 8 <= len(raw):
                ln, typ = struct.unpack('>I4s', raw[pos:pos + 8]); body = raw[pos + 8:pos + 8 + ln]; pos += 12 + ln
                if typ == b'IHDR': hdr = struct.unpack('>IIBBBBB', body)
                elif typ == b'PLTE': pal = body
                elif typ == b'IDAT': idat += body
                elif typ == b'IEND': break
            w, h, bd, ct, _, _, il = hdr
            if il or w * h > 8000000: return None
            if ct in (0, 2, 3):
                cs = {0: b'/DeviceGray', 2: b'/DeviceRGB', 3: b'[/Indexed /DeviceRGB %d <%s>]' % (len(pal) // 3 - 1, pal.hex().encode())}[ct]
                return {'kind': 'flate', 'w': w, 'h': h, 'cs': cs, 'bpc': bd, 'colors': 3 if ct == 2 else 1, 'data': idat, 'pred': True}
            if ct in (4, 6) and bd == 8:  # has transparency: split colour and alpha
                bpp = 2 if ct == 4 else 4
                pix = png_unfilter(zlib.decompress(idat), w, h, bpp)
                alpha = zlib.compress(bytes(pix[bpp - 1::bpp]))
                if ct == 4: return {'kind': 'flate', 'w': w, 'h': h, 'cs': b'/DeviceGray', 'bpc': 8, 'colors': 1, 'data': zlib.compress(bytes(pix[0::2])), 'pred': False, 'alpha': alpha}
                rgb = bytearray(w * h * 3); rgb[0::3], rgb[1::3], rgb[2::3] = pix[0::4], pix[1::4], pix[2::4]
                return {'kind': 'flate', 'w': w, 'h': h, 'cs': b'/DeviceRGB', 'bpc': 8, 'colors': 3, 'data': zlib.compress(bytes(rgb)), 'pred': False, 'alpha': alpha}
    except Exception: pass
    return None

class Pdf:
    W, H, M = 612, 792, 54
    def __init__(self, footer):
        self.pages, self.imgs, self.footer = [], [], pdf_text(footer)
        self.newpage()
    def newpage(self):
        self.cur, names = [], set(); self.pages.append((self.cur, names)); self.names = names; self.y = self.H - self.M
    def text(self, x, y, s, font='F1', size=10, color='0.12 0.12 0.16'):
        self.cur.append(b'BT /%s %g Tf %s rg %g %g Td (' % (font.encode(), size, color.encode(), x, y) + esc(s) + b') Tj ET\n')
    def need(self, h):
        if self.y - h < self.M + 18: self.newpage()
    def para(self, s, font='F1', size=10, lead=None, indent=0, color='0.12 0.12 0.16'):
        lead = lead or size * 1.4
        for line in wrap(s, font, size, self.W - 2 * self.M - indent):
            self.need(lead); self.y -= lead; self.text(self.M + indent, self.y, line, font, size, color)
    def kv(self, label, value):
        lines = wrap(value, 'F1', 10, self.W - 2 * self.M - 100) or ['']
        for i, line in enumerate(lines):
            self.need(15); self.y -= 15
            if i == 0: self.text(self.M, self.y, label, 'F2', 10, '0.35 0.35 0.45')
            self.text(self.M + 100, self.y, line, 'F1', 10)
    def runs(self, runs, size=10.5, indent=0, prefix=''):  # a paragraph of mixed bold / italic text
        lead, width, toks = size * 1.45, self.W - 2 * self.M - indent, []
        for text, b, i in runs:
            f = 'F5' if b and i else 'F2' if b else 'F4' if i else 'F1'
            toks += [(t, f) for t in re.findall(r'[^ \t\r\n]+|[ \t\r\n]+', pdf_text(text))]
        lines, cur, cw = [], [], 0.0
        def push():
            nonlocal cur, cw
            while cur and cur[-1][0].isspace(): cur.pop()
            lines.append(cur); cur, cw = [], 0.0
        for t, f in toks:
            if t.isspace():
                if cur: cur.append((' ', f)); cw += tw(' ', f, size)
                continue
            w = tw(t, f, size)
            if w > width:
                if cur: push()
                n = max(1, int(len(t) * width / w))
                while t: lines.append([(t[:n], f)]); t = t[n:]
                continue
            if cw + w > width and cur: push()
            cur.append((t, f)); cw += w
        if cur: push()
        for k, line in enumerate(lines):
            self.need(lead); self.y -= lead; x = self.M + indent
            if k == 0 and prefix: self.text(x - 14, self.y, prefix, 'F1', size)
            seg, font = '', None
            for t, f in line + [('', None)]:
                if f != font and seg:
                    self.text(x, self.y, seg, font, size); x += tw(seg, font, size); seg = ''
                seg += t; font = f if t else font
    def html(self, raw, size=10.5):  # formatted text, lists, tables and embedded images
        for kind, a, b in html_blocks(raw):
            if kind == 'p': self.runs(a, size, b[0] + (14 if b[1] else 0), b[1])
            elif kind == 'gap': self.y -= size * 0.8
            elif kind == 'img': self.image(a, '')
            elif kind == 'table': self.table(a)
    def table(self, rows):
        ncols = max((sum(c['span'] for c in r) for r in rows), default=0)
        if not ncols: return
        fs = 9 if ncols <= 8 else 8 if ncols <= 12 else 7
        avail, nat = self.W - 2 * self.M, [28.0] * ncols
        for r in rows:
            ci = 0
            for c in r:
                if c['span'] == 1 and ci < ncols:
                    longest = max((tw(l, 'F2' if c['th'] else 'F1', fs) for l in pdf_text(c['text']).split('\n')), default=0) + 9
                    nat[ci] = max(nat[ci], min(longest, 250))
                ci += c['span']
        if sum(nat) > avail: nat = [w * avail / sum(nat) for w in nat]
        self.y -= 4
        for r in rows:
            cells, ci, hmax = [], 0, fs * 1.3 + 7
            for c in r:
                w = sum(nat[ci:ci + c['span']]); font = 'F2' if c['th'] else 'F1'
                lines = wrap(c['text'], font, fs, max(w - 8, 8))[:40]
                cells.append((ci, w, font, lines, c)); hmax = max(hmax, len(lines) * fs * 1.3 + 7); ci += c['span']
            self.need(hmax); top = self.y
            for ci, w, font, lines, c in cells:
                x = self.M + sum(nat[:ci])
                if c['th']: self.cur.append(b'0.93 0.94 0.97 rg %g %g %g %g re f\n' % (x, top - hmax, w, hmax))
                self.cur.append(b'0.72 0.75 0.82 RG 0.5 w %g %g %g %g re S\n' % (x, top - hmax, w, hmax))
                for li, line in enumerate(lines): self.text(x + 4, top - 4 - fs * 1.05 - li * fs * 1.3, line, font, fs)
            self.y = top - hmax
        self.y -= 8
    def rule(self):
        self.need(14); self.cur.append(b'0.82 0.82 0.88 rg %g %g %g 0.8 re f\n' % (self.M, self.y - 6, self.W - 2 * self.M)); self.y -= 14
    def image(self, im, caption=''):
        sc = min((self.W - 2 * self.M) / im['w'], 280.0 / im['h'], 3.0)
        dw, dh = im['w'] * sc, im['h'] * sc
        self.need(dh + 22); self.y -= dh
        name = 'Im%d' % len(self.imgs); self.imgs.append(im); self.names.add(name)
        self.cur.append(b'q %g 0 0 %g %g %g cm /%s Do Q\n' % (dw, dh, self.M, self.y, name.encode()))
        if caption: self.y -= 12; self.text(self.M, self.y, caption[:90], 'F1', 8, '0.5 0.5 0.55')
        self.y -= 8
    def build(self):
        objs = [None, None]
        def add(b): objs.append(b); return len(objs)
        fonts = [add(b'<< /Type /Font /Subtype /Type1 /BaseFont /%s /Encoding /WinAnsiEncoding >>' % n) for n in (b'Helvetica', b'Helvetica-Bold', b'Courier', b'Helvetica-Oblique', b'Helvetica-BoldOblique')]
        img_ids = []
        for im in self.imgs:
            if im['kind'] == 'jpeg':
                cs = {1: b'/DeviceGray', 3: b'/DeviceRGB', 4: b'/DeviceCMYK'}.get(im['comps'], b'/DeviceRGB')
                extra = b' /Decode [1 0 1 0 1 0 1 0]' if im['comps'] == 4 else b''
                img_ids.append(add(b'<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace %s /BitsPerComponent 8 /Filter /DCTDecode%s /Length %d >>\nstream\n' % (im['w'], im['h'], cs, extra, len(im['data'])) + im['data'] + b'\nendstream'))
                continue
            sm = b''
            if im.get('alpha'):
                a = add(b'<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace /DeviceGray /BitsPerComponent 8 /Filter /FlateDecode /Length %d >>\nstream\n' % (im['w'], im['h'], len(im['alpha'])) + im['alpha'] + b'\nendstream')
                sm = b' /SMask %d 0 R' % a
            parms = b' /DecodeParms << /Predictor 15 /Colors %d /BitsPerComponent %d /Columns %d >>' % (im['colors'], im['bpc'], im['w']) if im['pred'] else b''
            img_ids.append(add(b'<< /Type /XObject /Subtype /Image /Width %d /Height %d /ColorSpace %s /BitsPerComponent %d /Filter /FlateDecode%s%s /Length %d >>\nstream\n' % (im['w'], im['h'], im['cs'], im['bpc'], parms, sm, len(im['data'])) + im['data'] + b'\nendstream'))
        kids, total = [], len(self.pages)
        for n, (ops, names) in enumerate(self.pages, 1):
            foot = pdf_text(self.footer)
            while tw(foot, 'F1', 8) > self.W - 2 * self.M - 70: foot = foot[:-2]
            tail = b'BT /F1 8 Tf 0.5 0.5 0.55 rg %g 30 Td (' % self.M + esc(foot) + b') Tj ET\nBT /F1 8 Tf 0.5 0.5 0.55 rg %g 30 Td (Page %d of %d) Tj ET\n' % (self.W - self.M - 52, n, total)
            comp = zlib.compress(b''.join(ops) + tail)
            cid = add(b'<< /Length %d /Filter /FlateDecode >>\nstream\n' % len(comp) + comp + b'\nendstream')
            xo = b' '.join(b'/%s %d 0 R' % (nm.encode(), img_ids[int(nm[2:])]) for nm in sorted(names))
            kids.append(add(b'<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] /Contents %d 0 R /Resources << /Font << /F1 %d 0 R /F2 %d 0 R /F3 %d 0 R /F4 %d 0 R /F5 %d 0 R >> /XObject << %s >> >> >>' % (cid, fonts[0], fonts[1], fonts[2], fonts[3], fonts[4], xo)))
        objs[0] = b'<< /Type /Catalog /Pages 2 0 R >>'
        objs[1] = b'<< /Type /Pages /Kids [%s] /Count %d >>' % (b' '.join(b'%d 0 R' % k for k in kids), len(kids))
        out, offs = bytearray(b'%PDF-1.5\n%\xe2\xe3\xcf\xd3\n'), []
        for i, o in enumerate(objs, 1):
            offs.append(len(out)); out += b'%d 0 obj\n' % i + o + b'\nendobj\n'
        xref = len(out)
        out += b'xref\n0 %d\n0000000000 65535 f \n' % (len(objs) + 1) + b''.join(b'%010d 00000 n \n' % o for o in offs)
        out += b'trailer\n<< /Size %d /Root 1 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (len(objs) + 1, xref)
        return bytes(out)

def clean(s, n=80):
    s = re.sub(r'[\\/:*?"<>|\x00-\x1f]', '_', str(s or '')).strip(' .')
    return s[:n].rstrip(' .') or 'Unknown'

def teacher_name(e): return re.sub(r'\s*\([^)]*\)\s*$', '', str(e.get('submitTo', ''))).strip()

def pdf_parts(e):  # Teacher / Period / Student / file.pdf
    return [clean(teacher_name(e)), clean(e.get('period')), clean(e.get('studentName')),
            clean('%s_%s' % (e.get('expNumber') or e.get('id'), e.get('title') or 'Untitled'), 120) + '.pdf']

def build_report_pdf(e):
    p = Pdf('%s  |  %s  |  %s' % (e.get('studentName', ''), e.get('expNumber', ''), e.get('title', '')))
    p.para('ELECTRONIC LAB NOTEBOOK', 'F2', 9, color='0.4 0.35 0.75')
    p.para(e.get('title') or 'Untitled Lab', 'F2', 19, 26); p.y -= 4
    status = e.get('status', '') + (' - Grade: %s' % e['grade'] if e.get('status') == 'Graded' and str(e.get('grade', '')).strip() else '')
    for k, v in (('Student', e.get('studentName')), ('Class', '%s (%s)' % (e.get('class', ''), e.get('period', ''))), ('Teacher', teacher_name(e)),
                 ('Experiment No.', e.get('expNumber')), ('Date', e.get('date')), ('Status', status),
                 *((('Submitted on', e['submittedAt']),) if e.get('submittedAt') else ()),
                 *((('Graded on', '%s by %s' % (e['gradedAt'], e.get('gradedBy') or 'teacher')),) if e.get('gradedAt') else ())):
        p.kv(k + ':', pdf_text(v))
    p.rule()
    atts = e.get('attachments') or {}
    for key, title, font in SECTIONS:
        p.need(40); p.y -= 8
        p.para(title, 'F2', 11.5, 16, color='0.25 0.22 0.6')
        raw = str(e.get(key) or '')
        if HAS_TAG.search(raw): p.html(raw)
        else: p.para(raw or 'N/A', font, 9.5 if font == 'F3' else 10.5, 13.5 if font == 'F3' else 14.5)
        for att in atts.get(key) or []:
            im = load_image(att)
            if im: p.image(im, 'Attachment: %s' % pdf_text(att.get('name', '')))
            else: p.para('[Attachment: %s]' % pdf_text(att.get('name', 'file')), 'F1', 9, color='0.5 0.5 0.55')
        p.y -= 4
    if str(e.get('grade', '')).strip() or str(e.get('comment', '')).strip():
        p.rule(); p.para('TEACHER EVALUATION', 'F2', 11.5, 16, color='0.25 0.22 0.6')
        p.para('Grade: %s' % (e.get('grade') or '-'), 'F2', 11)
        if e.get('gradedAt'): p.para('Graded on: %s  (by %s)' % (e['gradedAt'], e.get('gradedBy') or 'teacher'), 'F1', 10, color='0.35 0.35 0.45')
        p.para('Feedback: %s' % (e.get('comment') or 'None'), 'F1', 10.5, 14.5)
    return p.build()

def remove_pdf(rel):
    try:
        path = os.path.abspath(os.path.join(PDF_ROOT, *str(rel).split('/')[1:]))
        if os.path.commonpath([path, PDF_ROOT]) != PDF_ROOT or path == PDF_ROOT: return
        if os.path.isfile(path): os.remove(path)
        d = os.path.dirname(path)
        while d != PDF_ROOT and os.path.isdir(d) and not os.listdir(d): os.rmdir(d); d = os.path.dirname(d)
    except OSError: pass

def save_pdf(e):  # writes PDF-Reports/<teacher>/<period>/<student>/<file>.pdf (folders are created automatically)
    with PDF_LOCK:
        parts = pdf_parts(e); path = os.path.join(PDF_ROOT, *parts); rel = 'PDF-Reports/' + '/'.join(parts)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        data = build_report_pdf(e)
        with open(path + '.tmp', 'wb') as f: f.write(data)
        os.replace(path + '.tmp', path)
        if e.get('archivePath') != rel:
            if e.get('archivePath'): remove_pdf(e['archivePath'])
            with LOCK:
                cur = read_json(rec_path('experiments', e['id']))
                if cur: cur['archivePath'] = rel; write_json(rec_path('experiments', e['id']), cur)
            os.utime(path, None)
        return path

def pdf_bytes(e):  # (bytes, file name) of one report's PDF
    if e.get('status') in ('Submitted', 'Graded'):
        with PDF_LOCK:
            path = os.path.join(PDF_ROOT, *pdf_parts(e)); jp = rec_path('experiments', e['id'])
            if not os.path.exists(path) or os.path.getmtime(path) < os.path.getmtime(jp): path = save_pdf(read_json(jp) or e)
            with open(path, 'rb') as f: return f.read(), os.path.basename(path)
    return build_report_pdf(e), pdf_parts(e)[3]

def pdf_zip(exps):  # ZIP laid out as Teacher/Period/Student/file.pdf
    buf, used = io.BytesIO(), set()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_STORED) as z:
        for e in exps:
            data, _ = pdf_bytes(e); name = '/'.join(pdf_parts(e))
            while name in used: name = name[:-4] + '_2.pdf'
            used.add(name); z.writestr(name, data)
    return buf.getvalue()

def pdf_worker():
    while True:
        eid = PDF_Q.get()
        try:
            e = read_json(rec_path('experiments', eid))
            if e and e.get('status') in ('Submitted', 'Graded'): save_pdf(e)
        except Exception: traceback.print_exc()

def ascii_name(n): return n.encode('ascii', 'replace').decode().replace('"', '')


# ---------------- HTTPS: the server makes its own certificate (no extra tools needed) ----------------
TLS_DIR = os.path.join(DATA, 'tls')
CERT_PATH = ['']  # certificate file in use (offered for download so other computers can trust it)
_SMALL = [p for p in range(3, 1000) if all(p % q for q in range(2, int(p ** 0.5) + 1))]

def _is_prime(n, rounds=30):
    if n < 2: return False
    for p in _SMALL:
        if n % p == 0: return n == p
    d, r = n - 1, 0
    while d % 2 == 0: d //= 2; r += 1
    for _ in range(rounds):
        x = pow(secrets.randbelow(n - 3) + 2, d, n)
        if x in (1, n - 1): continue
        for _ in range(r - 1):
            x = x * x % n
            if x == n - 1: break
        else: return False
    return True

def _prime(bits):
    while True:
        c = secrets.randbits(bits) | (1 << (bits - 1)) | (1 << (bits - 2)) | 1
        if _is_prime(c): return c

def _der(tag, body):
    n = len(body)
    if n < 128: ln = bytes([n])
    else: b = n.to_bytes((n.bit_length() + 7) // 8, 'big'); ln = bytes([0x80 | len(b)]) + b
    return bytes([tag]) + ln + body

def _int(n): return _der(0x02, n.to_bytes((n.bit_length() + 8) // 8, 'big'))

def _oid(s):
    a = [int(x) for x in s.split('.')]; out = bytes([40 * a[0] + a[1]])
    for v in a[2:]:
        chunk = [v & 0x7F]; v >>= 7
        while v: chunk.append(0x80 | (v & 0x7F)); v >>= 7
        out += bytes(reversed(chunk))
    return _der(0x06, out)

def _rsa_keypair():
    while True:
        p, q, e = _prime(1024), _prime(1024), 65537
        phi = (p - 1) * (q - 1)
        if p != q and phi % e: return p * q, e, pow(e, -1, phi), p, q

def _pem(label, der):
    b = base64.b64encode(der).decode()
    return '-----BEGIN %s-----\n%s\n-----END %s-----\n' % (label, '\n'.join(b[i:i + 64] for i in range(0, len(b), 64)), label)

def _key_pem(n, e, d, p, q):
    return _pem('RSA PRIVATE KEY', _der(0x30, b''.join(_int(x) for x in (0, n, e, d, p, q, d % (p - 1), d % (q - 1), pow(q, -1, p)))))

def _read_key(pem):  # (n, e, d) from a PKCS#1 private key PEM
    der = base64.b64decode(''.join(l for l in pem.splitlines() if not l.startswith('-----')))
    pos = 2 + ((der[1] & 0x7F) if der[1] & 0x80 else 0); out = []
    while pos < len(der):
        pos += 1; ln = der[pos]; pos += 1
        if ln & 0x80: k = ln & 0x7F; ln = int.from_bytes(der[pos:pos + k], 'big'); pos += k
        out.append(int.from_bytes(der[pos:pos + ln], 'big')); pos += ln
    return out[1], out[2], out[3]

CA_CN = 'ELN Local Certificate Authority'
_name = lambda cn: _der(0x30, _der(0x31, _der(0x30, _oid('2.5.4.3') + _der(0x0C, cn.encode()))))
_ext = lambda oid, val, crit=False: _der(0x30, _oid(oid) + (_der(0x01, b'\xff') if crit else b'') + _der(0x04, val))
_keyid = lambda n, e: hashlib.sha1(_der(0x30, _int(n) + _int(e))).digest()

def _issue(subject, issuer, pub, signer, exts, days):  # signed certificate (PEM): RSA-2048, SHA-256
    n, e = pub
    sigalg = _der(0x30, _oid('1.2.840.113549.1.1.11') + _der(0x05, b''))
    spki = _der(0x30, _der(0x30, _oid('1.2.840.113549.1.1.1') + _der(0x05, b'')) + _der(0x03, b'\x00' + _der(0x30, _int(n) + _int(e))))
    now = datetime.datetime.now(datetime.timezone.utc) - datetime.timedelta(days=1)
    t = lambda dt: _der(0x17, dt.strftime('%y%m%d%H%M%SZ').encode())
    validity = _der(0x30, t(now) + t(now + datetime.timedelta(days=days)))
    tbs = _der(0x30, _der(0xA0, _int(2)) + _int(secrets.randbits(63) | 1 << 62) + sigalg + issuer + validity + subject + spki + _der(0xA3, _der(0x30, b''.join(exts))))
    digest = bytes.fromhex('3031300d060960864801650304020105000420') + hashlib.sha256(tbs).digest()
    em = b'\x00\x01' + b'\xff' * (256 - len(digest) - 3) + b'\x00' + digest
    sig = pow(int.from_bytes(em, 'big'), signer[1], signer[0]).to_bytes(256, 'big')
    return _pem('CERTIFICATE', _der(0x30, tbs + sigalg + _der(0x03, b'\x00' + sig)))

def make_ca():  # this server's own little certificate authority (people install ITS certificate once)
    n, e, d, p, q = _rsa_keypair(); name = _name(CA_CN)
    exts = [_ext('2.5.29.19', _der(0x30, _der(0x01, b'\xff') + _int(0)), True), _ext('2.5.29.15', _der(0x03, b'\x01\x06'), True), _ext('2.5.29.14', _der(0x04, _keyid(n, e)))]
    return _key_pem(n, e, d, p, q), _issue(name, name, (n, e), (n, d), exts, 3650)

def make_leaf(ca_key_pem, names, ips, days=825):  # the server certificate, signed by the CA
    cn, ce, cd = _read_key(ca_key_pem); n, e, d, p, q = _rsa_keypair()
    san = b''.join(_der(0x82, nm.encode('ascii')) for nm in names) + b''.join(_der(0x87, bytes(int(x) for x in ip.split('.'))) for ip in ips)
    exts = [_ext('2.5.29.19', _der(0x30, b''), True), _ext('2.5.29.15', _der(0x03, b'\x05\xa0'), True), _ext('2.5.29.37', _der(0x30, _oid('1.3.6.1.5.5.7.3.1'))),
            _ext('2.5.29.17', _der(0x30, san)), _ext('2.5.29.14', _der(0x04, _keyid(n, e))), _ext('2.5.29.35', _der(0x30, _der(0x80, _keyid(cn, ce))))]
    return _key_pem(n, e, d, p, q), _issue(_name('ELN Server'), _name(CA_CN), (n, e), (cn, cd), exts, days)

def ensure_certificate():  # -> (certificate chain file, private key file, CA certificate file to hand out)
    os.makedirs(TLS_DIR, exist_ok=True)
    f = lambda x: os.path.join(TLS_DIR, x)
    ca_key, ca_crt, crt, key, meta = f('ca.key'), f('ca.crt'), f('server.crt'), f('server.key'), f('names.json')
    extra = [x.strip().lower() for x in os.environ.get('ELN_NAMES', '').split(',') if x.strip()]
    names = sorted({n for n in ['localhost', socket.gethostname().lower()] + extra if n.isascii() and n})
    ips = sorted({'127.0.0.1'} | set(lan_ips()))
    have = read_json(meta) or {}
    def save(path, text, secret=False):
        with open(path, 'w') as fh: fh.write(text)
        if secret:
            try: os.chmod(path, 0o600)
            except OSError: pass
    if not (os.path.exists(ca_key) and os.path.exists(ca_crt)):
        print('Creating the security certificate authority for this server (a few seconds)...')
        k, c = make_ca(); save(ca_key, k, True); save(ca_crt, c); have = {}
    if not (os.path.exists(crt) and os.path.exists(key) and set(names) <= set(have.get('names', [])) and set(ips) <= set(have.get('ips', [])) and time.time() < have.get('renew', 0)):
        print('Creating the server certificate for this computer (a few seconds)...')
        k, c = make_leaf(open(ca_key).read(), names, ips)
        save(key, k, True); save(crt, c + open(ca_crt).read()); write_json(meta, {'names': names, 'ips': ips, 'renew': time.time() + 700 * 86400})
    return crt, key, ca_crt


def now_stamp():  # server clock, e.g. "2026-11-09 14:32:05 UTC-08:00"
    dt = datetime.datetime.now().astimezone(); off = dt.utcoffset() or datetime.timedelta(0)
    m = int(off.total_seconds() // 60)
    return dt.strftime('%Y-%m-%d %H:%M:%S') + ' UTC%s%02d:%02d' % ('-' if m < 0 else '+', abs(m) // 60, abs(m) % 60)


# ---------------- Excel (.xlsx) / CSV import for teachers and students ----------------
PREFIXES = {'mr': 'Mr.', 'mrs': 'Mrs.', 'ms': 'Ms.', 'miss': 'Miss', 'mx': 'Mx.', 'dr': 'Dr.', 'prof': 'Prof.', 'professor': 'Prof.'}
HEADERS = {'prefix': {'prefix', 'title', 'salutation'},
           'name': {'name', 'full name', 'fullname', 'teacher', 'teacher name', 'student', 'student name'},
           'first': {'first name', 'firstname', 'first', 'given name'}, 'last': {'last name', 'lastname', 'last', 'surname', 'family name'},
           'dept': {'department', 'departments', 'dept', 'subject', 'subjects', 'class', 'classes', 'course'}}
BAD_FILE = 'That file could not be read. Please use an Excel .xlsx (or .csv) file whose first row has the column names.'

def _col(ref):
    n = 0
    for ch in re.match(r'[A-Za-z]*', ref).group(0).upper(): n = n * 26 + ord(ch) - 64
    return n - 1

def parse_xlsx(data):
    import xml.etree.ElementTree as ET
    z = zipfile.ZipFile(io.BytesIO(data))
    if sum(i.file_size for i in z.infolist()) > 40 * 1024 * 1024: raise HttpError(400, 'That file is too large.')
    def xml(name):
        raw = z.read(name)
        if b'<!DOCTYPE' in raw or b'<!ENTITY' in raw: raise HttpError(400, BAD_FILE)
        return ET.fromstring(raw)
    loc = lambda el: el.tag.rsplit('}', 1)[-1]
    shared = []
    if 'xl/sharedStrings.xml' in z.namelist():
        for si in xml('xl/sharedStrings.xml'):
            shared.append(''.join((c.text or '') if loc(c) == 't' else ''.join((t.text or '') for t in c if loc(t) == 't') for c in si if loc(c) in ('t', 'r')))
    sheet = 'xl/worksheets/sheet1.xml'
    try:
        first = [x for x in xml('xl/workbook.xml').iter() if loc(x) == 'sheet'][0]
        rid = [v for k, v in first.attrib.items() if k.endswith('}id')][0]
        for rel in xml('xl/_rels/workbook.xml.rels'):
            if rel.get('Id') == rid:
                t = rel.get('Target', ''); sheet = t[1:] if t.startswith('/') else 'xl/' + t
    except Exception: pass
    if sheet not in z.namelist(): raise HttpError(400, BAD_FILE)
    rows = {}  # Excel row number -> cells (so messages quote the same row numbers Excel shows)
    for row in xml(sheet).iter():
        if loc(row) != 'row': continue
        cells, nxt = {}, 0
        for c in row:
            if loc(c) != 'c': continue
            idx = _col(c.get('r', '')) if c.get('r') else nxt; nxt = idx + 1
            v = next((x for x in c if loc(x) == 'v'), None); t = c.get('t')
            if t == 's': val = shared[int(v.text)] if v is not None and v.text and int(v.text) < len(shared) else ''
            elif t == 'inlineStr': val = ''.join((x.text or '') for x in c.iter() if loc(x) == 't')
            else: val = (v.text or '') if v is not None else ''
            cells[idx] = val.strip()
        if cells: rows[int(row.get('r') or len(rows) + 1)] = [cells.get(i, '') for i in range(max(cells) + 1)]
        if len(rows) > 5000: break
    if rows and max(rows) > 20000: raise HttpError(400, 'That sheet has too many rows.')
    return [rows.get(i, []) for i in range(1, (max(rows) if rows else 0) + 1)]

def parse_csv(data):
    import csv
    try: text = data.decode('utf-8-sig')
    except UnicodeDecodeError: text = data.decode('cp1252', 'replace')
    first = text.split('\n', 1)[0]
    delim = max(',;\t', key=first.count)
    return [[c.strip() for c in r] for r in csv.reader(io.StringIO(text), delimiter=delim)][:5000]

def import_rows(kind, data):
    try: table = parse_xlsx(data) if data[:2] == b'PK' else parse_csv(data)
    except HttpError: raise
    except Exception: raise HttpError(400, BAD_FILE)
    norm = lambda s: re.sub(r'\s+', ' ', re.sub(r'[^a-z ]', ' ', s.lower())).strip()
    cols, hi = {}, -1
    for i, row in enumerate(table[:15]):
        cols = {}
        for j, cell in enumerate(row):
            for key, names in HEADERS.items():
                if norm(cell) in names and key not in cols: cols[key] = j
        if 'name' in cols or ('first' in cols and 'last' in cols): hi = i; break
    if hi < 0:
        raise HttpError(400, 'Could not find the column names in the first rows. Expected: ' + ('Prefix, Name, Department' if kind == 'teachers' else 'Name') + ' (download the template for an example).')
    if kind == 'teachers' and 'dept' not in cols: raise HttpError(400, 'The teacher list needs a Department column (Chemistry, Biology or Physics).')
    rows, skipped = [], []
    for ln, row in enumerate(table[hi + 1:], hi + 2):
        if not any(c.strip() for c in row): continue
        get = lambda k: row[cols[k]].strip() if k in cols and cols[k] < len(row) else ''
        name = ' '.join((get('name') or (get('first') + ' ' + get('last'))).split())
        if not name: skipped.append({'line': ln, 'reason': 'No name'}); continue
        if kind == 'students': rows.append({'name': name[:100]}); continue
        prefix = PREFIXES.get(get('prefix').lower().rstrip('.'), get('prefix')[:12])
        if prefix and name.split()[0].lower().rstrip('.') not in PREFIXES: name = prefix + ' ' + name
        depts, unknown = [], []
        for tok in re.split(r'[,;/&|]+|\band\b', get('dept'), flags=re.I):
            tok = tok.strip()
            if not tok: continue
            m = next((s for s in SUBJECTS if len(tok) >= 3 and s.lower().startswith(tok.lower()[:4])), None)
            if m: depts.append(m) if m not in depts else None
            else: unknown.append(tok)
        if not depts:
            skipped.append({'line': ln, 'reason': 'No valid department (Chemistry, Biology or Physics)' + (" - found '%s'" % ', '.join(unknown) if unknown else '')}); continue
        rows.append({'name': name[:100], 'subjects': depts, 'warning': ('Ignored unknown department: ' + ', '.join(unknown)) if unknown else ''})
    return {'rows': rows, 'skipped': skipped}

def make_template(kind):  # an empty .xlsx with the right column names
    from xml.sax.saxutils import escape
    header = ['Prefix', 'Name', 'Department'] if kind == 'teachers' else ['Name']
    cells = ''.join('<c r="%s1" t="inlineStr"><is><t>%s</t></is></c>' % (chr(65 + i), escape(h)) for i, h in enumerate(header))
    X, ns = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>', 'http://schemas.openxmlformats.org/'
    parts = {
        '[Content_Types].xml': X + '<Types xmlns="%spackage/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/worksheets/sheet1.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/></Types>' % ns,
        '_rels/.rels': X + '<Relationships xmlns="%spackage/2006/relationships"><Relationship Id="rId1" Type="%sofficeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>' % (ns, ns),
        'xl/workbook.xml': X + '<workbook xmlns="%sspreadsheetml/2006/main" xmlns:r="%sofficeDocument/2006/relationships"><sheets><sheet name="Sheet1" sheetId="1" r:id="rId1"/></sheets></workbook>' % (ns, ns),
        'xl/_rels/workbook.xml.rels': X + '<Relationships xmlns="%spackage/2006/relationships"><Relationship Id="rId1" Type="%sofficeDocument/2006/relationships/worksheet" Target="worksheets/sheet1.xml"/></Relationships>' % (ns, ns),
        'xl/worksheets/sheet1.xml': X + '<worksheet xmlns="%sspreadsheetml/2006/main"><cols><col min="1" max="%d" width="26" customWidth="1"/></cols><sheetData><row r="1">%s</row></sheetData></worksheet>' % (ns, len(header), cells)}
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        for name, body in parts.items(): z.writestr(name, body)
    return buf.getvalue()


# ---------------- rich report content: formatted text, Excel tables, images ----------------
SECTION_KEYS = ('secExperiment', 'secProcedure', 'secData', 'secDiscussion')
RICH_TAGS = {'p', 'div', 'br', 'span', 'b', 'strong', 'i', 'em', 'u', 'sub', 'sup', 'ul', 'ol', 'li', 'table', 'thead', 'tbody', 'tfoot', 'tr', 'td', 'th',
             'caption', 'colgroup', 'col', 'img', 'h1', 'h2', 'h3', 'h4', 'pre', 'code', 'blockquote', 'hr'}
RICH_VOID = {'br', 'img', 'col', 'hr'}
RICH_DROP = {'script', 'style', 'head', 'title', 'object', 'embed', 'iframe', 'svg', 'math', 'form', 'button', 'textarea', 'select', 'noscript', 'template', 'xml'}
RICH_IGNORE = {'meta', 'link', 'input', 'base'}
RICH_CSS = {'text-align', 'font-weight', 'font-style', 'text-decoration', 'color', 'background-color', 'vertical-align'}
IMG_RE = re.compile(r'^data:image/(?:png|jpe?g|gif|webp);base64,[A-Za-z0-9+/=]+$')
CSS_VAL = re.compile(r'^[#a-zA-Z0-9 .,%()\-]{1,60}$')
HAS_TAG = re.compile(r'<[a-zA-Z/!]')

def clean_style(s):
    out = []
    for decl in str(s or '').split(';'):
        if ':' not in decl: continue
        k, v = decl.split(':', 1); k, v = k.strip().lower(), v.strip()
        if k in RICH_CSS and CSS_VAL.match(v) and 'url' not in v.lower() and 'expression' not in v.lower(): out.append('%s:%s' % (k, v))
    return ';'.join(out)

class _San(HTMLParser):  # keeps only a safe set of tags/attributes (the server is the authority - browsers are never trusted)
    def __init__(self):
        super().__init__(convert_charrefs=True); self.out, self.stack, self.skip_tag, self.skip_depth = [], [], None, 0
    def handle_starttag(self, tag, attrs):
        if self.skip_tag:
            if tag == self.skip_tag: self.skip_depth += 1
            return
        if tag in RICH_DROP: self.skip_tag, self.skip_depth = tag, 1; return
        if tag in RICH_IGNORE or tag not in RICH_TAGS: return  # unknown tags (font, o:p ...): drop the tag, keep the text
        a = dict(attrs)
        if tag == 'img':
            src = (a.get('src') or '').strip()
            if IMG_RE.match(src): self.out.append('<img src="%s">' % src)
            return
        if tag not in RICH_VOID and len(self.stack) >= 60: return
        attr = ''
        st = clean_style(a.get('style'))
        if st: attr += ' style="%s"' % st
        if tag in ('td', 'th'):
            for k in ('colspan', 'rowspan'):
                v = (a.get(k) or '').strip()
                if v.isdigit() and 1 <= int(v) <= 50: attr += ' %s="%d"' % (k, int(v))
        self.out.append('<%s%s>' % (tag, attr))
        if tag not in RICH_VOID: self.stack.append(tag)
    def handle_startendtag(self, tag, attrs):
        self.handle_starttag(tag, attrs)
        if tag in RICH_TAGS and tag not in RICH_VOID: self.handle_endtag(tag)
    def handle_endtag(self, tag):
        if self.skip_tag:
            if tag == self.skip_tag:
                self.skip_depth -= 1
                if not self.skip_depth: self.skip_tag = None
            return
        if tag in RICH_TAGS and tag not in RICH_VOID and tag in self.stack:
            while self.stack:
                t = self.stack.pop(); self.out.append('</%s>' % t)
                if t == tag: break
    def handle_data(self, data):
        if not self.skip_tag: self.out.append(html_lib.escape(data, quote=False).replace('\xa0', '&nbsp;'))
    def result(self):
        while self.stack: self.out.append('</%s>' % self.stack.pop())
        return ''.join(self.out)

def sanitize_html(s):
    p = _San()
    try: p.feed(s); p.close()
    except Exception: return html_lib.escape(s, quote=False)
    return p.result()

def to_rich(s):  # report text as safe HTML. Old plain-text reports are converted (and always contain a tag, so they are never converted twice)
    s = str(s or '')
    if not s.strip(): return ''
    if HAS_TAG.search(s): return sanitize_html(s)
    s = html_lib.escape(s.replace('\r\n', '\n').replace('\r', '\n'), quote=False)
    s = re.sub(r' {2,}', lambda m: '&nbsp;' * len(m.group()), s)
    return '<div>' + s.replace('\n', '<br>') + '</div>'

class _Blocks(HTMLParser):  # sanitized HTML -> paragraphs / images / tables for the PDF
    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.blocks, self.runs, self.b, self.i, self.pre = [], [], 0, 0, 0
        self.lists, self.indent, self.prefix, self.stack = [], 0, '', []
        self.table, self.row, self.cell, self.nest = None, None, None, 0
    def flush(self):
        if any(t.strip(' \u00a0\t\r\n') for t, _, _ in self.runs):
            runs = [list(r) for r in self.runs]; runs[0][0] = runs[0][0].lstrip(); runs[-1][0] = runs[-1][0].rstrip()
            self.blocks.append(('p', [tuple(r) for r in runs], (self.indent, self.prefix)))
            self.prefix = ''
        self.runs = []
    def cell_nl(self):
        if self.cell is not None and self.cell['text'] and not self.cell['text'].endswith('\n'): self.cell['text'] += '\n'
    def handle_starttag(self, tag, attrs):
        a = dict(attrs); style = (a.get('style') or '').lower(); badd = iadd = 0
        if tag in ('b', 'strong') or re.search(r'font-weight:\s*(bold|[6-9]00)', style): badd = 1
        if tag in ('i', 'em') or 'font-style:italic' in style.replace(' ', ''): iadd = 1
        if tag == 'table':
            if self.table is None: self.flush(); self.table = []
            else: self.nest += 1
        elif tag == 'tr' and self.table is not None and not self.nest: self.row = []
        elif tag in ('td', 'th') and self.row is not None and not self.nest:
            sp = (a.get('colspan') or '1'); self.cell = {'text': '', 'th': tag == 'th' or bool(badd), 'span': int(sp) if sp.isdigit() and 1 <= int(sp) <= 20 else 1}
        elif self.cell is not None:
            if tag in ('br', 'p', 'div', 'li', 'tr'): self.cell_nl()
        elif tag in ('p', 'div', 'h1', 'h2', 'h3', 'h4', 'blockquote', 'hr', 'caption'):
            self.flush()
            if tag.startswith('h') and len(tag) == 2: badd = 1
            if tag == 'hr': self.blocks.append(('gap', None, None))
        elif tag == 'pre': self.flush(); self.pre += 1
        elif tag == 'br':
            if self.runs: self.flush()
            else: self.blocks.append(('gap', None, None))
        elif tag in ('ul', 'ol'): self.flush(); self.lists.append([tag, 0]); self.indent += 18
        elif tag == 'li':
            self.flush()
            if self.lists: self.lists[-1][1] += 1; self.prefix = '\u2022' if self.lists[-1][0] == 'ul' else '%d.' % self.lists[-1][1]
        elif tag == 'img':
            self.flush(); im = load_image({'data': a.get('src', '')})
            if im: self.blocks.append(('img', im, None))
        if tag not in RICH_VOID: self.stack.append((tag, badd, iadd)); self.b += badd; self.i += iadd
    def handle_endtag(self, tag):
        for k in range(len(self.stack) - 1, -1, -1):
            if self.stack[k][0] == tag:
                for t, ba, ia in self.stack[k:]: self.b -= ba; self.i -= ia
                del self.stack[k:]; break
        else: return
        if tag in ('td', 'th') and self.cell is not None and not self.nest:
            self.cell['text'] = self.cell['text'].strip(); self.row.append(self.cell); self.cell = None
        elif tag == 'tr' and self.row is not None and not self.nest:
            if self.row: self.table.append(self.row)
            self.row = None
        elif tag == 'table':
            if self.nest: self.nest -= 1
            elif self.table is not None:
                if self.table: self.blocks.append(('table', self.table, None))
                self.table = None
        elif self.cell is not None:
            if tag in ('p', 'div', 'li'): self.cell_nl()
        elif tag in ('p', 'div', 'h1', 'h2', 'h3', 'h4', 'blockquote', 'li', 'caption'): self.flush()
        elif tag == 'pre': self.flush(); self.pre = max(0, self.pre - 1)
        elif tag in ('ul', 'ol'):
            self.flush()
            if self.lists: self.lists.pop(); self.indent = max(0, self.indent - 18)
    def handle_data(self, data):
        if self.cell is not None: self.cell['text'] += re.sub(r'[ \t\r\n]+', ' ', data); return
        if self.table is not None: return
        if self.pre:
            lines = data.split('\n')
            for n, line in enumerate(lines):
                if line: self.runs.append((line, self.b > 0, self.i > 0))
                if n < len(lines) - 1: self.flush() if self.runs else self.blocks.append(('gap', None, None))
        else:
            d = re.sub(r'[ \t\r\n]+', ' ', data)
            if d: self.runs.append((d, self.b > 0, self.i > 0))

def html_blocks(raw):
    p = _Blocks()
    try: p.feed(raw); p.close()
    except Exception: pass
    p.flush()
    return p.blocks


# ---------------- Excel / CSV export of grades ----------------
def natural(s): return [int(t) if t.isdigit() else t.lower() for t in re.split(r'(\d+)', str(s or ''))]

def _num(v):
    try: return float(str(v).strip()) if str(v).strip() else None
    except ValueError: return None

def export_grades(u, f):  # -> (header, rows, sheet name)
    cls, per, expn, status, teacher = (str(f.get(k) or '') for k in ('class', 'period', 'expNumber', 'status', 'teacher'))
    lo, hi = _num(f.get('min')), _num(f.get('max'))
    sel = []
    for e in load_all('experiments'):
        if e.get('status') not in ('Submitted', 'Graded') or not sees_exp(u, e): continue
        if (cls and e.get('class') != cls) or (per and e.get('period') != per) or (expn and e.get('expNumber') != expn): continue
        if teacher and ('(%s)' % teacher) not in str(e.get('submitTo', '')): continue
        if (status == 'graded' and e['status'] != 'Graded') or (status == 'ungraded' and e['status'] != 'Submitted'): continue
        g = _num(e.get('grade'))
        if (lo is not None or hi is not None) and (g is None or (lo is not None and g < lo) or (hi is not None and g > hi)): continue
        sel.append(e)
    sel.sort(key=lambda e: (natural(teacher_name(e)), natural(e.get('class')), natural(e.get('period')), natural(e.get('studentName')), natural(e.get('expNumber'))))
    gval = lambda e: (_num(e.get('grade')) if _num(e.get('grade')) is not None else str(e.get('grade') or ''))
    if f.get('layout') == 'matrix':
        titles = {}
        for e in sel: titles.setdefault(e.get('expNumber') or '', e.get('title') or '')
        cols = sorted(titles, key=natural); groups = {}
        for e in sel: groups.setdefault((teacher_name(e), e.get('class', ''), e.get('period', ''), e.get('studentName', '')), {})[e.get('expNumber') or ''] = e
        header = ['Teacher', 'Class', 'Period', 'Student'] + ['%s - %s' % (c, titles[c]) if titles[c] else c for c in cols] + ['Average']
        rows = []
        for k, m in groups.items():
            cells = [(gval(m[c]) if m[c]['status'] == 'Graded' else 'Not graded') if c in m else '' for c in cols]
            nums = [c for c in cells if isinstance(c, float)]
            rows.append(list(k) + cells + [round(sum(nums) / len(nums), 2) if nums else ''])
        return header, rows, 'Grade matrix'
    header = ['Teacher', 'Class', 'Period', 'Student', 'Experiment No.', 'Experiment Title', 'Grade', 'Status', 'Submitted On', 'Graded On', 'Graded By', 'Teacher Comment']
    rows = [[teacher_name(e), e.get('class', ''), e.get('period', ''), e.get('studentName', ''), e.get('expNumber', ''), e.get('title', ''), gval(e) if e['status'] == 'Graded' else '',
             e['status'], e.get('submittedAt', ''), e.get('gradedAt', ''), e.get('gradedBy', ''), e.get('comment', '')] for e in sel]
    return header, rows, 'Grades'

def make_xlsx(sheets):  # sheets: [{'name', 'rows': [[...]], 'widths': [...]}] - first row is the header (bold, frozen, filter)
    from xml.sax.saxutils import escape
    X, ns = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>', 'http://schemas.openxmlformats.org/'
    def colname(i):
        s = ''; i += 1
        while i: i, r = divmod(i - 1, 26); s = chr(65 + r) + s
        return s
    def cell(r, c, v):
        ref, st = '%s%d' % (colname(c), r + 1), ' s="1"' if r == 0 else ''
        if isinstance(v, (int, float)) and not isinstance(v, bool): return '<c r="%s"%s><v>%s</v></c>' % (ref, st, repr(v))
        if v is None or v == '': return '<c r="%s"%s/>' % (ref, st)
        return '<c r="%s"%s t="inlineStr"><is><t xml:space="preserve">%s</t></is></c>' % (ref, st, escape(re.sub(r'[\x00-\x08\x0b\x0c\x0e-\x1f]', '', str(v))))
    parts = {'xl/styles.xml': X + '<styleSheet xmlns="%sspreadsheetml/2006/main"><fonts count="2"><font><sz val="11"/><name val="Calibri"/></font><font><b/><sz val="11"/><name val="Calibri"/></font></fonts><fills count="3"><fill><patternFill patternType="none"/></fill><fill><patternFill patternType="gray125"/></fill><fill><patternFill patternType="solid"><fgColor rgb="FFE2E8F0"/><bgColor indexed="64"/></patternFill></fill></fills><borders count="1"><border><left/><right/><top/><bottom/><diagonal/></border></borders><cellStyleXfs count="1"><xf numFmtId="0" fontId="0" fillId="0" borderId="0"/></cellStyleXfs><cellXfs count="2"><xf numFmtId="0" fontId="0" fillId="0" borderId="0" xfId="0"/><xf numFmtId="0" fontId="1" fillId="2" borderId="0" xfId="0" applyFont="1" applyFill="1"/></cellXfs><cellStyles count="1"><cellStyle name="Normal" xfId="0" builtinId="0"/></cellStyles></styleSheet>' % ns}
    over, wb_sheets, rels = '', '', ''
    for n, sh in enumerate(sheets, 1):
        rows, widths = sh['rows'], sh.get('widths') or []
        ncol = max((len(r) for r in rows), default=1)
        cols = ''.join('<col min="%d" max="%d" width="%s" customWidth="1"/>' % (i + 1, i + 1, widths[i] if i < len(widths) else 18) for i in range(ncol))
        data = ''.join('<row r="%d">%s</row>' % (r + 1, ''.join(cell(r, c, v) for c, v in enumerate(row))) for r, row in enumerate(rows))
        parts['xl/worksheets/sheet%d.xml' % n] = X + ('<worksheet xmlns="%sspreadsheetml/2006/main"><sheetViews><sheetView workbookViewId="0"><pane ySplit="1" topLeftCell="A2" activePane="bottomLeft" state="frozen"/></sheetView></sheetViews><cols>%s</cols><sheetData>%s</sheetData>%s</worksheet>'
            % (ns, cols, data, '<autoFilter ref="A1:%s%d"/>' % (colname(ncol - 1), len(rows)) if len(rows) > 1 else ''))
        over += '<Override PartName="/xl/worksheets/sheet%d.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.worksheet+xml"/>' % n
        wb_sheets += '<sheet name="%s" sheetId="%d" r:id="rId%d"/>' % (escape(re.sub(r'[\[\]:*?/\\]', '', sh['name'])[:31]), n, n)
        rels += '<Relationship Id="rId%d" Type="%sofficeDocument/2006/relationships/worksheet" Target="worksheets/sheet%d.xml"/>' % (n, ns, n)
    k = len(sheets) + 1
    parts['[Content_Types].xml'] = X + '<Types xmlns="%spackage/2006/content-types"><Default Extension="rels" ContentType="application/vnd.openxmlformats-package.relationships+xml"/><Default Extension="xml" ContentType="application/xml"/><Override PartName="/xl/workbook.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.sheet.main+xml"/><Override PartName="/xl/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.spreadsheetml.styles+xml"/>%s</Types>' % (ns, over)
    parts['_rels/.rels'] = X + '<Relationships xmlns="%spackage/2006/relationships"><Relationship Id="rId1" Type="%sofficeDocument/2006/relationships/officeDocument" Target="xl/workbook.xml"/></Relationships>' % (ns, ns)
    parts['xl/workbook.xml'] = X + '<workbook xmlns="%sspreadsheetml/2006/main" xmlns:r="%sofficeDocument/2006/relationships"><sheets>%s</sheets></workbook>' % (ns, ns, wb_sheets)
    parts['xl/_rels/workbook.xml.rels'] = X + '<Relationships xmlns="%spackage/2006/relationships">%s<Relationship Id="rId%d" Type="%sofficeDocument/2006/relationships/styles" Target="styles.xml"/></Relationships>' % (ns, rels, k, ns)
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        for name in ('[Content_Types].xml', '_rels/.rels', 'xl/workbook.xml', 'xl/_rels/workbook.xml.rels', 'xl/styles.xml'): z.writestr(name, parts[name])
        for name, body in parts.items():
            if name.startswith('xl/worksheets/'): z.writestr(name, body)
    return buf.getvalue()

def grades_file(u, f):  # -> (bytes, content type, file name, number of rows)
    header, rows, name = export_grades(u, f); day = datetime.date.today().isoformat()
    if f.get('format') == 'csv':
        import csv
        out = io.StringIO(); w = csv.writer(out); w.writerow(header); w.writerows(rows)
        return b'\xef\xbb\xbf' + out.getvalue().encode('utf-8'), 'text/csv; charset=utf-8', 'ELN-Grades-%s.csv' % day, len(rows)
    widths = [min(60, max(10, max([len(str(c)) for c in col] + [len(str(h))]) + 2)) for h, col in zip(header, zip(*rows) if rows else [[] for _ in header])]
    return make_xlsx([{'name': name, 'rows': [header] + rows, 'widths': widths}]), 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', 'ELN-Grades-%s.xlsx' % day, len(rows)


# ---------------- backup / restore (move the data, or keep a copy in OneDrive) ----------------
BACKUP_OK = re.compile(r'^(accounts/admin\.json|accounts/(teachers|students)/[a-z0-9]{1,40}\.json|experiments/[A-Za-z0-9_-]{1,80}\.json)$')

def make_backup():
    buf = io.BytesIO()
    with zipfile.ZipFile(buf, 'w', zipfile.ZIP_DEFLATED) as z:
        with LOCK:
            for base in ('accounts', 'experiments'):
                for d, _, fs in os.walk(os.path.join(DATA, base)):
                    for fn in fs:
                        if fn.endswith('.json'): p = os.path.join(d, fn); z.write(p, os.path.relpath(p, DATA).replace(os.sep, '/'))
    return buf.getvalue()

def restore_backup(data):
    try: z = zipfile.ZipFile(io.BytesIO(data))
    except zipfile.BadZipFile: raise HttpError(400, 'That is not an ELN backup (.zip) file.')
    names = [n for n in z.namelist() if not n.endswith('/')]
    if any(not BACKUP_OK.match(n) for n in names) or 'accounts/admin.json' not in names: raise HttpError(400, 'That is not an ELN backup (.zip) file.')
    if sum(i.file_size for i in z.infolist()) > 2 * 1024 ** 3: raise HttpError(400, 'That backup is too large.')
    try: items = {n: json.loads(z.read(n)) for n in names}
    except ValueError: raise HttpError(400, 'The backup file is damaged.')
    with LOCK:
        for coll in ('teachers', 'students', 'experiments'):
            for fn in os.listdir(DIRS[coll]):
                if fn.endswith('.json'): os.remove(os.path.join(DIRS[coll], fn))
        for n, obj in items.items():
            os.makedirs(os.path.dirname(os.path.join(DATA, n)), exist_ok=True); write_json(os.path.join(DATA, n), obj)
        SESSIONS.clear()  # accounts changed: everyone signs in again
    with PDF_LOCK:
        shutil.rmtree(PDF_ROOT, ignore_errors=True); os.makedirs(PDF_ROOT, exist_ok=True)
    for e in load_all('experiments'):
        if e.get('status') in ('Submitted', 'Graded'): PDF_Q.put(e['id'])
    return len(names)

def make_template(kind):  # an empty .xlsx with the right column names
    header = ['Prefix', 'Name', 'Department'] if kind == 'teachers' else ['Name']
    return make_xlsx([{'name': 'Sheet1', 'rows': [header], 'widths': [26] * len(header)}])


DEMO = os.environ.get('ELN_DEMO') == '1'  # demo mode: the bundled backup is reloaded every time the server starts
DEMO_BACKUP = os.environ.get('ELN_DEMO_BACKUP') or os.path.join(ROOT, 'demo-data', 'demo-backup.zip')

def preload_demo():  # replaces whatever is in the data folder with the bundled backup (so a Render reset always starts from the demo data)
    for d in DIRS.values(): os.makedirs(d, exist_ok=True)
    try:
        with open(DEMO_BACKUP, 'rb') as f: n = restore_backup(f.read())
        print('DEMO MODE: loaded %d records from %s' % (n, DEMO_BACKUP))
    except (OSError, HttpError) as e:
        raise SystemExit('DEMO MODE: could not load the demo backup %s (%s)' % (DEMO_BACKUP, getattr(e, 'msg', e)))

EPHEMERAL = [False]  # True when (in cloud mode) the data folder is NOT on a separate persistent disk

def on_separate_volume(path):  # a mounted disk/volume has a different device id than the container's own file system
    try: return os.stat(path).st_dev != os.stat('/').st_dev
    except OSError: return True


# ---------------- HTTP ----------------
class Handler(BaseHTTPRequestHandler):
    server_version = 'ELN'
    timeout = 60
    def log_message(self, *a): pass

    def send(self, code, body, ctype='application/json; charset=utf-8', headers=None):
        if not isinstance(body, bytes): body = json.dumps(body).encode('utf-8')
        self.send_response(code)
        self.send_header('Content-Type', ctype); self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store'); self.send_header('X-Content-Type-Options', 'nosniff'); self.send_header('Referrer-Policy', 'no-referrer')
        if self.headers.get('X-Forwarded-Proto') == 'https': self.send_header('Strict-Transport-Security', 'max-age=31536000')
        for k, v in (headers or {}).items(): self.send_header(k, v)
        self.end_headers(); self.wfile.write(body)

    def body(self):
        n = int(self.headers.get('Content-Length') or 0)
        if n > MAX_BODY: raise HttpError(413, 'That is too large (limit 100 MB).')
        try: return json.loads(self.rfile.read(n) or b'{}')
        except ValueError: raise HttpError(400, 'Invalid request.')

    def is_local(self):  # True only for a browser on the host computer itself (not via a tunnel)
        return not TRUST_PROXY and self.client_address[0] in ('127.0.0.1', '::1') and not (self.headers.get('CF-Connecting-IP') or self.headers.get('X-Forwarded-For'))

    def client_ip(self):
        ip = self.client_address[0]
        if TRUST_PROXY or ip in ('127.0.0.1', '::1'):
            xf = [x.strip() for x in (self.headers.get('X-Forwarded-For') or '').split(',') if x.strip()]
            return self.headers.get('CF-Connecting-IP') or ((xf[-1] if TRUST_PROXY else xf[0]) if xf else ip)
        return ip

    def user(self):
        s = SESSIONS.get(self.headers.get('X-Auth'))
        if s and s['exp'] > time.time():
            s['exp'] = time.time() + SESSION_TTL
            return s

    def handle_any(self):
        try:
            path = unquote(urlparse(self.path).path)
            if path.startswith('/api/'): return self.api(self.command, [p for p in path[5:].split('/') if p])
            if self.command == 'GET' and path in PAGES:
                with open(os.path.join(ROOT, PAGES[path]), 'rb') as f: return self.send(200, f.read(), 'text/html; charset=utf-8', {'Content-Security-Policy': CSP})
            if path == '/healthz': return self.send(200, b'ok', 'text/plain')
            if path == '/favicon.ico': return self.send(204, b'', 'image/x-icon')
            if path == '/eln-certificate.crt' and CERT_PATH[0]:  # public certificate, so other computers can trust this server
                with open(CERT_PATH[0], 'rb') as f: return self.send(200, f.read(), 'application/x-x509-ca-cert', {'Content-Disposition': 'attachment; filename="eln-certificate.crt"'})
            self.send(404, {'error': 'Not found'})
        except HttpError as e: self.send(e.code, {'error': e.msg})
        except Exception: traceback.print_exc(); self.send(500, {'error': 'Server error'})
    do_GET = do_POST = do_PUT = do_DELETE = handle_any

    def api(self, method, parts):
        name = parts[0] if parts else ''
        if name == 'ping': return self.send(200, {'ok': True, 'ephemeral': EPHEMERAL[0]})
        if name == 'login' and method == 'POST': return self.login(self.body())
        u = self.user()
        if not u: raise HttpError(401, 'Please log in again.')
        if name == 'logout': SESSIONS.pop(self.headers.get('X-Auth'), None); return self.send(200, {'ok': True})
        if name == 'password' and method == 'POST': return self.change_password(u, self.body())
        if u['must']: raise HttpError(403, 'You must change your password first.')
        if name == 'rev' and method == 'GET': return self.send(200, {'rev': REV[0]})
        if name == 'db' and method == 'GET':
            with LOCK:
                teachers = [public(t) for t in load_all('teachers')]
                if u['role'] != 'admin': teachers = [{'name': t['name'], 'username': t['username'], 'subjects': t.get('subjects', [])} for t in teachers]
                students = [public(s) for s in load_all('students')] if u['role'] == 'admin' else []
                exps = [e for e in load_all('experiments') if sees_exp(u, e)]
                return self.send(200, {'rev': REV[0], 'teachers': teachers, 'students': students, 'experiments': exps})
        if name == 'export-grades' and method == 'POST':
            if u['role'] == 'student': raise HttpError(403, 'Only teachers and the administrator can export grades.')
            data, ctype, fname, n = grades_file(u, self.body())
            return self.send(200, data, ctype, {'Content-Disposition': 'attachment; filename="%s"' % fname, 'X-Row-Count': str(n)})
        if name == 'backup' and method == 'GET':
            if u['role'] != 'admin': raise HttpError(403, 'Only the administrator can make a backup.')
            return self.send(200, make_backup(), 'application/zip', {'Content-Disposition': 'attachment; filename="ELN-backup-%s.zip"' % datetime.date.today().isoformat()})
        if name == 'restore' and method == 'POST':
            if u['role'] != 'admin': raise HttpError(403, 'Only the administrator can restore a backup.')
            try: data = base64.b64decode(str(self.body().get('data', '')))
            except Exception: raise HttpError(400, 'That is not an ELN backup (.zip) file.')
            return self.send(200, {'restored': restore_backup(data)})
        if name == 'template' and method == 'GET' and len(parts) == 2 and parts[1] in ('teachers', 'students'):
            if u['role'] != 'admin': raise HttpError(403, 'Only the administrator can import accounts.')
            return self.send(200, make_template(parts[1]), 'application/vnd.openxmlformats-officedocument.spreadsheetml.sheet', {'Content-Disposition': 'attachment; filename="ELN-%s-template.xlsx"' % parts[1]})
        if name == 'import-parse' and method == 'POST':
            if u['role'] != 'admin': raise HttpError(403, 'Only the administrator can import accounts.')
            b = self.body()
            if b.get('kind') not in ('teachers', 'students'): raise HttpError(400, 'Invalid request.')
            try: data = base64.b64decode(str(b.get('data', '')))
            except Exception: raise HttpError(400, BAD_FILE)
            if not data or len(data) > 10 * 1024 * 1024: raise HttpError(400, 'Please choose a file under 10 MB.')
            return self.send(200, import_rows(b['kind'], data))
        if name == 'pdf' and method == 'GET' and len(parts) == 2:
            e = read_json(rec_path('experiments', parts[1])) if ID_RE.match(parts[1]) else None
            if not e or not sees_exp(u, e): raise HttpError(404, 'Report not found.')
            if u['role'] == 'student' and e.get('status') != 'Graded': raise HttpError(403, 'The PDF is available after your report is graded.')
            data, fname = pdf_bytes(e)
            return self.send(200, data, 'application/pdf', {'Content-Disposition': 'attachment; filename="%s"; filename*=UTF-8\'\'%s' % (ascii_name(fname), quote(fname))})
        if name == 'pdfs' and method == 'POST':
            if u['role'] == 'student': raise HttpError(403, 'Only teachers and the administrator can download several reports.')
            ids = [i for i in (self.body().get('ids') or [])[:500] if isinstance(i, str) and ID_RE.match(i)]
            exps = [e for e in (read_json(rec_path('experiments', i)) for i in ids) if e and sees_exp(u, e)]
            if not exps: raise HttpError(404, 'No reports found.')
            return self.send(200, pdf_zip(exps), 'application/zip', {'Content-Disposition': 'attachment; filename="ELN-Reports.zip"'})
        if name in DIRS and len(parts) == 2:
            if method == 'PUT': put_record(u, name, parts[1], self.body()); return self.send(200, {'ok': True})
            if method == 'DELETE': delete_record(u, name, parts[1]); return self.send(200, {'ok': True})
        raise HttpError(404, 'Not found')

    def login(self, b):
        portal, username, pw = b.get('portal'), str(b.get('username', '')).strip().lower(), str(b.get('password', ''))
        key, now = (self.client_ip(), username), time.time()
        fail = FAILS.setdefault(key, [0, 0])
        if fail[1] > now: raise HttpError(429, 'Too many failed attempts. Please wait a minute and try again.')
        found = None
        if USER_RE.match(username):
            if portal == 'teacher':
                a = read_json(ADMIN_FILE)
                if a and a.get('username') == username and check_pw(pw, a):
                    if a.get('mustChangePassword') and not self.is_local():
                        raise HttpError(403, 'For security, the administrator must sign in once on the host computer (where the server runs) to change the starter password.')
                    found = ('admin', a, {'name': 'System Administrator', 'username': username, 'isAdmin': True, 'roleType': 'admin'})
                else:
                    t = read_json(rec_path('teachers', username))
                    if check_pw(pw, t): found = ('teacher', t, {'name': t['name'], 'username': username, 'subjects': t.get('subjects', []), 'isAdmin': False, 'roleType': 'teacher'})
            elif portal == 'student':
                s = read_json(rec_path('students', username))
                if check_pw(pw, s): found = ('student', s, {'name': s['name'], 'username': username, 'roleType': 'student'})
        if not found:
            fail[0] += 1
            if fail[0] >= 8: fail[0], fail[1] = 0, now + 60
            raise HttpError(401, 'Invalid username or password.')
        FAILS.pop(key, None)
        role, rec, user = found
        user['mustChangePassword'] = bool(rec.get('mustChangePassword'))
        token = secrets.token_urlsafe(24)
        SESSIONS[token] = {'role': role, 'username': username, 'name': user['name'], 'must': user['mustChangePassword'], 'exp': now + SESSION_TTL}
        self.send(200, {'token': token, 'user': user})

    def change_password(self, u, b):
        new = str(b.get('newPassword', ''))
        if len(new) < 6: raise HttpError(400, 'Your new password must be at least 6 characters.')
        path = ADMIN_FILE if u['role'] == 'admin' else rec_path(u['role'] + 's', u['username'])
        with LOCK:
            rec = read_json(path)
            if not rec: raise HttpError(404, 'Account not found.')
            if check_pw(new, rec): raise HttpError(400, 'Your new password must be different from your current password.')
            rec['pw'], rec['mustChangePassword'] = hash_pw(new), False
            write_json(path, rec)
        u['must'] = False
        self.send(200, {'ok': True})


class Server(ThreadingHTTPServer):
    daemon_threads = True
    def handle_error(self, request, client_address):  # dropped connections / browsers that distrust the certificate are normal
        import sys
        if not issubclass(sys.exc_info()[0] or Exception, (ssl.SSLError, ConnectionError, TimeoutError, OSError)): traceback.print_exc()


class Redirect(BaseHTTPRequestHandler):  # plain http:// -> https:// (no data is ever served over http)
    def log_message(self, *a): pass
    def do_GET(self):
        host = re.sub(r'[^A-Za-z0-9.\-]', '', (self.headers.get('Host') or 'localhost').split(':')[0]) or 'localhost'
        self.send_response(308); self.send_header('Location', 'https://%s:%d%s' % (host, PORT, self.path)); self.send_header('Content-Length', '0'); self.end_headers()
    do_POST = do_PUT = do_DELETE = do_HEAD = do_GET


def lan_ips():
    ips = set()
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM); s.connect(('10.255.255.255', 1)); ips.add(s.getsockname()[0]); s.close()
    except OSError: pass
    try: ips.update(socket.gethostbyname_ex(socket.gethostname())[2])
    except OSError: pass
    return sorted(i for i in ips if not i.startswith('127.'))

if __name__ == '__main__':
    if not DEMO and not HTTPS_ON and not os.environ.get('ELN_ADMIN_PASSWORD') and not os.path.exists(ADMIN_FILE):
        raise SystemExit('Cloud mode (ELN_HTTPS=0) needs the environment variable ELN_ADMIN_PASSWORD (the administrator password for first use).')
    if DEMO: preload_demo()  # replaces the data folder with the bundled backup (PDFs are rebuilt by the worker below)
    seed()
    os.makedirs(PDF_ROOT, exist_ok=True)
    threading.Thread(target=pdf_worker, daemon=True).start()
    for e in load_all('experiments'):  # (re)create any missing PDF files in the background
        if e.get('status') in ('Submitted', 'Graded') and not os.path.exists(os.path.join(PDF_ROOT, *pdf_parts(e))): PDF_Q.put(e['id'])
    httpd = Server(('0.0.0.0', PORT), Handler)
    note = ''
    if HTTPS_ON:
        cert, key = os.environ.get('ELN_CERT'), os.environ.get('ELN_KEY')  # optional: your own (trusted) certificate
        ca = cert
        if not (cert and key): cert, key, ca = ensure_certificate()
        CERT_PATH[0] = ca
        ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER); ctx.minimum_version = ssl.TLSVersion.TLSv1_2; ctx.load_cert_chain(cert, key)
        httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True, do_handshake_on_connect=False)
        if HTTP_PORT:
            try: threading.Thread(target=Server(('0.0.0.0', HTTP_PORT), Redirect).serve_forever, daemon=True).start(); note = '  (http://...:%d redirects here)' % HTTP_PORT
            except OSError: note = '  (port %d is busy, so the http:// redirect is off)' % HTTP_PORT
        print('\nELN server is running (HTTPS - encrypted).\n  Data (accounts, reports):  ' + DATA + '\n  PDF files (Teacher/Period/Student):  ' + PDF_ROOT)
        print('\n  On this computer:         https://localhost:%d/%s' % (PORT, note))
        for ip in lan_ips(): print('  From other computers:     https://%s:%d/' % (ip, PORT))
        print('\nBrowsers warn once about the self-made certificate (see HOW-TO-RUN.txt). Keep this window open; press Ctrl+C to stop.\n')
    else:
        EPHEMERAL[0] = not DEMO and os.name != 'nt' and not on_separate_volume(DATA)  # a demo is meant to reset, so no warning
        print('ELN server is running in CLOUD mode (plain http on port %d - your cloud host provides the HTTPS). Data: %s' % (PORT, DATA))
        if EPHEMERAL[0]:
            print('*** WARNING: %s is NOT on a separate persistent disk. All accounts and reports will be ERASED when this service restarts or sleeps. Attach a persistent disk (see CLOUD-SETUP.txt). ***' % DATA)
    try: httpd.serve_forever()
    except KeyboardInterrupt: print('\nStopped.')
