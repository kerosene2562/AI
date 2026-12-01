from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
import json, os
from urllib.parse import urlsplit
import engine
ROOT=Path(__file__).resolve().parent
STATIC_FILES={'/':('static/index.html','text/html'),'/style.css':('static/style.css','text/css'),'/app.js':('static/app.js','application/javascript'),'/sample.txt':('data/demo_before.txt','text/plain'),'/sample_after.txt':('data/demo_after.txt','text/plain')}

def check_files():
    missing=[path for path,_ in STATIC_FILES.values() if not (ROOT/path).is_file()]
    if missing:
        raise SystemExit('Неповна папка solution. Розпакуйте повний архів. Відсутні: '+', '.join(missing))

class Handler(BaseHTTPRequestHandler):
    def send(self,data,status=200,mime='application/json; charset=utf-8'):
        if isinstance(data,dict) or isinstance(data,list): data=json.dumps(data,ensure_ascii=False).encode()
        self.send_response(status); self.send_header('Content-Type',mime); self.send_header('Content-Length',str(len(data))); self.send_header('Cache-Control','no-store'); self.send_header('X-Content-Type-Options','nosniff'); self.send_header('Content-Security-Policy',"default-src 'self'; style-src 'self'; script-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'"); self.end_headers(); self.wfile.write(data)
    def do_GET(self):
        try:
            route=urlsplit(self.path).path
            if route=='/api/models': return self.send({'models':engine.models()})
            if route in STATIC_FILES:
                p,t=STATIC_FILES[route]; return self.send((ROOT/p).read_bytes(),mime=t+'; charset=utf-8')
            self.send({'error':'Not found'},404)
        except Exception as exc: self.send({'error':str(exc)},503)
    def do_POST(self):
        try:
            if self.headers.get('Origin') not in (None,f'http://127.0.0.1:{PORT}',f'http://localhost:{PORT}'): return self.send({'error':'Invalid origin'},403)
            if self.headers.get('Content-Type','').split(';')[0]!='application/json': return self.send({'error':'JSON required'},415)
            n=int(self.headers.get('Content-Length',0))
            if not 0<n<=2_500_000: return self.send({'error':'Некоректний розмір запиту'},413)
            d=json.loads(self.rfile.read(n))
            if self.path=='/api/parse':
                s=engine.parse_scan(d['text']); s.pop('vin',None); return self.send(s)
            if self.path=='/api/compare': return self.send(engine.compare(engine.parse_scan(d['old']),engine.parse_scan(d['new'])))
            if self.path=='/api/analyze': return self.send(engine.analyze(d['text'],d['model'],d.get('question',''),d.get('module','')))
            self.send({'error':'Not found'},404)
        except (ValueError,KeyError,TypeError) as exc: self.send({'error':str(exc)},400)
        except RuntimeError as exc: self.send({'error':str(exc)},503)
        except Exception as exc: self.send({'error':str(exc)},500)

PORT=int(os.environ.get('VAG_PORT','8000'))
if __name__=='__main__':
    check_files()
    print(f'VAG AI → http://127.0.0.1:{PORT}',flush=True)
    ThreadingHTTPServer(('127.0.0.1',PORT),Handler).serve_forever()
