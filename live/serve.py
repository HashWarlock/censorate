"""Serve a small live lab and the offline PCAP viewer. No arbitrary file routes."""
import argparse
import json
import re
import secrets
import threading
import time
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import urlsplit
from engine import ROOT, generate

runs={}
guard=threading.Lock()
PAGE=ROOT/'live'


class Run:
    def __init__(self):
        self.id=secrets.token_hex(16)
        self.stop=threading.Event()
        self.lock=threading.Lock()
        self.rows=[]
        self.pcap=bytearray()
        self.state='running'
        self.last=time.monotonic()

    def packet(self,row,data):
        with self.lock:
            self.rows.append(row)
            self.pcap.extend(data)

    def finish(self,log):
        with self.lock:
            self.state='complete'

    def execute(self):
        try:
            generate(self.packet,self.finish,self.stop)
        except Exception:
            with self.lock:
                if self.state=='running':
                    self.state='error'
                    traceback.print_exc()

    def cancel(self):
        with self.lock:
            if self.state=='running':
                self.state='stopped'
                self.stop.set()


def new_run():
    with guard:
        now=time.monotonic()
        for k,r in list(runs.items()):
            if now-r.last>900:
                r.cancel()
                del runs[k]
        if sum(r.state=='running' for r in runs.values())>=4:
            return None
        if len(runs)>=24:
            oldest=min((k for k,r in runs.items() if r.state!='running'),key=lambda k:runs[k].last)
            del runs[oldest]
        run=Run()
        runs[run.id]=run
        threading.Thread(target=run.execute,daemon=True).start()
        return run


class Handler(BaseHTTPRequestHandler):
    def log_message(self,fmt,*args):
        pass

    def send(self,status,data,kind='application/json',attachment=None):
        if isinstance(data,dict):
            data=json.dumps(data,separators=(',',':')).encode()
        self.send_response(status)
        self.send_header('Content-Type',kind)
        self.send_header('Cache-Control','no-store')
        self.send_header('X-Content-Type-Options','nosniff')
        self.send_header('Referrer-Policy','no-referrer')
        self.send_header('Content-Length',str(len(data)))
        if attachment:
            self.send_header('Content-Disposition','attachment; filename="'+attachment+'"')
        self.end_headers()
        if self.command!='HEAD':
            self.wfile.write(data)

    def do_POST(self):
        # Only the lab UI starts/stops a fixed exchange. It supplies no network
        # destination, file path, payload, command or capture data.
        if self.headers.get('X-Packet-Lens')!='lab' or self.headers.get('Sec-Fetch-Site')=='cross-site':
            return self.send(403,{})
        if self.path=='/api/start':
            run=new_run()
            if not run:
                return self.send(429,{'error':'All lab slots are busy. Try again in a minute.'})
            return self.send(200,{'id':run.id})
        m=re.fullmatch(r'/api/([0-9a-f]{32})/stop',self.path)
        run=runs.get(m[1]) if m else None
        if not run:
            return self.send(404,{})
        run.cancel()
        return self.send(200,{'state':run.state})

    def do_HEAD(self):
        self.do_GET()

    def do_GET(self):
        path=urlsplit(self.path).path
        if path in ('/','/index.html'):
            offline=(ROOT/'Packet-Lens.html').read_text()
            html=offline.replace('<div class="actions">','<div class="actions"><a href="/live/" style="color:var(--green);white-space:nowrap">Live lab</a>')
            return self.send(200,html.encode(),'text/html; charset=utf-8')
        if path in ('/live','/live/'):
            return self.send(200,(PAGE/'index.html').read_bytes(),'text/html; charset=utf-8')
        if path in ('/live/app.js','/live/style.css'):
            mime='text/javascript' if path.endswith('js') else 'text/css'
            return self.send(200,(PAGE/path.split('/')[-1]).read_bytes(),mime+'; charset=utf-8')
        m=re.fullmatch(r'/api/([0-9a-f]{32})/(capture.pcap|events/([0-9]{1,5}))',path)
        run=runs.get(m[1]) if m else None
        if not run:
            return self.send(404,{'error':'Session unavailable. Start a new run.'})
        with run.lock:
            run.last=time.monotonic()
            if m[3] is None:
                data=bytes(run.pcap)
            else:
                data={'rows':run.rows[int(m[3]):],'state':run.state}
        if isinstance(data,bytes):
            return self.send(200,data,'application/vnd.tcpdump.pcap','lab-'+run.id[:8]+'.pcap')
        return self.send(200,data)


if __name__=='__main__':
    parser=argparse.ArgumentParser()
    parser.add_argument('--port',type=int,default=3000)
    parser.add_argument('--bind',default='127.0.0.1')
    args=parser.parse_args()
    for name in ('build/host.so','build/analyze'):
        if not (ROOT/name).exists():
            raise SystemExit('Missing '+name+'. Build the lab before starting the server.')
    ThreadingHTTPServer((args.bind,args.port),Handler).serve_forever()
