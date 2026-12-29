"""Traffic check for the fixed 0.12 lab. No host network interface.
The default test stays in memory. The controller test supplies a private
Open vSwitch datapath over Unix sockets.

The switch sees the ingress attachment and a fixed service port. It cannot
read a capture file, issue a controller command or target another network.
The C++ test driver supplies the exercise states. The example audit is only
used as a test oracle. No saved report ever configures the switch.
"""
import ctypes as c
import json
from pathlib import Path
import queue
import shutil
import struct
import subprocess
import tempfile
import time

if not __debug__:
    raise RuntimeError('Enable Python assertions to run the service checks.')
ROOT=Path('build/admission-wire')
datapath=None
states={}
listeners={}
server=None
tmp=None
SERVER,PRINTER,GUEST,CONTROL=20,17,34,35
PRINT,FINANCE,REMEDIATION=9010,9020,9030
WIRE=queue.Queue()
TX=c.CFUNCTYPE(None,c.c_void_p,c.c_int)
callbacks=[]
stacks=[]
records=[]
frames=[]
ports={}
endpoints={}
roles={PRINTER:'Onboarding',GUEST:'Onboarding',CONTROL:'Finance'}
# Private lab UDP responders on a single in-process server.
allowed={'Onboarding':set(),'Print only':{PRINT},'Finance':{FINANCE}}


def connect(directory,attachment,ip):
    path=shutil.copyfile('build/host.so',f'{directory}/host{len(stacks)}.so')
    stack=c.CDLL(path,use_errno=True)
    stacks.append(stack)
    tx=TX(lambda buf,n: WIRE.put((stack,c.string_at(buf,n))))
    callbacks.append(tx)
    ports[stack]=attachment
    endpoints[attachment]=stack
    stack.start_station(ip,attachment,tx)


def packet(src,data):
    # Record every ingress frame, including explicit denials. Do not derive
    # policy from packet payloads, addresses or an in-band message.
    assert len(data)>=14 and src in ports
    ingress=ports[src]
    if endpoints[ingress]!=src:return
    stamp=time.time_ns()//1000
    frames.append(struct.pack('<IIII',stamp//1000000,stamp%1000000,len(data),len(data))+data)
    if datapath is not None:
        actual,counter=datapath.transmit(ingress,data)
        for target,frame in actual.items():
            assert endpoints[target].deliver(frame,len(frame))==0
        if counter:
            records.append(dict(frame=len(frames),attachment=ingress,role=roles[ingress],
                                service=int.from_bytes(data[36:38],'big'),switch=counter,
                                decision='forward' if SERVER in actual else 'drop'))
        return
    if data[12:14]==b'\x08\x06':
        for dest in endpoints.values():
            if src!=dest:assert dest.deliver(data,len(data))==0
        return
    assert len(data)>=42 and data[12:15]==b'\x08\x00\x45' and data[23]==17
    if ingress==SERVER:
        target=data[5]
        assert target in roles and data[:6]==bytes([2,0,0,0,0,target])
        assert endpoints[target].deliver(data,len(data))==0
        return
    service=int.from_bytes(data[36:38],'big')
    assert service in (PRINT,FINANCE)
    permit=service in allowed[roles[ingress]]
    records.append(dict(frame=len(frames),attachment=ingress,role=roles[ingress],service=service,
                        decision='forward' if permit else 'drop'))
    if permit:assert endpoints[SERVER].deliver(data,len(data))==0


def pump(until):
    deadline=time.monotonic()+3
    while not until():
        if time.monotonic()>=deadline:raise RuntimeError('No lab response or switch decision')
        try:packet(*WIRE.get(timeout=0.003))
        except queue.Empty:pass


def receive(host,fd,expected):
    buf=c.create_string_buffer(100)
    def check():
        n=host.receive_data(fd,buf,len(buf))
        if n<0:return False
        assert buf.raw[:n]==expected
        return True
    pump(check)


def probe(phase,attachment,service,expected):
    src,server=endpoints[attachment],endpoints[SERVER]
    listener=listeners[service]
    message=f'lab-{len(records)+1}'.encode()
    start=len(records)
    fd=src.open_fd(1)
    assert fd>=0 and src.address_fd(fd,service,0)==0
    assert src.nonblocking(fd)==0
    try:
        assert src.lwip_send(fd,message,len(message),0)==len(message)
        pump(lambda:len(records)>start)
        r=records[-1]
        assert r['attachment']==attachment and r['service']==service
        r['phase']=phase
        r['session']=states[phase]['session'] if attachment==PRINTER else ('GUEST-09' if attachment==GUEST else 'CONTROL')
        assert r['decision']==('forward' if expected else 'drop'),r
        if expected:
            receive(server,listener,message)
            reply=b'ack-'+message
            assert server.reply_dns(listener,reply,len(reply))==len(reply)
            receive(src,fd,reply)
            r['ackFrame']=len(frames)
        else:
            # The switch explicitly recorded a drop. The negative read on
            # the server is only an additional check, never the sole proof.
            assert server.receive_data(listener,c.create_string_buffer(100),100)<0
    finally:
        src.lwip_close(fd)


def phase(name,print_ok,fresh=None):
    # Resolve a verified exercise state before the first frame of a fresh
    # connection. The fixed allow table is independent of the test driver.
    event=states[name]
    assert event['guest']==roles[GUEST] and event['observed'] in ('Onboarding','Print only')
    if datapath is not None:
        assert datapath.read(name)==event['observed']
    roles[PRINTER]=event['observed']
    if fresh:
        connect(tmp,PRINTER,fresh)
    probe(name,PRINTER,PRINT,print_ok)
    probe(name,PRINTER,FINANCE,False)
    probe(name,GUEST,PRINT,False)
    probe(name,CONTROL,FINANCE,True)


def fixture():
    decoded=subprocess.check_output(['build/analyze','sample/admission.pcap'])
    run=json.loads(subprocess.check_output(['build/admission-driver'],input=decoded))
    assert run==json.loads(Path('sample/admission-example.json').read_text())
    states.update({event['stage']:event for event in run['events']})
    return run


def stations(directory,switch):
    global datapath,server,tmp
    tmp=directory
    datapath=switch
    for attachment,ip in [(SERVER,20),(PRINTER,41),(GUEST,10),(CONTROL,35)]:
        connect(tmp,attachment,ip)
    server=endpoints[SERVER]


def start(directory,switch=None,*,remediation=False):
    stations(directory,switch)
    for port in ((PRINT,FINANCE,REMEDIATION) if remediation else (PRINT,FINANCE)):
        fd=server.open_fd(1)
        assert fd>=0 and server.address_fd(fd,port,1)==0 and server.nonblocking(fd)==0
        listeners[port]=fd


def stop():
    for fd in listeners.values():server.lwip_close(fd)


def capture(root):
    pcap=root/'services.pcap'
    pcap.write_bytes(struct.pack('<IHHIIII',0xa1b2c3d4,2,4,0,0,65535,1)+b''.join(frames))
    decoder=subprocess.check_output(['build/analyze',pcap])
    events=list(map(json.loads,decoder.splitlines()))
    assert len(events)==len(frames)
    (root/'events.jsonl').write_bytes(decoder)
    return events


def verify(root):
    events=capture(root)
    for row in records:
        event=events[row['frame']-1]
        assert event['op']=='UDP_DATA' and event['dst']=='192.0.2.20:'+str(row['service'])
        assert event['observation']['mac']==f'02:00:00:00:00:{row["attachment"]:02x}'
        expected=states[row['phase']]
        if row['attachment']==PRINTER:
            assert expected['observed']==row['role']
            last={'LAB-01':41,'LAB-02':52,'LAB-03':53}[row['session']]
            assert event['src'].startswith(f'192.0.2.{last}:')
        if row['attachment']==GUEST:assert expected['guest']==row['role']
        if row['decision']=='forward':
            reply=events[row['ackFrame']-1]
            assert reply['op']=='UDP_DATA' and reply['dst']==event['src'] and reply['src']==event['dst']
    return events


if __name__=='__main__':
    ROOT.mkdir(parents=True,exist_ok=True)
    fixture()
    with tempfile.TemporaryDirectory(dir='build') as tmp:
        start(tmp)
        phase('review',False)
        phase('active',True)
        phase('restored',False)
        phase('joined',True,fresh=52)
        phase('complete',False,fresh=53)
        stop()
    events=verify(ROOT)
    assert len(records)==20 and sum(r['decision']=='forward' for r in records)==7
    (ROOT/'services.json').write_text(json.dumps(dict(mode='isolated-lwip',enforcedOnSite=False,
        services={'9010':'Print fixture','9020':'Finance fixture'},trials=records),indent=2)+'\n')
    print(f'PASS  {len(events)} frames. 20 virtual service checks with 7 round trips and 13 explicit switch drops.')
    print('Printer, guest and independent finance control checked across five role states.')
