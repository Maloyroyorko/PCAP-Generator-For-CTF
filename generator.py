"""Offline synthetic network capture writer. No sockets or live traffic."""
import base64
import csv
import io
import gzip
import bz2
import lzma
import tarfile
import html
import zipfile
import hashlib
import zlib
import json
import random
from datetime import datetime, timezone
from email.utils import format_datetime
import struct
from dataclasses import dataclass
from urllib.parse import urlencode
from puzzle import encode_flag

CATALOG = {
    "HTTP response body": "Read the response body.",
    "HTTP response header": "Inspect the custom response header.",
    "HTTP JSON document": "Read the JSON value in the response.",
    "HTTP form submission": "Inspect the URL-encoded fictional form.",
    "HTTP Base64 document": "Decode the Base64 response body.",
    "HTTP hexadecimal document": "Decode the hexadecimal response body.",
    "TCP text conversation": "Follow the TCP stream.",
    "TCP segmented response": "Reassemble the TCP stream.",
    "UDP telemetry": "Inspect the synthetic telemetry records.",
    "UDP JSON records": "Read the JSON records in UDP.",
    "UDP CSV records": "Read the CSV rows in UDP.",
    "DNS TXT answer": "Inspect the DNS TXT answer.",
    "ICMP echo payload": "Inspect the echo payload.",
    "SMTP fictional message": "Read the synthetic email message.",
    "HTTP downloadable document": "Inspect the downloaded text attachment.",
    "HTTP XML document": "Parse the XML value in the document.",
    "HTTP HTML document": "Read the text of the HTML document.",
    "HTTP CSV document": "Open the CSV response.",
    "HTTP nested JSON document": "Find the value in the nested JSON object.",
    "HTTP query parameter": "Inspect the URL query string.",
    "HTTP chunked response": "Decode the HTTP chunked response.",
    "HTTP gzip document": "Decompress the HTTP response body.",
    "HTTP ZIP attachment": "Open the ZIP containing a fictional text document.",
    "HTTP multipart form": "Read the ordinary multipart form field.",
    "HTTP request header": "Inspect the custom request header.",
    "TCP JSON lines": "Read the newline-delimited JSON records.",
    "TCP length-prefixed document": "Read the length-prefixed text document.",
    "TCP CSV conversation": "Read the CSV document in the stream.",
    "UDP XML record": "Parse the XML telemetry record.",
    "UDP key-value record": "Read the value in the telemetry record.",
    "DNS TXT over TCP": "Inspect the length-prefixed DNS TXT answer.",
    "DNS TXT multi-field record": "Inspect the text fields in the DNS answer.",
    "Syslog message": "Read the fictional syslog message.",
    "CoAP content response": "Inspect the content of the CoAP reply.",
    "TFTP text transfer": "Read the synthetic TFTP data block.",
    "MQTT training message": "Read the MQTT publication payload.",
    "POP3 training email": "Read the retrieved fictional email.",
    "IMAP training email": "Inspect the fetched message literal.",
    "IRC training message": "Read the chat message.",
    "SIP training message": "Read the message body of the fictional SIP request.",
    "HTTP JSON array": "Read the array of training records.",
    "HTTP JSON lines document": "Read the newline-delimited JSON response.",
    "HTTP TSV document": "Open the tab-separated values response.",
    "HTTP UTF-16 document": "Read the Unicode text attachment.",
    "HTTP YAML document": "Read the quoted value in the training document.",
    "HTTP RSS feed": "Read the fictional feed item description.",
    "HTTP HTML comment": "Inspect the document source and decode its Base64 training comment.",
    "HTTP PNG metadata": "Inspect the textual metadata of the PNG attachment.",
    "HTTP XML attribute": "Read the value attribute in the XML document.",
    "HTTP JSON request": "Inspect the JSON request body.",
    "HTTP GZIP attachment": "Extract the fictional compressed text file.",
    "TCP XML conversation": "Parse the XML response in the stream.",
    "TCP TSV conversation": "Read the tab-separated record.",
    "TCP UTF-16 document": "Read the Unicode document in the stream.",
    "UDP TSV records": "Read the tab-separated telemetry.",
    "UDP JSON array": "Inspect the list of training records.",
    "UDP CBOR text": "Decode the CBOR text item.",
    "UDP length-prefixed record": "Read the binary length and text value.",
    "WebSocket training message": "Inspect the server text frame after the HTTP upgrade.",
    "WHOIS training response": "Read the fictional directory record.",
    "Gopher training document": "Read the fictional text document.",
    "Finger training response": "Read the fictional directory entry.",
    "NNTP training article": "Read the fictional news article.",
    "HTTP formatted JSON document": "Read the formatted JSON training record.",
    "HTTP TOML document": "Read the quoted value in the TOML document.",
    "HTTP INI document": "Read the training value in the configuration section.",
    "HTTP BZIP2 attachment": "Decompress the ordinary BZIP2 text attachment.",
    "HTTP XZ attachment": "Decompress the ordinary XZ text attachment.",
    "HTTP TAR attachment": "Open the archive and read training.txt.",
    "HTTP SVG document": "Read the text value in the SVG image.",
    "HTTP JSON gzip response": "Decompress and parse the JSON response.",
    "HTTP log document": "Inspect the fictional application log.",
    "TCP formatted JSON response": "Read the formatted JSON document in the stream.",
    "TCP INI document": "Read the training configuration section.",
    "TCP little-endian document": "Read the little-endian length-prefixed text.",
    "UDP nested JSON record": "Read the nested telemetry value.",
    "UDP Base64 document": "Decode the Base64 telemetry document.",
    "UDP hexadecimal document": "Decode the hexadecimal telemetry document.",
    "FTP help response": "Inspect the fictional FTP help text.",
    "SMTP MIME text attachment": "Read the attached fictional text document.",
    "HTTP indexed document": "Join the values in the order specified by the document index.",
    "HTTP indexed ZIP archive": "Extract the archive and use its index to join the referenced record values.",
}
DIFFICULTIES = {"Beginner":0,"Easy":3,"Medium":18,"Hard":65,"Advanced":100,"Expert":150,"Extreme":300}
SEGMENTS = {"Preset":None,"Full message":0,"128-byte stream segments":128,"64-byte stream segments":64,"32-byte stream segments":32,"16-byte stream segments":16}
NOISE_PROFILES = ("Telemetry","Mixed office","Web browsing","Service monitoring","DNS and ping","None")
MAX_EXTRA_NOISE = 1500
def checksum(data):
    if len(data) % 2: data += b"\x00"
    total = sum(struct.unpack("!%dH" % (len(data)//2), data))
    while total >> 16: total = (total & 65535) + (total >> 16)
    return (~total) & 65535

@dataclass(frozen=True)
class Host:
    n: int
    port: int
    @property
    def ip(self): return bytes((192, 0, 2, self.n))
    @property
    def mac(self): return bytes((2, 0, 0, 0, 0, self.n))

def ipv4(src, dst, protocol, payload):
    header = struct.pack("!BBHHHBBH4s4s", 0x45,0,20+len(payload),0,0x4000,64,protocol,0,src.ip,dst.ip)
    header = header[:10]+struct.pack("!H",checksum(header))+header[12:]
    return dst.mac+src.mac+b"\x08\x00"+header+payload

def tcp(src,dst,seq,ack,flags,data=b""):
    seg = struct.pack("!HHIIBBHHH",src.port,dst.port,seq,ack,0x50,flags,65535,0,0)+data
    pseudo = src.ip+dst.ip+struct.pack("!BBH",0,6,len(seg))
    seg = seg[:16]+struct.pack("!H",checksum(pseudo+seg))+seg[18:]
    return ipv4(src,dst,6,seg)

def udp(src,dst,data):
    segment=struct.pack("!HHHH",src.port,dst.port,8+len(data),0)+data
    check=checksum(src.ip+dst.ip+struct.pack("!BBH",0,17,len(segment))+segment) or 65535
    return ipv4(src,dst,17,segment[:6]+struct.pack("!H",check)+segment[8:])

def icmp(src,dst,kind,data,ident=42,seq=1):
    p=struct.pack("!BBHHH",kind,0,0,ident,seq)+data
    return ipv4(src,dst,1,p[:2]+struct.pack("!H",checksum(p))+p[4:])

def response(body, extra=b"", content_type=b"text/plain"):
    return b"HTTP/1.1 200 OK\r\nContent-Type: "+content_type+b"\r\nContent-Length: "+str(len(body)).encode()+b"\r\n"+extra+b"Connection: close\r\n\r\n"+body
def json_value(flag): return json.dumps({"record":"training","value":flag},ensure_ascii=False).encode()
def csv_value(flag):
    stream=io.StringIO(newline="")
    writer=csv.writer(stream);writer.writerow(["record","value"]);writer.writerow(["training",flag])
    return stream.getvalue().encode()
def tsv_value(flag):
    stream=io.StringIO(newline="")
    writer=csv.writer(stream,delimiter="\t");writer.writerow(["record","value"]);writer.writerow(["training",flag])
    return stream.getvalue().encode()
def png_metadata(value):
    def chunk(kind,body):
        return struct.pack("!I",len(body))+kind+body+struct.pack("!I",zlib.crc32(kind+body)&0xffffffff)
    return b"\x89PNG\r\n\x1a\n"+chunk(b"IHDR",struct.pack("!IIBBBBB",1,1,8,2,0,0,0))+chunk(b"iTXt",b"Training\x00\x00\x00\x00\x00"+value)+chunk(b"IDAT",zlib.compress(b"\x00\xff\xff\xff"))+chunk(b"IEND",b"")
def xml_value(flag): return ("<record><value>"+html.escape(flag)+"</value></record>").encode()
def dns_txt(data, extra=False):
    question=b"\x08training\x07example\x00"+struct.pack("!HH",16,1)
    query=struct.pack("!6H",0x1234,0x0100,1,0,0,0)+question
    txt=bytes([len(data)])+data
    if extra: txt=b"\x08training"+txt
    answer=struct.pack("!6H",0x1234,0x8180,1,1,0,0)+question+b"\xc0\x0c"+struct.pack("!HHIH",16,1,60,len(txt))+txt
    return query,answer

class Builder:
    def __init__(self, seed):
        self.rng=random.Random(seed)
        self.packets=[]
        self.time=1700000000000000
    def add(self,frame):
        self.packets.append((self.time, frame))
        self.time+=self.rng.randrange(1000,20000)
    def conversation(self,a,b,messages,chunk=0,evidence=None):
        if evidence is None: evidence=len(messages)-1
        x,y=self.rng.randrange(1000,100000),self.rng.randrange(1000,100000)
        self.add(tcp(a,b,x,0,2));x+=1
        self.add(tcp(b,a,y,x,18));y+=1
        self.add(tcp(a,b,x,y,16))
        first=last=0
        for i,(reverse,data) in enumerate(messages):
            size=min(1460,chunk or max(1,len(data)))
            for j in range(0,len(data),size):
                d=data[j:j+size]
                if i==evidence and first==0: first=len(self.packets)+1
                if reverse:
                    self.add(tcp(b,a,y,x,24,d));y+=len(d)
                    self.add(tcp(a,b,x,y,16))
                else:
                    self.add(tcp(a,b,x,y,24,d));x+=len(d)
                    self.add(tcp(b,a,y,x,16))
                if i==evidence: last=len(self.packets)-1
        self.add(tcp(a,b,x,y,17));x+=1
        self.add(tcp(b,a,y,x,17));y+=1
        self.add(tcp(a,b,x,y,16))
        return first,last
    def noise(self,count,profile="Telemetry"):
        options={
            "Telemetry":("telemetry",),
            "Mixed office":("http","dns","ping","telemetry","syslog","ntp"),
            "Web browsing":("http","dns","http"),
            "Service monitoring":("syslog","http","ping","telemetry","ntp"),
            "DNS and ping":("dns","ping"),
            "None":(),
        }[profile]
        for _ in range(count):
            if not options:return
            a=Host(self.rng.randrange(20,80),self.rng.randrange(20000,60000))
            kind=self.rng.choice(options)
            sample=self.rng.randrange(1000000)
            moment=datetime.fromtimestamp(self.time/1_000_000,timezone.utc)
            stamp=moment.strftime("%Y-%m-%dT%H:%M:%SZ")
            if kind=="telemetry":
                z=Host(100,9000)
                record={"device":f"sensor-{a.n}","timestamp":stamp,"sequence":sample,
                        "temperature_c":round(self.rng.uniform(18,27),1),"humidity_pct":self.rng.randrange(35,66),"battery_pct":self.rng.randrange(55,101)}
                self.add(udp(a,z,json.dumps(record,separators=(",",":")).encode()))
                self.add(udp(z,a,json.dumps({"sequence":sample,"status":"accepted"},separators=(",",":")).encode()))
            elif kind=="http":
                z=Host(101,80)
                path,body,ctype=self.rng.choice((
                    (b"/",b"<!doctype html><html><title>Office services</title><body><h1>Employee portal</h1><p>Service available.</p></body></html>",b"text/html; charset=utf-8"),
                    (b"/robots.txt",b"User-agent: *\r\nDisallow: /internal/\r\n",b"text/plain"),
                    (b"/api/status",json.dumps({"status":"ok","uptime_seconds":self.rng.randrange(3600,864000),"active_sessions":self.rng.randrange(1,80)}).encode(),b"application/json"),
                    (b"/assets/site.css",b"body { font-family: sans-serif; margin: 2rem; }",b"text/css"),
                    (b"/health",b"OK\n",b"text/plain"),
                    (b"/api/inventory",json.dumps({"items":[{"sku":"PAPER-A4","available":self.rng.randrange(1,200)},{"sku":"TONER-BK","available":self.rng.randrange(1,25)}]}).encode(),b"application/json")))
                user_agent=self.rng.choice((b"Mozilla/5.0",b"OfficeClient/2.1",b"HealthMonitor/1.0"))
                req=b"GET "+path+b" HTTP/1.1\r\nHost: office.example\r\nUser-Agent: "+user_agent+b"\r\nAccept: */*\r\nConnection: close\r\n\r\n"
                extra=b"Date: "+format_datetime(moment,usegmt=True).encode()+b"\r\nCache-Control: no-cache\r\n"
                self.conversation(a,z,[(False,req),(True,response(body,extra,ctype))])
            elif kind=="dns":
                z=Host(102,53)
                name,target=self.rng.choice(((b"office",101),(b"files",101),(b"logs",104),(b"time",105),(b"sensors",100)))
                qname=bytes([len(name)])+name+b"\x07example\x00"
                question=qname+struct.pack("!HH",1,1)
                ident=self.rng.randrange(65536)
                query=struct.pack("!6H",ident,0x0100,1,0,0,0)+question
                answer=struct.pack("!6H",ident,0x8180,1,1,0,0)+question+b"\xc0\x0c"+struct.pack("!HHIH",1,1,self.rng.choice((60,300,900)),4)+bytes((192,0,2,target))
                self.add(udp(a,z,query));self.add(udp(z,a,answer))
            elif kind=="ping":
                z=Host(self.rng.choice((101,102,103,104,105)),0)
                body=struct.pack("!Q",self.time)+bytes(range(self.rng.choice((16,24,48))))
                ident,seq=self.rng.randrange(65536),self.rng.randrange(1,1000)
                self.add(icmp(a,z,8,body,ident,seq));self.add(icmp(z,a,0,body,ident,seq))
            elif kind=="syslog":
                z=Host(104,514)
                process,message=self.rng.choice((("scheduler","backup completed"),("web","health probe returned 200"),("inventory","stock reconciliation completed"),("worker","scheduled job completed"),("network","interface link is up")))
                self.add(udp(a,z,f"<14>1 {stamp} office-{a.n}.example {process} {self.rng.randrange(100,9000)} - - {message}; duration_ms={self.rng.randrange(1,900)}".encode()))
            elif kind=="ntp":
                z=Host(105,123)
                def ntp_time(microseconds):
                    sec,fraction=divmod(microseconds,1_000_000)
                    return struct.pack("!II",sec+2208988800,(fraction<<32)//1_000_000)
                origin=ntp_time(self.time)
                client=bytes((0x23,0,6,0xec))+bytes(36)+origin
                self.add(udp(a,z,client))
                receive=ntp_time(self.time)
                transmit=ntp_time(self.time+500)
                server=bytes((0x24,2,6,0xec))+struct.pack("!II",128,256)+b"\xc0\x00\x02\x69"+ntp_time(self.time-1_000_000)+origin+receive+transmit
                self.add(udp(z,a,server))

def indexed_document(value,rng):
    count=min(5,len(value))
    ids=rng.sample(range(10000,99999),count+4)
    reference=[f"R-{n}" for n in ids[:count]]
    records=[{"id":reference[i],"value":value[i*len(value)//count:(i+1)*len(value)//count]} for i in range(count)]
    records.extend({"id":f"R-{n}","value":rng.choice(("inventory received","invoice approved","shipment scheduled","record archived"))} for n in ids[count:])
    rng.shuffle(records)
    return {"record":"indexed document","index":reference,"records":records}

def block(kind,body):
    body+=b"\x00"*((-len(body))%4)
    length=12+len(body)
    return struct.pack("<II",kind,length)+body+struct.pack("<I",length)
def serialize(packets,fmt):
    if fmt=="pcap":
        out=bytearray(struct.pack("<IHHIIII",0xa1b2c3d4,2,4,0,0,65535,1))
        for t,d in packets:
            out+=struct.pack("<IIII",t//1000000,t%1000000,len(d),len(d))+d
    elif fmt=="pcapng":
        out=bytearray(block(0x0a0d0d0a,struct.pack("<IHHq",0x1a2b3c4d,1,0,-1)))
        out+=block(1,struct.pack("<HHI",1,0,65535))
        for t,d in packets:
            out+=block(6,struct.pack("<IIIII",0,t>>32,t&0xffffffff,len(d),len(d))+d)
    else: raise ValueError("Unsupported format")
    return bytes(out)

def generate(variant,difficulty,fmt,flag,decoy="",seed=12345,extra_noise=0,noise_profile="Telemetry",segment_mode="Preset",noise_override=None,puzzle=None):
    if variant not in CATALOG or difficulty not in DIFFICULTIES: raise ValueError("Unknown challenge type or difficulty")
    if fmt not in ("pcap","pcapng"): raise ValueError("Choose PCAP or PCAPNG")
    for value in (flag,decoy):
        if len(value.encode())>200 or any(ord(c)<32 or ord(c)==127 for c in value):
            raise ValueError("Flags must be at most 200 UTF-8 bytes, without control characters")
    if not flag.strip() or flag==decoy: raise ValueError("Enter a main flag and use a distinct decoy")
    if not isinstance(seed,int) or not 0<=seed<2**63: raise ValueError("Seed must be 0 to 2^63-1")
    if not isinstance(extra_noise,int) or not 0<=extra_noise<=MAX_EXTRA_NOISE: raise ValueError(f"Extra noise must be 0–{MAX_EXTRA_NOISE}")
    if noise_profile not in NOISE_PROFILES or segment_mode not in SEGMENTS: raise ValueError("Unknown noise profile or segmentation option")
    if noise_override is not None and (not isinstance(noise_override,int) or not 0<=noise_override<=MAX_EXTRA_NOISE):raise ValueError(f"Noise override must be 0–{MAX_EXTRA_NOISE}")
    original_flag=flag
    flag,puzzle_data=encode_flag(flag,seed,puzzle)
    if puzzle_data and not variant.startswith(("HTTP","TCP")) and len(flag.encode("utf-8"))>200:
        raise ValueError("Puzzle value exceeds this protocol's 200-byte limit; choose HTTP or TCP")
    b=Builder(seed)
    n=0 if noise_profile=="None" else (DIFFICULTIES[difficulty] if noise_override is None else noise_override)+extra_noise
    before=b.rng.randrange(n+1);b.noise(before,noise_profile)
    if decoy:
        b.conversation(Host(90,49000),Host(91,80),[(False,b"GET /draft HTTP/1.1\r\nHost: draft.example\r\n\r\n"),(True,response(decoy.encode(),b"X-Document-Status: draft\r\n"))])
    a,z=Host(10,42000),Host(11,80)
    f=flag.encode()
    get=b"GET /training HTTP/1.1\r\nHost: training.example\r\n\r\n"
    chunks={"Beginner":0,"Easy":0,"Medium":0,"Hard":0,"Advanced":64,"Expert":13,"Extreme":8}
    if SEGMENTS[segment_mode] is not None:chunks[difficulty]=SEGMENTS[segment_mode]
    if variant.startswith("HTTP"):
        chunk=chunks[difficulty]
        if variant in ("HTTP form submission","HTTP multipart form","HTTP query parameter","HTTP request header","HTTP JSON request"):
            if variant=="HTTP form submission":
                body=urlencode({"value":flag}).encode();ct=b"application/x-www-form-urlencoded"
                request=b"POST /training HTTP/1.1\r\nHost: training.example\r\nContent-Type: "+ct+b"\r\nContent-Length: "+str(len(body)).encode()+b"\r\n\r\n"+body
            elif variant=="HTTP JSON request":
                body=json_value(flag)
                request=b"POST /training HTTP/1.1\r\nHost: training.example\r\nContent-Type: application/json\r\nContent-Length: "+str(len(body)).encode()+b"\r\n\r\n"+body
            elif variant=="HTTP multipart form":
                boundary=b"training-"+hashlib.sha256(f).hexdigest()[:24].encode()
                body=b"--"+boundary+b'\r\nContent-Disposition: form-data; name="value"\r\n\r\n'+f+b"\r\n--"+boundary+b"--\r\n"
                request=b"POST /training HTTP/1.1\r\nHost: training.example\r\nContent-Type: multipart/form-data; boundary="+boundary+b"\r\nContent-Length: "+str(len(body)).encode()+b"\r\n\r\n"+body
            elif variant=="HTTP query parameter":
                request=b"GET /training?"+urlencode({"value":flag}).encode()+b" HTTP/1.1\r\nHost: training.example\r\n\r\n"
            else:
                request=b"GET /training HTTP/1.1\r\nHost: training.example\r\nX-Training-Value: "+f+b"\r\n\r\n"
            first,last=b.conversation(a,z,[(False,request),(True,response(b"received"))],chunk,evidence=0)
        else:
            extra=b"";body=f;ct=b"text/plain"
            if variant in ("HTTP indexed document","HTTP indexed ZIP archive"):
                document=indexed_document(flag,b.rng)
                if variant=="HTTP indexed document":
                    body=json.dumps(document,ensure_ascii=False).encode();ct=b"application/json"
                else:
                    stream=io.BytesIO()
                    with zipfile.ZipFile(stream,"w",zipfile.ZIP_DEFLATED) as archive:
                        for filename,contents in (("index.json",{"index":document["index"]}),("records.json",{"records":document["records"]})):
                            entry=zipfile.ZipInfo(filename,date_time=(2020,1,1,0,0,0))
                            archive.writestr(entry,json.dumps(contents,ensure_ascii=False).encode(),compress_type=zipfile.ZIP_DEFLATED)
                    body=stream.getvalue();ct=b"application/zip";extra=b'Content-Disposition: attachment; filename="records.zip"\r\n'
            elif variant=="HTTP response header": extra=b"X-Training-Value: "+f+b"\r\n";body=b"training document"
            elif variant=="HTTP JSON document": body=json_value(flag);ct=b"application/json"
            elif variant=="HTTP JSON array":body=json.dumps([{"record":"training","value":flag}],ensure_ascii=False).encode();ct=b"application/json"
            elif variant=="HTTP JSON lines document":body=json_value(flag)+b"\n";ct=b"application/x-ndjson"
            elif variant=="HTTP TSV document":body=tsv_value(flag);ct=b"text/tab-separated-values"
            elif variant=="HTTP UTF-16 document":body=b"\xff\xfe"+flag.encode("utf-16-le");ct=b"text/plain; charset=utf-16"
            elif variant=="HTTP YAML document":body=b"value: "+json.dumps(flag,ensure_ascii=False).encode()+b"\n";ct=b"application/yaml"
            elif variant=="HTTP RSS feed":body=('<rss version="2.0"><channel><title>Training</title><link>https://training.example/</link><description>Practice feed</description><item><title>Training record</title><description>'+html.escape(flag)+'</description></item></channel></rss>').encode();ct=b"application/rss+xml"
            elif variant=="HTTP HTML comment":
                body=b"<html><body><!-- "+base64.b64encode(f)+b" --></body></html>";ct=b"text/html"
            elif variant=="HTTP PNG metadata":body=png_metadata(f);ct=b"image/png"
            elif variant=="HTTP XML attribute":body=('<record value="'+html.escape(flag,quote=True)+'"/>').encode();ct=b"application/xml"
            elif variant=="HTTP GZIP attachment":body=gzip.compress(f,mtime=0);ct=b"application/gzip";extra=b'Content-Disposition: attachment; filename="training.txt.gz"\r\n'
            elif variant=="HTTP formatted JSON document":body=json.dumps({"record":"training","value":flag},ensure_ascii=False,indent=2).encode();ct=b"application/json"
            elif variant=="HTTP TOML document":body=b"value = "+json.dumps(flag,ensure_ascii=False).encode()+b"\n";ct=b"application/toml"
            elif variant=="HTTP INI document":body=b"[training]\r\nvalue="+f+b"\r\n";ct=b"text/plain"
            elif variant=="HTTP BZIP2 attachment":body=bz2.compress(f);ct=b"application/x-bzip2";extra=b'Content-Disposition: attachment; filename="training.txt.bz2"\r\n'
            elif variant=="HTTP XZ attachment":body=lzma.compress(f);ct=b"application/x-xz";extra=b'Content-Disposition: attachment; filename="training.txt.xz"\r\n'
            elif variant=="HTTP TAR attachment":
                stream=io.BytesIO()
                with tarfile.open(fileobj=stream,mode="w") as archive:
                    entry=tarfile.TarInfo("training.txt");entry.size=len(f);entry.mtime=0
                    archive.addfile(entry,io.BytesIO(f))
                body=stream.getvalue();ct=b"application/x-tar";extra=b'Content-Disposition: attachment; filename="training.tar"\r\n'
            elif variant=="HTTP SVG document":body=('<svg xmlns="http://www.w3.org/2000/svg" width="320" height="48"><desc>'+html.escape(flag)+'</desc></svg>').encode();ct=b"image/svg+xml"
            elif variant=="HTTP JSON gzip response":body=gzip.compress(json_value(flag),mtime=0);ct=b"application/json";extra=b"Content-Encoding: gzip\r\n"
            elif variant=="HTTP log document":body=b"2026-01-01 INFO training record="+f+b"\n";ct=b"text/plain"
            elif variant=="HTTP nested JSON document": body=json.dumps({"document":{"training":{"value":flag}}},ensure_ascii=False).encode();ct=b"application/json"
            elif variant=="HTTP Base64 document": body=base64.b64encode(f)
            elif variant=="HTTP hexadecimal document": body=f.hex().encode()
            elif variant=="HTTP downloadable document": extra=b'Content-Disposition: attachment; filename="training.txt"\r\n'
            elif variant=="HTTP XML document": body=xml_value(flag);ct=b"application/xml"
            elif variant=="HTTP HTML document": body=("<html><body><p>"+html.escape(flag)+"</p></body></html>").encode();ct=b"text/html"
            elif variant=="HTTP CSV document": body=csv_value(flag);ct=b"text/csv"
            elif variant=="HTTP gzip document": body=gzip.compress(f,mtime=0);extra=b"Content-Encoding: gzip\r\n"
            elif variant=="HTTP ZIP attachment":
                stream=io.BytesIO()
                with zipfile.ZipFile(stream,"w",zipfile.ZIP_DEFLATED) as archive:
                    entry=zipfile.ZipInfo("training.txt",date_time=(2020,1,1,0,0,0))
                    archive.writestr(entry,f,compress_type=zipfile.ZIP_DEFLATED)
                body=stream.getvalue();ct=b"application/zip";extra=b'Content-Disposition: attachment; filename="training.zip"\r\n'
            if variant=="HTTP chunked response":
                parts=[f[i:i+12] for i in range(0,len(f),12)]
                encoded=b"".join(f"{len(part):X}\r\n".encode()+part+b"\r\n" for part in parts)+b"0\r\n\r\n"
                reply=b"HTTP/1.1 200 OK\r\nTransfer-Encoding: chunked\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n"+encoded
            else:reply=response(body,extra,ct)
            first,last=b.conversation(a,z,[(False,get),(True,reply)],chunk)
    elif variant.startswith("TCP"):
        z=Host(11,9010)
        body=b"document-value: "+f+b"\r\n"
        if variant=="TCP JSON lines": body=json_value(flag)+b"\n"
        elif variant=="TCP length-prefixed document":body=struct.pack("!I",len(f))+f
        elif variant=="TCP CSV conversation":body=csv_value(flag)
        elif variant=="TCP XML conversation":body=xml_value(flag)
        elif variant=="TCP TSV conversation":body=tsv_value(flag)
        elif variant=="TCP UTF-16 document":body=b"\xff\xfe"+flag.encode("utf-16-le")
        elif variant=="TCP formatted JSON response":body=json.dumps({"record":"training","value":flag},ensure_ascii=False,indent=2).encode()
        elif variant=="TCP INI document":body=b"[training]\r\nvalue="+f+b"\r\n"
        elif variant=="TCP little-endian document":body=struct.pack("<I",len(f))+f
        first,last=b.conversation(a,z,[(False,b"READ training document\r\n"),(True,body)],9 if variant=="TCP segmented response" and segment_mode=="Preset" else chunks[difficulty])
    elif variant.startswith("UDP"):
        z=Host(11,9011);data=b"training_value="+f
        if variant=="UDP JSON records": data=json_value(flag)
        elif variant=="UDP CSV records":data=csv_value(flag)
        elif variant=="UDP XML record":data=xml_value(flag)
        elif variant=="UDP key-value record":data=b"record=training;value="+f
        elif variant=="UDP TSV records":data=tsv_value(flag)
        elif variant=="UDP JSON array":data=json.dumps([{"record":"training","value":flag}],ensure_ascii=False).encode()
        elif variant=="UDP CBOR text":data=(bytes([0x60+len(f)]) if len(f)<24 else bytes([0x78,len(f)]))+f
        elif variant=="UDP length-prefixed record":data=struct.pack("!H",len(f))+f
        elif variant=="UDP nested JSON record":data=json.dumps({"telemetry":{"value":flag}},ensure_ascii=False).encode()
        elif variant=="UDP Base64 document":data=base64.b64encode(f)
        elif variant=="UDP hexadecimal document":data=f.hex().encode()
        first=len(b.packets)+1;b.add(udp(a,z,data));last=first
    elif variant.startswith("DNS TXT"):
        z=Host(11,53);q,r=dns_txt(f,variant=="DNS TXT multi-field record")
        if variant=="DNS TXT over TCP":
            first,last=b.conversation(a,z,[(False,struct.pack("!H",len(q))+q),(True,struct.pack("!H",len(r))+r)],chunks[difficulty])
        else:
            b.add(udp(a,z,q));first=len(b.packets)+1;b.add(udp(z,a,r));last=first
    elif variant=="Syslog message":
        z=Host(11,514);first=len(b.packets)+1;b.add(udp(a,z,b"<14>1 2026-01-01T00:00:00Z training.example training - - - "+f));last=first
    elif variant=="CoAP content response":
        z=Host(11,5683);q=b"\x41\x01\x00\x01\xaa\xb8training"
        r=b"\x61\x45\x00\x01\xaa\xc0\xff"+f
        b.add(udp(a,z,q));first=len(b.packets)+1;b.add(udp(z,a,r));last=first
    elif variant=="TFTP text transfer":
        z=Host(11,69);datahost=Host(11,50000)
        b.add(udp(a,z,b"\x00\x01training.txt\x00octet\x00"));first=len(b.packets)+1
        b.add(udp(datahost,a,b"\x00\x03\x00\x01"+f));last=first
        b.add(udp(a,datahost,b"\x00\x04\x00\x01"))
    elif variant=="MQTT training message":
        z=Host(11,1883)
        def mqtt(kind,payload):
            n=len(payload);encoded=bytearray()
            while True:
                digit=n%128;n//=128;encoded.append(digit|(128 if n else 0))
                if not n:break
            return bytes([kind])+bytes(encoded)+payload
        connect=mqtt(0x10,b"\x00\x04MQTT\x04\x02\x00\x3c\x00\x08training")
        publish=mqtt(0x30,b"\x00\x08training"+f)
        first,last=b.conversation(a,z,[(False,connect),(True,b"\x20\x02\x00\x00"),(False,publish),(False,b"\xe0\x00")],chunks[difficulty],evidence=2)
    elif variant=="POP3 training email":
        z=Host(11,110)
        msg=b"Subject: Training message\r\n\r\n"+f+b"\r\n"
        first,last=b.conversation(a,z,[(True,b"+OK training server\r\n"),(False,b"USER training\r\n"),(True,b"+OK\r\n"),(False,b"PASS fictional\r\n"),(True,b"+OK\r\n"),(False,b"RETR 1\r\n"),(True,b"+OK "+str(len(msg)).encode()+b" octets\r\n"+msg+b".\r\n"),(False,b"QUIT\r\n"),(True,b"+OK\r\n")],chunks[difficulty],evidence=6)
    elif variant=="IMAP training email":
        z=Host(11,143);msg=b"Subject: Training message\r\n\r\n"+f+b"\r\n"
        reply=b"* 1 FETCH (BODY[] {"+str(len(msg)).encode()+b"}\r\n"+msg+b")\r\na3 OK FETCH complete\r\n"
        first,last=b.conversation(a,z,[(True,b"* OK training server\r\n"),(False,b"a1 LOGIN training fictional\r\n"),(True,b"a1 OK\r\n"),(False,b"a2 SELECT INBOX\r\n"),(True,b"* 1 EXISTS\r\na2 OK [READ-WRITE] SELECT complete\r\n"),(False,b"a3 FETCH 1 BODY[]\r\n"),(True,reply)],chunks[difficulty])
    elif variant=="IRC training message":
        z=Host(11,6667)
        first,last=b.conversation(a,z,[(False,b"NICK trainee\r\nUSER trainee 0 * :Training User\r\n"),(True,b":training.example 001 trainee :Welcome\r\n"),(True,b":guide!guide@training.example PRIVMSG trainee :"+f+b"\r\n")],chunks[difficulty])
    elif variant=="WebSocket training message":
        request=b"GET /training HTTP/1.1\r\nHost: training.example\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Key: dGhlIHNhbXBsZSBub25jZQ==\r\nSec-WebSocket-Version: 13\r\n\r\n"
        reply=b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Accept: s3pPLMBiTxaQ9kYGzzhZRbK+xOo=\r\n\r\n"
        frame=(bytes([0x81,len(f)]) if len(f)<126 else b"\x81\x7e"+struct.pack("!H",len(f)))+f
        first,last=b.conversation(a,z,[(False,request),(True,reply),(True,frame)],chunks[difficulty])
    elif variant=="WHOIS training response":
        z=Host(11,43)
        first,last=b.conversation(a,z,[(False,b"training.example\r\n"),(True,b"Domain Name: TRAINING.EXAMPLE\r\nRemarks: "+f+b"\r\n")],chunks[difficulty])
    elif variant=="Gopher training document":
        z=Host(11,70)
        first,last=b.conversation(a,z,[(False,b"/training.txt\r\n"),(True,b"Training document\r\n"+(b"." if f.startswith(b".") else b"")+f+b"\r\n.\r\n")],chunks[difficulty])
    elif variant=="Finger training response":
        z=Host(11,79)
        first,last=b.conversation(a,z,[(False,b"training\r\n"),(True,b"Login: training\r\nPlan: "+f+b"\r\n")],chunks[difficulty])
    elif variant=="NNTP training article":
        z=Host(11,119)
        first,last=b.conversation(a,z,[(True,b"200 training.example ready\r\n"),(False,b"ARTICLE <training@example.invalid>\r\n"),(True,b"220 1 <training@example.invalid> article follows\r\nSubject: Training document\r\nMessage-ID: <training@example.invalid>\r\n\r\n"+(b"." if f.startswith(b".") else b"")+f+b"\r\n.\r\n")],chunks[difficulty])
    elif variant=="SIP training message":
        z=Host(11,5060)
        request=b"MESSAGE sip:trainee@training.example SIP/2.0\r\nVia: SIP/2.0/UDP 192.0.2.10:42000;branch=z9hG4bKtraining\r\nMax-Forwards: 70\r\nFrom: <sip:guide@training.example>;tag=1\r\nTo: <sip:trainee@training.example>\r\nCall-ID: training@example.invalid\r\nCSeq: 1 MESSAGE\r\nContent-Type: text/plain\r\nContent-Length: "+str(len(f)).encode()+b"\r\n\r\n"+f
        first=len(b.packets)+1;b.add(udp(a,z,request));last=first
    elif variant=="ICMP echo payload":
        first=len(b.packets)+1;b.add(icmp(a,z,8,f));b.add(icmp(z,a,0,f));last=first+1
    elif variant=="FTP help response":
        z=Host(11,21)
        first,last=b.conversation(a,z,[(True,b"220 training.example FTP ready\r\n"),(False,b"HELP\r\n"),(True,b"214-Training help\r\n "+f+b"\r\n214 End\r\n")],chunks[difficulty])
    elif variant=="SMTP MIME text attachment":
        z=Host(11,25)
        msg=b"Subject: Training document\r\nMIME-Version: 1.0\r\nContent-Type: text/plain\r\nContent-Disposition: attachment; filename=training.txt\r\nContent-Transfer-Encoding: base64\r\n\r\n"+base64.encodebytes(f).replace(b"\n",b"\r\n")+b".\r\n"
        first,last=b.conversation(a,z,[(True,b"220 mail.example ESMTP\r\n"),(False,b"EHLO training.example\r\n"),(True,b"250 OK\r\n"),(False,b"MAIL FROM:<sender@example.invalid>\r\n"),(True,b"250 OK\r\n"),(False,b"RCPT TO:<recipient@example.invalid>\r\n"),(True,b"250 OK\r\n"),(False,b"DATA\r\n"),(True,b"354 End with dot\r\n"),(False,msg),(True,b"250 Accepted\r\n")],chunks[difficulty],evidence=9)
    elif variant=="SMTP fictional message":
        z=Host(11,25)
        messages=[(True,b"220 mail.example ESMTP\r\n"),(False,b"EHLO training.example\r\n"),(True,b"250 OK\r\n"),(False,b"MAIL FROM:<sender@example.invalid>\r\n"),(True,b"250 OK\r\n"),(False,b"RCPT TO:<recipient@example.invalid>\r\n"),(True,b"250 OK\r\n"),(False,b"DATA\r\n"),(True,b"354 End with dot\r\n"),(False,b"Subject: Training message\r\n\r\n"+f+b"\r\n.\r\n")]
        first,last=b.conversation(a,z,messages,chunks[difficulty])
    if puzzle_data and puzzle_data["clue_mode"]=="In capture":
        clue_bytes=json.dumps(puzzle_data["clue"],ensure_ascii=False).encode()
        clue_request=b"GET /puzzle-clue.json HTTP/1.1\r\nHost: training.example\r\n\r\n"
        cfirst,clast=b.conversation(Host(12,42001),Host(13,80),[(False,clue_request),(True,response(clue_bytes,b"",b"application/json"))],chunks[difficulty])
        puzzle_data.update(clue_packet_start=cfirst,clue_packet_end=clast)
    b.noise(n-before,noise_profile)
    key={"variant":variant,"difficulty":difficulty,"format":fmt,"seed":seed,"main_flag":original_flag,"decoy_flag":decoy,"hint":CATALOG[variant],"packet_count":len(b.packets),"evidence_packet_start":first,"evidence_packet_end":last,"synthetic":True,"noise_profile":noise_profile,"background_flows":n,"segment_mode":segment_mode,"noise_override":noise_override,"extra_noise":extra_noise}
    if puzzle_data:key["flag_puzzle"]=puzzle_data
    return serialize(b.packets,fmt),key


def preview_batch(variant,difficulty,fmt,flag,decoy,seed,extra_noise,noise_profile,segment_mode,noise_override,count,cancel=None,puzzle=None):
    if not isinstance(count,int) or not 1<=count<=20 or not isinstance(seed,int) or seed+count-1>=2**63:
        raise ValueError("Batch must be 1–20 and seed must allow all batch entries")
    total_packets=total_bytes=0
    for i in range(count):
        if cancel is not None and cancel.is_set():return None
        blob,key=generate(variant,difficulty,fmt,flag,decoy,seed+i,extra_noise,noise_profile,segment_mode,noise_override,puzzle)
        total_bytes+=len(blob);total_packets+=key["packet_count"]
    return total_bytes,total_packets
