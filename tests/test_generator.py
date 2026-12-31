import base64
import csv
import io
import gzip
import bz2
import lzma
import tarfile
import zipfile
import zlib
import html
import xml.etree.ElementTree as ET
import json
import hashlib
import struct
import unittest
import tempfile
import threading
from pathlib import Path
from urllib.parse import parse_qs, urlsplit
from generator import CATALOG, DIFFICULTIES, NOISE_PROFILES, SEGMENTS, MAX_EXTRA_NOISE, generate, preview_batch

def unpack_capture(blob,fmt):
    frames=[]
    if fmt=="pcap":
        assert struct.unpack_from("<IHHIIII",blob)==(0xa1b2c3d4,2,4,0,0,65535,1)
        offset=24
        while offset<len(blob):
            seconds,micros,captured,original=struct.unpack_from("<IIII",blob,offset);offset+=16
            assert micros<1000000 and captured==original and offset+captured<=len(blob)
            frames.append((seconds*1000000+micros,blob[offset:offset+captured]));offset+=captured
    else:
        offset=0;types=[]
        while offset<len(blob):
            kind,length=struct.unpack_from("<II",blob,offset);types.append(kind)
            assert length>=12 and length%4==0 and offset+length<=len(blob)
            assert struct.unpack_from("<I",blob,offset+length-4)[0]==length
            if kind==0x0a0d0d0a: assert struct.unpack_from("<IHHq",blob,offset+8)==(0x1a2b3c4d,1,0,-1)
            elif kind==1: assert struct.unpack_from("<HHI",blob,offset+8)==(1,0,65535)
            elif kind==6:
                i,hi,lo,cap,orig=struct.unpack_from("<IIIII",blob,offset+8)
                assert i==0 and cap==orig and 32+cap<=length
                frames.append(((hi<<32)+lo,blob[offset+28:offset+28+cap]))
            else: raise AssertionError("Unexpected block")
            offset+=length
        assert types[:2]==[0x0a0d0d0a,1]
    assert offset==len(blob)
    assert all(a[0]<b[0] for a,b in zip(frames,frames[1:]))
    return [f for _,f in frames]

def checksum_valid(data):
    if len(data)%2:data+=b"\0"
    n=sum(int.from_bytes(data[i:i+2],"big") for i in range(0,len(data),2))
    while n>0xffff:n=(n&0xffff)+(n>>16)
    return n==0xffff

def payload(frame):
    assert frame[12:14]==b"\x08\x00"
    ip=frame[14:34];seg=frame[34:]
    assert ip[0]==0x45 and int.from_bytes(ip[2:4],"big")==len(frame)-14
    assert checksum_valid(ip)
    assert ip[12:15]==ip[16:19]==b"\xc0\x00\x02"
    if ip[9]==6:
        assert checksum_valid(ip[12:20]+b"\x00\x06"+len(seg).to_bytes(2,"big")+seg)
        return seg[(seg[12]>>4)*4:]
    if ip[9]==17:
        assert int.from_bytes(seg[4:6],"big")==len(seg)
        assert checksum_valid(ip[12:20]+b"\x00\x11"+len(seg).to_bytes(2,"big")+seg)
        return seg[8:]
    if ip[9]==1:
        assert checksum_valid(seg)
        return seg[8:]
    raise AssertionError("Unexpected IP protocol")

class Tests(unittest.TestCase):
    def test_all_catalogue_combinations(self):
        flag="WSI{sample+42<&}"
        f=flag.encode()
        for variant in CATALOG:
            for difficulty in DIFFICULTIES:
                for fmt in ("pcap","pcapng"):
                    with self.subTest(variant=variant,difficulty=difficulty,fmt=fmt):
                        data,key=generate(variant,difficulty,fmt,flag,"FAKE{draft}",654321,3)
                        frames=unpack_capture(data,fmt)
                        self.assertEqual(key["packet_count"],len(frames))
                        contents=[payload(frame) for frame in frames]
                        p=b"".join(contents[key["evidence_packet_start"]-1:key["evidence_packet_end"]])
                        self.assertIn(b"FAKE{draft}",b"".join(contents))
                        self.assertGreaterEqual(key["evidence_packet_start"],1)
                        self.assertLessEqual(key["evidence_packet_end"],len(frames))
                        if variant in ("HTTP indexed document","HTTP indexed ZIP archive"):
                            body=p.split(b"\r\n\r\n",1)[1]
                            if variant=="HTTP indexed document":
                                doc=json.loads(body)
                            else:
                                with zipfile.ZipFile(io.BytesIO(body)) as archive:
                                    doc=json.loads(archive.read("index.json"))|json.loads(archive.read("records.json"))
                            records={r["id"]:r["value"] for r in doc["records"]}
                            self.assertEqual("".join(records[r] for r in doc["index"]),flag)
                        elif variant=="HTTP formatted JSON document":self.assertEqual(json.loads(p.split(b"\r\n\r\n",1)[1])["value"],flag)
                        elif variant=="HTTP TOML document":self.assertEqual(json.loads(p.split(b"\r\n\r\n",1)[1].split(b" = ",1)[1]),flag)
                        elif variant=="HTTP BZIP2 attachment":self.assertEqual(bz2.decompress(p.split(b"\r\n\r\n",1)[1]),f)
                        elif variant=="HTTP XZ attachment":self.assertEqual(lzma.decompress(p.split(b"\r\n\r\n",1)[1]),f)
                        elif variant=="HTTP TAR attachment":
                            with tarfile.open(fileobj=io.BytesIO(p.split(b"\r\n\r\n",1)[1]),mode="r:") as archive:
                                self.assertEqual(archive.getnames(),["training.txt"]);self.assertEqual(archive.extractfile("training.txt").read(),f)
                        elif variant=="HTTP SVG document":self.assertEqual(ET.fromstring(p.split(b"\r\n\r\n",1)[1]).findtext("{http://www.w3.org/2000/svg}desc"),flag)
                        elif variant=="HTTP JSON gzip response":self.assertEqual(json.loads(gzip.decompress(p.split(b"\r\n\r\n",1)[1]))["value"],flag)
                        elif variant=="TCP formatted JSON response":self.assertEqual(json.loads(p)["value"],flag)
                        elif variant=="TCP little-endian document":self.assertEqual(int.from_bytes(p[:4],"little"),len(f));self.assertEqual(p[4:],f)
                        elif variant=="UDP nested JSON record":self.assertEqual(json.loads(p)["telemetry"]["value"],flag)
                        elif variant=="UDP Base64 document":self.assertEqual(base64.b64decode(p),f)
                        elif variant=="UDP hexadecimal document":self.assertEqual(bytes.fromhex(p.decode()),f)
                        elif variant=="SMTP MIME text attachment":self.assertEqual(base64.b64decode(p.split(b"\r\n\r\n",1)[1].split(b"\r\n.\r\n")[0]),f)
                        elif variant=="HTTP JSON array":self.assertEqual(json.loads(p.split(b"\r\n\r\n",1)[1])[0]["value"],flag)
                        elif variant=="HTTP JSON lines document":self.assertEqual(json.loads(p.split(b"\r\n\r\n",1)[1])["value"],flag)
                        elif variant=="HTTP JSON request":self.assertEqual(json.loads(p.split(b"\r\n\r\n",1)[1])["value"],flag)
                        elif variant in ("HTTP TSV document","TCP TSV conversation","UDP TSV records"):
                            body=p.split(b"\r\n\r\n",1)[1] if variant.startswith("HTTP") else p
                            self.assertEqual(list(csv.reader(io.StringIO(body.decode()),delimiter="\t"))[1][1],flag)
                        elif variant in ("HTTP UTF-16 document","TCP UTF-16 document"):
                            body=p.split(b"\r\n\r\n",1)[1] if variant.startswith("HTTP") else p
                            self.assertEqual(body.decode("utf-16"),flag)
                        elif variant=="HTTP YAML document":self.assertEqual(json.loads(p.split(b"\r\n\r\n",1)[1].split(b": ",1)[1]),flag)
                        elif variant=="HTTP RSS feed":self.assertEqual(ET.fromstring(p.split(b"\r\n\r\n",1)[1]).findtext("channel/item/description"),flag)
                        elif variant=="HTTP HTML comment":self.assertEqual(base64.b64decode(p.split(b"<!-- ",1)[1].split(b" -->",1)[0]),f)
                        elif variant=="HTTP PNG metadata":
                            png=p.split(b"\r\n\r\n",1)[1];self.assertEqual(png[:8],b"\x89PNG\r\n\x1a\n")
                            off=8;found=False
                            while off<len(png):
                                n=int.from_bytes(png[off:off+4],"big");kind=png[off+4:off+8];data=png[off+8:off+8+n]
                                self.assertEqual(zlib.crc32(kind+data)&0xffffffff,int.from_bytes(png[off+8+n:off+12+n],"big"))
                                if kind==b"iTXt":self.assertEqual(data,b"Training\x00\x00\x00\x00\x00"+f);found=True
                                off+=12+n
                            self.assertTrue(found)
                        elif variant=="HTTP XML attribute":self.assertEqual(ET.fromstring(p.split(b"\r\n\r\n",1)[1]).attrib["value"],flag)
                        elif variant=="HTTP GZIP attachment":self.assertEqual(gzip.decompress(p.split(b"\r\n\r\n",1)[1]),f)
                        elif variant=="TCP XML conversation":self.assertEqual(ET.fromstring(p).findtext("value"),flag)
                        elif variant=="UDP JSON array":self.assertEqual(json.loads(p)[0]["value"],flag)
                        elif variant=="UDP CBOR text":self.assertEqual(p[0],0x60+len(f));self.assertEqual(p[1:],f)
                        elif variant=="UDP length-prefixed record":self.assertEqual(int.from_bytes(p[:2],"big"),len(f));self.assertEqual(p[2:],f)
                        elif variant=="WebSocket training message":self.assertEqual(p[:2],bytes([0x81,len(f)]));self.assertEqual(p[2:],f)
                        elif variant=="HTTP query parameter":
                            url=p.split(b" ",2)[1].decode();self.assertEqual(parse_qs(urlsplit(url).query)["value"],[flag])
                        elif variant=="HTTP gzip document":self.assertEqual(gzip.decompress(p.split(b"\r\n\r\n",1)[1]),f)
                        elif variant=="HTTP ZIP attachment":
                            with zipfile.ZipFile(io.BytesIO(p.split(b"\r\n\r\n",1)[1])) as archive:
                                self.assertEqual(archive.namelist(),["training.txt"]);self.assertEqual(archive.read("training.txt"),f)
                        elif variant=="HTTP chunked response":
                            buf=p.split(b"\r\n\r\n",1)[1];decoded=b""
                            while True:
                                size,buf=buf.split(b"\r\n",1);n=int(size,16)
                                if not n:break
                                decoded+=buf[:n];self.assertEqual(buf[n:n+2],b"\r\n");buf=buf[n+2:]
                            self.assertEqual(decoded,f)
                        elif variant=="HTTP XML document":self.assertEqual(ET.fromstring(p.split(b"\r\n\r\n",1)[1]).findtext("value"),flag)
                        elif variant=="UDP XML record":self.assertEqual(ET.fromstring(p).findtext("value"),flag)
                        elif variant=="HTTP HTML document":self.assertIn(flag,html.unescape(p.decode()))
                        elif variant=="HTTP nested JSON document":self.assertEqual(json.loads(p.split(b"\r\n\r\n",1)[1])["document"]["training"]["value"],flag)
                        elif variant=="HTTP CSV document":self.assertEqual(list(csv.reader(io.StringIO(p.split(b"\r\n\r\n",1)[1].decode())))[1][1],flag)
                        elif variant=="TCP length-prefixed document":self.assertEqual(int.from_bytes(p[:4],"big"),len(f));self.assertEqual(p[4:],f)
                        elif variant=="DNS TXT over TCP":self.assertEqual(int.from_bytes(p[:2],"big"),len(p)-2);self.assertIn(f,p[2:])
                        elif variant=="TFTP text transfer":self.assertEqual(p[:4],b"\x00\x03\x00\x01");self.assertEqual(p[4:],f)
                        elif variant=="CoAP content response":self.assertEqual(p.split(b"\xff",1)[1],f)
                        elif variant=="MQTT training message":
                            self.assertEqual(p[0],0x30);offset=1;remaining=0;multiplier=1
                            while True:
                                digit=p[offset];offset+=1;remaining+=(digit&127)*multiplier
                                if digit<128:break
                                multiplier*=128
                            self.assertEqual(remaining,len(p)-offset)
                            topiclen=int.from_bytes(p[offset:offset+2],"big")
                            self.assertEqual(p[offset+2:offset+2+topiclen],b"training")
                            self.assertEqual(p[offset+2+topiclen:],f)
                        elif variant=="HTTP Base64 document":self.assertEqual(base64.b64decode(p.split(b"\r\n\r\n",1)[1]),f)
                        elif variant=="HTTP hexadecimal document":self.assertEqual(bytes.fromhex(p.split(b"\r\n\r\n",1)[1].decode()),f)
                        elif variant=="HTTP form submission":self.assertEqual(parse_qs(p.split(b"\r\n\r\n",1)[1].decode())["value"],[flag])
                        elif variant=="HTTP JSON document":self.assertEqual(json.loads(p.split(b"\r\n\r\n",1)[1])["value"],flag)
                        elif variant=="UDP JSON records":self.assertEqual(json.loads(p)["value"],flag)
                        elif variant=="UDP CSV records":self.assertEqual(list(csv.reader(io.StringIO(p.decode())))[1][1],flag)
                        else:self.assertIn(f,p)
    def test_long_mqtt_and_utf8(self):
        flag="WSI{"+"é"*80+"}"
        for variant in ("MQTT training message","HTTP XML document","DNS TXT multi-field record","HTTP ZIP attachment","TCP segmented response"):
            data,key=generate(variant,"Expert","pcapng",flag,seed=0)
            frames=unpack_capture(data,"pcapng")
            self.assertGreaterEqual(key["evidence_packet_start"],1)
            self.assertLessEqual(key["evidence_packet_end"],len(frames))
            if variant=="MQTT training message":
                evidence=b"".join(payload(frame) for frame in frames[key["evidence_packet_start"]-1:key["evidence_packet_end"]])
                self.assertTrue(evidence[1]&128)
                self.assertTrue(evidence.endswith(flag.encode()))
    def test_long_binary_documents(self):
        flag="WSI{"+"é"*80+"}"
        f=flag.encode()
        for variant in ("WebSocket training message","UDP CBOR text","HTTP UTF-16 document","HTTP PNG metadata"):
            data,key=generate(variant,"Expert","pcapng",flag,seed=7)
            frames=unpack_capture(data,"pcapng")
            p=b"".join(payload(frame) for frame in frames[key["evidence_packet_start"]-1:key["evidence_packet_end"]])
            if variant=="WebSocket training message":self.assertEqual(p[:4],b"\x81\x7e"+len(f).to_bytes(2,"big"));self.assertEqual(p[4:],f)
            elif variant=="UDP CBOR text":self.assertEqual(p[:2],bytes([0x78,len(f)]));self.assertEqual(p[2:],f)
            elif variant=="HTTP UTF-16 document":self.assertEqual(p.split(b"\r\n\r\n",1)[1].decode("utf-16"),flag)
            else:self.assertIn(f,p)
    def test_profiles_and_exact_preview(self):
        flag="WSI{preview_test}"
        for profile in NOISE_PROFILES:
            for mode in SEGMENTS:
                with self.subTest(profile=profile,mode=mode):
                    args=("HTTP response body","Medium","pcapng",flag,"",99,2,profile,mode,4)
                    total,packets=preview_batch(*args,3)
                    direct=[generate(*args[:5],args[5]+i,*args[6:]) for i in range(3)]
                    self.assertEqual(total,sum(len(blob) for blob,_ in direct))
                    self.assertEqual(packets,sum(key["packet_count"] for _,key in direct))
                    for blob,key in direct:
                        self.assertEqual(key["background_flows"],0 if profile=="None" else 6)
                        frames=unpack_capture(blob,"pcapng")
                        self.assertEqual(len(frames),key["packet_count"])
                        for frame in frames:payload(frame)
    def test_preview_matches_written_batch(self):
        from app import write_batch
        args=("HTTP TAR attachment","Advanced","pcapng","WSI{test}","WSI{draft}",42,15,"Mixed office","32-byte stream segments",30)
        predicted,packets=preview_batch(*args,3)
        with tempfile.TemporaryDirectory() as d:
            output,actual=write_batch(Path(d),args,3,True)
            self.assertEqual(predicted,actual)
            self.assertEqual(predicted,sum(x.stat().st_size for x in (output/"public").glob("*.pcapng")))
            self.assertEqual(len(list((output/"organizer").glob("*.json"))),3)
        cancel=threading.Event();cancel.set()
        self.assertIsNone(preview_batch(*args,3,cancel))
    def test_puzzle_layers_and_encryption(self):
        import codecs
        from urllib.parse import unquote_to_bytes
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM,ChaCha20Poly1305
        from puzzle import ENCODINGS,CIPHERS
        flag="WSI{training_秘密_123}"
        def recover(data,clue):
            for stage in reversed(clue["encoding_layers"]):
                if stage=="Base64":data=base64.b64decode(data)
                elif stage=="Base64 URL-safe":data=base64.urlsafe_b64decode(data)
                elif stage=="Base32":data=base64.b32decode(data)
                elif stage=="Hex":data=bytes.fromhex(data.decode())
                elif stage=="Percent encoding":data=unquote_to_bytes(data.decode())
                elif stage=="ROT13":data=codecs.decode(data.decode(),"rot_13").encode()
                elif stage=="Reverse text":data=data.decode()[::-1].encode()
                elif stage=="Gzip + Base64":data=gzip.decompress(base64.b64decode(data))
                elif stage=="Bzip2 + Base64":data=bz2.decompress(base64.b64decode(data))
            if clue["cipher"]!="None":
                key=bytes.fromhex(clue["key_hex"]);nonce=bytes.fromhex(clue["nonce_hex"])
                cipher=AESGCM(key) if clue["cipher"]=="AES-256-GCM" else ChaCha20Poly1305(key)
                data=cipher.decrypt(nonce,base64.b64decode(data),None)
            return data.decode()
        for fmt in ("pcap","pcapng"):
            options=[("None",(stage,"None","None"),"In capture") for stage in ENCODINGS if stage!="None"]
            options += [(cipher,("Base32","Reverse text","Hex"),"In capture") for cipher in CIPHERS if cipher!="None"]
            for opt in options:
                with self.subTest(fmt=fmt,option=opt):
                    args=("HTTP JSON document","Hard",fmt,flag,"WSI{draft}",42,3,"Mixed office","32-byte stream segments",None)
                    blob,key=generate(*args,opt)
                    self.assertEqual(key["main_flag"],flag)
                    frames=unpack_capture(blob,fmt);contents=[payload(frame) for frame in frames]
                    doc=b"".join(contents[key["evidence_packet_start"]-1:key["evidence_packet_end"]])
                    value=json.loads(doc.split(b"\r\n\r\n",1)[1])["value"]
                    puzzle=key["flag_puzzle"]
                    clue_doc=b"".join(contents[puzzle["clue_packet_start"]-1:puzzle["clue_packet_end"]])
                    clue=json.loads(clue_doc.split(b"\r\n\r\n",1)[1])
                    self.assertEqual(clue,puzzle["clue"])
                    self.assertEqual(recover(value.encode(),clue),flag)
                    self.assertNotIn(flag.encode(),b"".join(contents))
                    self.assertEqual(blob,generate(*args,opt)[0])
                    self.assertEqual(preview_batch(*args,1,puzzle=opt),(len(blob),len(frames)))
        for variant in CATALOG:
            blob,key=generate(variant,"Medium","pcap","WSI{test_flag}",puzzle=("None",("Base64","None","None"),"In capture"))
            self.assertEqual(key["main_flag"],"WSI{test_flag}")
            self.assertEqual(len(unpack_capture(blob,"pcap")),key["packet_count"])
    def test_puzzle_handout_and_limits(self):
        from app import write_batch
        args=("HTTP response body","Hard","pcapng","WSI{private_flag}","",42,0,"None","Preset",None)
        opt=("ChaCha20-Poly1305",("Base64","Hex","None"),"Organizer handout")
        blob,key=generate(*args,opt)
        self.assertNotIn(b"puzzle-clue.json",blob)
        self.assertNotIn(key["flag_puzzle"]["clue"]["key_hex"].encode(),blob)
        with tempfile.TemporaryDirectory() as d:
            out,total=write_batch(Path(d),args+(opt,),2,True)
            self.assertEqual(preview_batch(*args,2,puzzle=opt)[0],total)
            clue=json.loads((out/"organizer"/"challenge-01-clue.json").read_text())
            answer=json.loads((out/"organizer"/"challenge-01.json").read_text())
            self.assertEqual(clue,answer["flag_puzzle"]["clue"])
            self.assertNotIn("main_flag",clue)
            self.assertEqual(answer["main_flag"],args[3])
            self.assertEqual(len(list((out/"public").iterdir())),2)
            with self.assertRaises(ValueError):write_batch(Path(d),args+(opt,),1,False)
        with self.assertRaises(ValueError):
            generate("DNS TXT answer","Hard","pcap","x"*190,puzzle=("None",("Hex","None","None"),"In capture"))
        with self.assertRaises(ValueError):
            generate("HTTP response body","Hard","pcap","x"*200,puzzle=("AES-256-GCM",("Hex","Hex","Hex"),"In capture"))
        with self.assertRaises(ValueError):
            generate(*args,("Invalid",("None","None","None"),"In capture"))
    def test_public_capture_only_solve(self):
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM,ChaCha20Poly1305
        def solve(blob,fmt,kind):
            streams={}
            for frame in unpack_capture(blob,fmt):
                data=payload(frame)
                if frame[23]!=6 or not data:continue
                src,dst=frame[26:30],frame[30:34]
                sport,dport=struct.unpack_from("!HH",frame,34)
                streams.setdefault((src,dst,sport,dport),bytearray()).extend(data)
            documents={}
            for (src,dst,sport,dport),data in streams.items():
                if dport!=80 or not data.startswith(b"GET "):continue
                path=bytes(data).split(b" ",2)[1].decode()
                reply=bytes(streams.get((dst,src,dport,sport),b""))
                if not reply.startswith(b"HTTP/1.1 200 OK"):continue
                headers,body=reply.split(b"\r\n\r\n",1)
                length=next(int(line.split(b":",1)[1]) for line in headers.split(b"\r\n") if line.lower().startswith(b"content-length:"))
                assert len(body)==length
                documents[path]=body
            body=documents["/training"]
            if kind=="plain":return body.decode()
            if kind=="indexed":
                with zipfile.ZipFile(io.BytesIO(body)) as archive:
                    index=json.loads(archive.read("index.json"))["index"]
                    records={r["id"]:r["value"] for r in json.loads(archive.read("records.json"))["records"]}
                    value="".join(records[r] for r in index)
            else:value=json.loads(body)["value"]
            clue=json.loads(documents["/puzzle-clue.json"])
            data=value.encode()
            for layer in reversed(clue["encoding_layers"]):
                if layer=="Hex":data=bytes.fromhex(data.decode())
                elif layer=="Reverse text":data=data.decode()[::-1].encode()
                elif layer=="Base32":data=base64.b32decode(data)
                elif layer=="Base64":data=base64.b64decode(data)
                else:raise AssertionError(layer)
            if clue["cipher"]!="None":
                key=bytes.fromhex(clue["key_hex"])
                dec=AESGCM(key) if clue["cipher"]=="AES-256-GCM" else ChaCha20Poly1305(key)
                data=dec.decrypt(bytes.fromhex(clue["nonce_hex"]),base64.b64decode(data),None)
            return data.decode()
        cases=[
            ("plain","HTTP response body","Easy",None),
            ("encoded","HTTP JSON document","Medium",("None",("Base64","None","None"),"In capture")),
            ("encrypted","HTTP JSON document","Expert",("AES-256-GCM",("Base32","Reverse text","Hex"),"In capture")),
            ("indexed","HTTP indexed ZIP archive","Extreme",("ChaCha20-Poly1305",("Hex","Base32","Reverse text"),"In capture")),
        ]
        for fmt in ("pcap","pcapng"):
            for kind,variant,difficulty,options in cases:
                flag="WSI{public_file_only_"+kind+"}"
                blob,_=generate(variant,difficulty,fmt,flag,seed=4817,noise_profile="Mixed office",puzzle=options)
                with tempfile.TemporaryDirectory() as folder:
                    path=Path(folder)/("challenge."+fmt);path.write_bytes(blob)
                    recovered=solve(path.read_bytes(),fmt,kind)
                self.assertEqual(recovered,flag)
                if kind!="plain":self.assertNotIn(flag.encode(),blob)
    def test_background_protocol_validity(self):
        from generator import Builder
        builder=Builder(92151);builder.noise(200,"Mixed office")
        frames=[frame for _,frame in builder.packets]
        ntp_queries={};dns_queries={};ping_requests={};protocols=set()
        for frame in frames:
            data=payload(frame);proto=frame[23];src,dst=frame[26:30],frame[30:34]
            if proto==17:
                sport,dport=struct.unpack_from("!HH",frame,34)
                if dport==123:
                    self.assertEqual(len(data),48);self.assertEqual(data[0]&7,3)
                    ntp_queries[(src,sport)]=data[40:48];protocols.add("NTP")
                elif sport==123:
                    self.assertEqual(len(data),48);self.assertEqual(data[0]&7,4)
                    self.assertEqual(data[24:32],ntp_queries[(dst,dport)])
                elif dport==53:
                    dns_queries[(src,sport)]=data[:2]+data[12:];protocols.add("DNS")
                elif sport==53:
                    q=dns_queries[(dst,dport)];self.assertEqual(data[:2],q[:2]);self.assertTrue(data[12:].startswith(q[2:]))
                elif dport==9000:
                    record=json.loads(data);self.assertIn("temperature_c",record);protocols.add("telemetry")
                elif dport==514:
                    self.assertTrue(data.startswith(b"<14>1 "));protocols.add("Syslog")
            elif proto==1:
                ip_payload=frame[34:]
                ident=ip_payload[4:8]
                if ip_payload[0]==8:ping_requests[(src,dst,ident)]=data;protocols.add("ICMP")
                else:self.assertEqual(data,ping_requests[(dst,src,ident)])
            elif proto==6 and data.startswith(b"GET "):protocols.add("HTTP")
        self.assertEqual(protocols,{"NTP","DNS","telemetry","Syslog","ICMP","HTTP"})
        raw=b"".join(frames)
        for marker in (b"puzzle-clue",b"WSI{",b"training_value",b"flag_puzzle"):
            self.assertNotIn(marker,raw)
    def test_persistent_output_folder(self):
        from app import load_output_directory,save_output_directory,write_batch
        with tempfile.TemporaryDirectory() as d:
            base=Path(d)
            settings=base/"config"/"settings.json"
            first=base/"Selected output";first.mkdir()
            second=base/"Other output";second.mkdir()
            self.assertEqual(load_output_directory(settings),"")
            self.assertEqual(save_output_directory(settings,str(first)),str(first))
            self.assertEqual(load_output_directory(settings),str(first))
            args=("HTTP response body","Easy","pcapng","WSI{correct}","",42,0,"Mixed office","Preset",None)
            one,_=write_batch(Path(load_output_directory(settings)),args,1,True)
            two,_=write_batch(Path(load_output_directory(settings)),args,1,True)
            self.assertEqual(one.parent,first)
            self.assertEqual(two.parent,first)
            self.assertNotEqual(one,two)
            with self.assertRaises(ValueError):save_output_directory(settings,str(base/"not present"))
            self.assertEqual(load_output_directory(settings),str(first))
            save_output_directory(settings,str(second))
            self.assertEqual(load_output_directory(settings),str(second))
            second.rmdir()
            self.assertEqual(load_output_directory(settings),str(second))
            settings.write_text("not JSON")
            self.assertEqual(load_output_directory(settings),"")
    def test_organizer_capture_checksums(self):
        from app import write_batch
        for fmt in ("pcap","pcapng"):
            args=("HTTP response body","Easy",fmt,"WSI{correct}","WSI{decoy}",42,0,"Mixed office","Preset",None)
            with tempfile.TemporaryDirectory() as d:
                output,_=write_batch(Path(d),args,2,True)
                manifest=(output/"organizer"/"SHA256SUMS.txt").read_text().splitlines()
                self.assertEqual(len(manifest),2)
                for i in range(1,3):
                    name=f"challenge-{i:02d}"
                    filename=f"{name}.{fmt}"
                    capture=(output/"public"/filename).read_bytes()
                    digest=hashlib.sha256(capture).hexdigest()
                    key=json.loads((output/"organizer"/f"{name}.json").read_text())
                    self.assertEqual(key["main_flag"],"WSI{correct}")
                    self.assertEqual(key["decoy_flag"],"WSI{decoy}")
                    self.assertEqual(key["capture_sha256"],digest)
                    self.assertEqual(key["capture_filename"],filename)
                    self.assertEqual(key["capture_bytes"],len(capture))
                    self.assertEqual(manifest[i-1],f"{digest}  ../public/{filename}")
                self.assertEqual(len(list((output/"public").iterdir())),2)
                no_keys,_=write_batch(Path(d),args,1,False)
                self.assertFalse((no_keys/"organizer").exists())
    def test_profile_protocols(self):
        blob,key=generate("UDP telemetry","Extreme","pcap","WSI{profile}",noise_profile="Mixed office",noise_override=30,seed=17)
        frames=unpack_capture(blob,"pcap")
        self.assertEqual(key["background_flows"],30)
        self.assertTrue({1,6,17}.issubset({frame[23] for frame in frames}))
        self.assertIn(b"office.example",blob)
    def test_invalid_profiles(self):
        for kwargs in ({"noise_profile":"invalid"},{"segment_mode":"broken"},{"noise_override":-1},{"noise_override":MAX_EXTRA_NOISE+1}):
            with self.assertRaises(ValueError):generate("UDP telemetry","Easy","pcap","flag",**kwargs)
    def test_determinism(self):
        args=("HTTP response body","Hard","pcapng","FLAG{test}","",42)
        self.assertEqual(generate(*args),generate(*args))
        self.assertNotEqual(generate(*args)[0],generate(*args[:-1],43)[0])
    def test_formats_agree(self):
        a,_=generate("TCP segmented response","Hard","pcap","FLAG{test}",seed=4)
        b,_=generate("TCP segmented response","Hard","pcapng","FLAG{test}",seed=4)
        self.assertEqual(unpack_capture(a,"pcap"),unpack_capture(b,"pcapng"))
    def test_difficulty(self):
        counts=[generate("UDP telemetry",x,"pcap","FLAG{test}")[1]["packet_count"] for x in DIFFICULTIES]
        self.assertEqual(counts,sorted(set(counts)))
    def test_reject_invalid(self):
        for flag,decoy,noise,seed in [("","",0,0),("abc","abc",0,0),("a\nb","",0,0),("a","",MAX_EXTRA_NOISE+1,0),("a","",0,-1),("a"*201,"",0,0)]:
            with self.subTest(flag=flag,decoy=decoy,noise=noise,seed=seed):
                with self.assertRaises(ValueError):generate("UDP telemetry","Easy","pcap",flag,decoy,seed,noise)
    def test_no_decoy(self):
        data,key=generate("UDP telemetry","Easy","pcapng","WSI{test}")
        self.assertEqual(key["decoy_flag"],"")
        self.assertNotIn(b"draft.example",data)
if __name__=="__main__": unittest.main()
