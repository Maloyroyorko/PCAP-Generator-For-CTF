import base64
import csv
import io
import gzip
import zipfile
import zlib
import html
import xml.etree.ElementTree as ET
import json
import struct
import unittest
from urllib.parse import parse_qs, urlsplit
from generator import CATALOG, DIFFICULTIES, generate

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
                        if variant=="HTTP JSON array":self.assertEqual(json.loads(p.split(b"\r\n\r\n",1)[1])[0]["value"],flag)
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
        for flag,decoy,noise,seed in [("","",0,0),("abc","abc",0,0),("a\nb","",0,0),("a","",501,0),("a","",0,-1),("a"*201,"",0,0)]:
            with self.subTest(flag=flag,decoy=decoy,noise=noise,seed=seed):
                with self.assertRaises(ValueError):generate("UDP telemetry","Easy","pcap",flag,decoy,seed,noise)
    def test_no_decoy(self):
        data,key=generate("UDP telemetry","Easy","pcapng","WSI{test}")
        self.assertEqual(key["decoy_flag"],"")
        self.assertNotIn(b"draft.example",data)
if __name__=="__main__": unittest.main()
