import sys,random,dpkt; sys.path.insert(0,__import__('os').path.join(__import__('os').path.dirname(__import__('os').path.abspath(__file__)),'../../../../test_pcaps'))
import scenarios as s
from dpkt.tcp import TH_SYN as S,TH_ACK as A,TH_RST as R
O=sys.argv[1]; T=s.T0; rnd=random.Random(7)
def page(pk,t,cli,srv,sp,path,wait,host="www.example.com",code=200,reason="OK",size=600,method="GET"):
    f=s.Flow(pk,t,cli,srv,sp,80,step=.012).handshake().c2s(s.http_req(method,path,host))
    f.t+=wait-.012 if wait>.012 else 0
    f.s2c(s.http_resp(code,reason,b"x"*size)); return f.close().t
def look(pk,t,cli,n,i,ip):
    pk.append((t,s.udp(cli,"10.0.0.53",40000+i,53,s.dns_query(n,i)))); pk.append((t+.008,s.udp("10.0.0.53",cli,53,40000+i,s.dns_answer(n,i,ip))))
    return t+.02
a=[]; page(a,look(a,T,"10.0.0.5","www.example.com",1,"203.0.113.20"),"10.0.0.5","203.0.113.20",51000,"/",.045)
open(O+'/lab1_one_page.pcap','wb').write(s.write_pcap(a))
b=[]; t=T+.0
for i,(p,w) in enumerate([("/",.05),("/static/app.js",.03),("/products",.08),("/reports/monthly",2.4),("/news",.06)]):
    t=look(b,t,"10.0.0.5","www.example.com",i+1,"203.0.113.20") if i in(0,3) else t
    t=page(b,t,"10.0.0.5","203.0.113.20",51000+i,p,w)+1.1+rnd.random()
t=T+.7
for i,(p,w) in enumerate([("/api/items",.04),("/api/items/7",.05),("/api/orders",.09),("/api/stock",.04)]):
    t=look(b,t,"10.0.0.8","api.example.net",i+20,"203.0.113.30") if i in(0,2) else t
    t=page(b,t,"10.0.0.8","203.0.113.30",52000+i,p,w,"api.example.net",*( (404,"Not Found") if i==1 else (200,"OK")))+1.4+rnd.random()
t=T+3.1                                     # 10.0.0.66 tries 24 ports on 10.0.0.10
for i,p in enumerate([21,22,23,25,53,80,110,111,135,139,143,389,443,445,993,1433,1521,3306,3389,5432,5900,6379,8080,8443]):
    t+=.03+rnd.random()*.02; sp=43000+i
    b.append((t,s.raw_tcp("10.0.0.66","10.0.0.10",sp,p,S,7000+i)))
    if p in(22,443):
        b.append((t+.001,s.raw_tcp("10.0.0.10","10.0.0.66",p,sp,S|A,9000,7001+i))); b.append((t+.002,s.raw_tcp("10.0.0.66","10.0.0.10",sp,p,R,7001+i)))
    elif p not in(3389,5900,1433): b.append((t+.001,s.raw_tcp("10.0.0.10","10.0.0.66",p,sp,R|A,0,7001+i)))
open(O+'/lab2_office.pcap','wb').write(s.write_pcap(b))
