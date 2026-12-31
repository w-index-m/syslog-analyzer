# ch7: same six questions as ch2, but the model can call the read-only tools
import sys,json,time,re,os,types
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)),'../../labs')); sys.path.insert(0,'.')
class F:                                   # stand-in for FastMCP so the very same tool functions run in-process
    def __init__(s,*a): pass
    def tool(s): return lambda f:f
for n in ('mcp','mcp.server','mcp.server.fastmcp'): sys.modules[n]=types.ModuleType(n)
sys.modules['mcp.server.fastmcp'].FastMCP=F; sys.argv=['x','.']
import pcap_tools as T
from llama_cpp import Llama
llm=Llama('../experiments/qwen7b.gguf',n_ctx=8000,n_threads=4,verbose=False)
def spec(f,props,req): return {"type":"function","function":{"name":f.__name__,"description":f.__doc__,"parameters":{"type":"object","properties":props,"required":req}}}
S,I={"type":"string"},{"type":"integer"}
TOOLS=[spec(T.list_captures,{},[]),spec(T.overview,{"name":S},["name"]),spec(T.packets,{"name":S,"host":S,"port":I,"start":I},["name"])]
FN={f.__name__:f for f in (T.list_captures,T.overview,T.packets)}
Q=dict(total="How many packets are in the capture?",top="Which host sent the most packets, and how many did it send?",ports="How many different ports did 10.0.0.66 try on 10.0.0.10?",
 open="Which ports on 10.0.0.10 accepted the connection from 10.0.0.66?",slow="Which HTTP request took the longest to get a response, and how long did it take?",user="What is the username of the person using 10.0.0.66?")
P='../experiments/part2/tools.jsonl'; open(P,'a').close(); done={(r['q'],r['seed']) for r in map(json.loads,open(P))}; f=open(P,'a')
for seed in range(1,6):
    for k,q in Q.items():
        if (k,seed) in done: continue
        t=time.time(); calls=[]; m=[{"role":"system","content":"You help a network engineer read packet captures. Use the tools to get facts. Do not guess. If the tools do not give the answer, say so."},{"role":"user","content":f"Look at lab2_office.pcap. {q}"}]
        for _ in range(5):
            r=llm.create_chat_completion(m,tools=TOOLS,temperature=.7,seed=seed,max_tokens=300); a=r['choices'][0]['message'].get('content') or ''
            c=re.findall(r'<tool_call>\s*(\{.*?\})\s*</tool_call>',a,re.S)
            if not c: break
            m.append({"role":"assistant","content":a})
            for x in c:
                try: d=json.loads(x); out=FN[d['name']](**d.get('arguments',{}))
                except Exception as e: d=x; out='Error: '+str(e)
                calls.append(d); m.append({"role":"tool","content":out[:6000]})
        f.write(json.dumps(dict(q=k,seed=seed,calls=calls,a=a,sec=round(time.time()-t)))+"\n"); f.flush()
print('TOOLSDONE')
