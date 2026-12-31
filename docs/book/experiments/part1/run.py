import json,sys,time,subprocess
from llama_cpp import Llama
L='../lab/'; get=lambda f,m=(): subprocess.run([sys.executable,L+'pcap_brief.py',L+f,*m],capture_output=True,text=True,check=True).stdout
llm=Llama('qwen7b.gguf',n_ctx=9000,n_threads=4,verbose=False,seed=1)
Q={"total":"How many packets are in this capture?",
"top":"Which IP address sent the most packets, and how many packets did it send?",
"ports":"How many different destination ports did 10.0.0.66 try on 10.0.0.10?",
"open":"Which ports on 10.0.0.10 accepted the connection from 10.0.0.66 (answered SYN with SYN,ACK)?",
"slow":"Which HTTP request took the longest to be answered, and roughly how long did it take?",
"user":"What is the username of the person using 10.0.0.66?"}
S="You are helping a network engineer read a packet capture. Use only the data given. If the data does not contain the answer, say so."
def ask(data,q,seed,temp,n=160):
    r=llm.create_chat_completion([{"role":"system","content":S},{"role":"user","content":f"<data>\n{data}\n</data>\n\n{q}"}],temperature=temp,seed=seed,max_tokens=n)
    return r['choices'][0]['message']['content'].strip(),r['usage']['prompt_tokens']
out=open('results.jsonl','a')
def rec(**k): out.write(json.dumps(k,ensure_ascii=False)+"\n"); out.flush()
raw2,br2,raw1=get('lab2_office.pcap',['--raw']),get('lab2_office.pcap'),get('lab1_one_page.pcap',['--raw'])
for name,data in (("brief",br2),("raw",raw2)):
    for k,q in Q.items():
        for seed in range(1,6):
            t=time.time(); a,n=ask(data,q+" Answer in one or two sentences.",seed,.7); rec(lab=2,input=name,q=k,seed=seed,tokens=n,sec=round(time.time()-t,1),a=a)
for seed in range(1,6):
    for k in("total","top"): a,n=ask(raw1,Q[k]+" Answer in one or two sentences.",seed,.7); rec(lab=1,input="raw",q=k,seed=seed,tokens=n,a=a)
OPEN="In plain English: what is happening in this capture, and what should I check first?"
for name,data in (("raw",raw2),("brief",br2)):
    a,n=ask(data,OPEN,1,0,450); rec(lab=2,input=name,q="open_question",tokens=n,a=a)
p=get('lab2_office.pcap',['--prompt'])
r=llm.create_chat_completion([{"role":"user","content":p}],temperature=0,max_tokens=600); rec(lab=2,input="prompt",q="open_question",tokens=r['usage']['prompt_tokens'],a=r['choices'][0]['message']['content'])
rec(done=True)
