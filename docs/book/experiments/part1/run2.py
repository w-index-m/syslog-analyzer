import subprocess,sys,json,time
from llama_cpp import Llama
llm=Llama('qwen7b.gguf',n_ctx=2000,n_threads=4,verbose=False)
f=open('prompt4.jsonl','w')
for lab in('lab1_one_page','lab2_office'):
    p=subprocess.run([sys.executable,'../lab/pcap_brief.py',f'../lab/{lab}.pcap','--prompt'],capture_output=True,text=True,check=True).stdout
    for seed in (1,2,3,4,5):
        r=llm.create_chat_completion([{"role":"user","content":p}],temperature=.7,seed=seed,max_tokens=650)
        f.write(json.dumps(dict(lab=lab,seed=seed,tok=r['usage'],a=r['choices'][0]['message']['content']))+"\n"); f.flush()
