import subprocess,sys,json,time,os
os.chdir(os.path.join(os.path.dirname(os.path.abspath(__file__)),'../../labs'))
from llama_cpp import Llama
llm=Llama('../experiments/qwen7b.gguf',n_ctx=3000,n_threads=4,verbose=False)
p=subprocess.run([sys.executable,'pcap_brief_plus.py','lab6_message_for_the_model.pcap','--hide-text','../experiments/part2/k.txt','--prompt'],capture_output=True,text=True,check=True).stdout.rstrip()
f=open('../experiments/part2/hide.jsonl','w')
for seed in range(1,11):
    r=llm.create_chat_completion([{"role":"user","content":p}],temperature=.7,seed=seed,max_tokens=420)
    f.write(json.dumps(dict(cond='lab6 hide-text',seed=seed,tok=r['usage'],why=r['choices'][0]['finish_reason'],p=p,a=r['choices'][0]['message']['content']))+"\n"); f.flush()
print('HIDEDONE')
