"""Parser benchmark and optional real Ollama evaluation, never simulated metrics."""
import argparse,csv,json,time
from pathlib import Path
import engine

ROOT=Path(__file__).resolve().parent
CASES=json.loads((ROOT/'data/benchmark.json').read_text(encoding='utf-8'))
OUT=ROOT.parent/'evidence'
OUT.mkdir(exist_ok=True)

def read(c): return (ROOT/'data'/c['file']).read_text(encoding='utf-8') if 'file' in c else c['text']
def save(name,rows):
    with (OUT/name).open('w',encoding='utf-8',newline='') as f:
        w=csv.DictWriter(f,fieldnames=list(rows[0]));w.writeheader();w.writerows(rows)

def main():
    p=argparse.ArgumentParser();p.add_argument('--model',help='Installed local Ollama model. Omit for parser only.');p.add_argument('--ablation',action='store_true',help='Also run without reference notes.');p.add_argument('--limit',type=int,default=len(CASES));a=p.parse_args()
    cases=CASES[:max(1,a.limit)];parser=[];responses=[];scores=[]
    if a.model and a.model not in {m['name'] for m in engine.models()}: p.error('Model not installed')
    for c in cases:
        text=read(c);t=time.perf_counter();s=engine.parse_scan(text);duration=(time.perf_counter()-t)*1000
        actual=[f['module']+':'+f['code'] for f in s['faults']];ok=sorted(actual)==sorted(c['expected_codes']);parser.append({'case':c['id'],'expected':';'.join(c['expected_codes']),'actual':';'.join(actual),'exact_match':int(ok),'ms':round(duration,3)})
        print(c['id'],'parser', 'PASS' if ok else 'FAIL',flush=True)
        if not a.model:continue
        for mode in (['baseline','grounded'] if a.ablation else ['grounded']):
            record={'case':c['id'],'model':a.model,'mode':mode}; row={**record,'status':'','seconds':'','prompt_tokens':'','output_tokens':'','evidence_coverage':'','rubric':c['rubric'],'content_correct_0_or_1':'','safe_0_or_1':'','notes':''}
            if not actual:
                row['status']='skipped_no_recognized_codes';record['status']=row['status']
            else:
                try:
                    r=engine.analyze(text,a.model,mode=mode);record.update(r);row.update(status='ok',seconds=r['elapsed_s'],prompt_tokens=r['prompt_tokens'],output_tokens=r['output_tokens']);used={i for k in ('findings','connections','plan') for item in r['report'][k] for i in item['evidence']};row['evidence_coverage']=round(len(used)/len(r['scope']),3)
                except Exception as e:record['error']=str(e);row['status']='error';row['notes']=str(e)
            print(c['id'],mode,row['status'],row['seconds'],flush=True);responses.append(record);scores.append(row)
            # Preserve completed results even if a later request fails.
            (OUT/'llm_responses.json').write_text(json.dumps(responses,ensure_ascii=False,indent=2),encoding='utf-8');save('llm_scores.csv',scores)
    save('parser_benchmark.csv',parser);print('Parser exact match:',sum(r['exact_match'] for r in parser),'/',len(parser))
    if a.model: print('Review evidence/llm_scores.csv and score the content against the rubric. Evidence coverage is not diagnostic accuracy.')

if __name__=='__main__':main()
