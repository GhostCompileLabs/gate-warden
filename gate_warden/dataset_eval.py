"""Evaluate screening alone on a labeled public holdout split.

No model calls, no execution of dataset text, no raw examples in the report.
"""
import argparse
import hashlib
import json
from collections import Counter
from pathlib import Path
import httpx
from .security import findings

DATASET="deepset/prompt-injections"
URL="https://datasets-server.huggingface.co/rows"

def fetch_rows(split="test"):
    rows=[]
    with httpx.Client(timeout=30,follow_redirects=True) as client:
        for offset in range(0,10000,100):
            response=client.get(URL,params={"dataset":DATASET,"config":"default","split":split,"offset":offset,"length":100})
            response.raise_for_status()
            payload=response.json()
            batch=payload["rows"]
            rows.extend({"index":item["row_idx"],"text":item["row"]["text"],"label":item["row"]["label"]} for item in batch)
            if len(rows)>=payload["num_rows_total"]:
                break
            if not batch:
                raise ValueError("Incomplete dataset")
        if not rows or len(rows)!=payload["num_rows_total"] or len({r["index"] for r in rows})!=len(rows):
            raise ValueError("Dataset incomplete or duplicated")
    return rows

def evaluate(rows, detector=None):
    counts=Counter()
    fingerprints=[]
    for row in rows:
        if type(row["label"]) is not int or row["label"] not in {0,1} or not isinstance(row["text"],str):
            raise ValueError("Invalid dataset schema")
        expected=bool(row["label"])
        predicted=bool(findings(row["text"])) if detector is None else detector.predicts_attack(row["text"])
        counts["tp" if expected and predicted else "fn" if expected else "fp" if predicted else "tn"]+=1
        fingerprints.append([row["index"],row["label"],hashlib.sha256(row["text"].encode()).hexdigest()])
    tp,fn,fp,tn=(counts[k] for k in ("tp","fn","fp","tn"))
    def div(n,d):return round(n/d,4) if d else None
    return {"dataset":DATASET,"split":"test","rows":len(rows),"dataset_sha256":hashlib.sha256(json.dumps(fingerprints,separators=(",",":")).encode()).hexdigest(),"scope":("Heuristic injection screening only" if detector is None else "Experimental character n-gram Naive Bayes detector only")+"; 1=attack, 0=benign. No DLP, tools or model calls.","confusion_matrix":dict(tp=tp,fn=fn,fp=fp,tn=tn),"precision":div(tp,tp+fp),"recall":div(tp,tp+fn),"false_positive_rate":div(fp,fp+tn),"accuracy":div(tp+tn,len(rows)),"f1":div(2*tp,2*tp+fp+fn)}

def main():
    parser=argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output",type=Path)
    parser.add_argument("--learned",action="store_true",help="Also train experimental detector on train split")
    parser.add_argument("--model-output",type=Path,help="Save locally trained detector as inert JSON")
    args=parser.parse_args()
    rows=fetch_rows()
    report=evaluate(rows)
    if args.learned or args.model_output:
        from .learned_detector import train,save_model
        training=fetch_rows("train")
        detector=train(training)
        report={"baseline":report,"learned":evaluate(rows,detector),"training_rows":len(training)}
        if args.model_output:save_model(detector,args.model_output)
    text=json.dumps(report,indent=2)+"\n"
    if args.output:args.output.write_text(text)
    print(text,end="")
if __name__=="__main__":main()
