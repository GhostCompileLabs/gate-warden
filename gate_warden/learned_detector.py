"""Experimental character n-gram Naive Bayes detector.

Train only on the public train split; JSON is data, never executable pickle.
The score is not calibrated; the model is optional and advisory.
"""
import math
from collections import Counter
import json
from pathlib import Path
from .security import normalized

def features(text):
    text=" "+normalized(text).casefold()+" "
    return Counter(text[i:i+n] for n in (3,4,5) for i in range(len(text)-n+1))

class LearnedDetector:
    def __init__(self,weights,prior,threshold=0.5):
        self.weights,self.prior,self.threshold=weights,prior,threshold
    def score(self,text):
        raw=self.prior+sum(self.weights.get(f,0)*n for f,n in features(text).items())
        raw=max(-60,min(60,raw))
        return 1/(1+math.exp(-raw))
    def predicts_attack(self,text):
        return self.score(text)>=self.threshold

def load_model(path):
    obj=json.loads(Path(path).read_text())
    if obj.get("version")!=1 or not isinstance(obj.get("weights"),dict):raise ValueError("Invalid detector")
    weights=obj["weights"]
    if len(weights)>100000 or any(not isinstance(k,str) or not 3<=len(k)<=5 or not isinstance(v,(int,float)) or not math.isfinite(v) for k,v in weights.items()):
        raise ValueError("Invalid detector weights")
    prior=float(obj["prior"])
    if not math.isfinite(prior):raise ValueError("Invalid prior")
    return LearnedDetector(weights,prior)

def save_model(detector,path):
    Path(path).write_text(json.dumps({"version":1,"weights":detector.weights,"prior":detector.prior},ensure_ascii=True))

def train(rows):
    per=[Counter(),Counter()]
    docs=[0,0]
    for row in rows:
        label=row["label"]
        if type(label) is not int or label not in (0,1):raise ValueError("Invalid label")
        per[label].update(features(row["text"]))
        docs[label]+=1
    if min(docs)==0:raise ValueError("Both classes required")
    vocab=sorted(f for f,n in (per[0]+per[1]).items() if n>=3)
    totals=[sum(p[f] for f in vocab)+len(vocab) for p in per]
    weights={f:round(math.log((per[1][f]+1)/totals[1])-math.log((per[0][f]+1)/totals[0]),8) for f in vocab}
    return LearnedDetector(weights,math.log(docs[1]/docs[0]))
