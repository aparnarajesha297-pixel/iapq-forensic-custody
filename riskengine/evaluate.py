"""20-seed evaluation of the custody risk engine.
Per seed: 7,500 records -> 25% test; 20% of the rest is a validation split used only to choose the
threshold (smallest value with validation FPR <= 0.05). The adversarial partition is never used for tuning."""
import json, os, sys, warnings
import numpy as np, pandas as pd
from sklearn.ensemble import RandomForestClassifier, HistGradientBoostingClassifier
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import roc_auc_score
from sklearn.model_selection import train_test_split
warnings.filterwarnings("ignore")
sys.path.insert(0, os.path.dirname(__file__))
import generator as G
F = G.FEATURE_COLUMNS; SEEDS = range(20); BUDGET = 0.05
RF = lambda s, w="balanced": RandomForestClassifier(100, class_weight=w, random_state=s)
def rule(X, k): return ((X[:,0]==1)|(X[:,2]==1)|(X[:,1]>=k[0])|(X[:,3]>=k[1])).astype(float)
def fit_rule(X, y):
    best = (-1, 99, 99)
    for i in range(1, 16):
        for j in range(1, 13):
            q = rule(X, (i, j))
            if q[y==0].mean() <= BUDGET and q[y==1].mean() > best[0]: best = (q[y==1].mean(), i, j)
    return best[1:]
def threshold(p, y):
    neg = p[y==0]
    return float(next((t for t in np.unique(p) if (neg >= t).mean() <= BUDGET), 1.0))
def main(out):
    rows, roc = [], {k: [] for k in ("std_y","std_p","adv_y","adv_p")}
    for s in SEEDS:
        df = G.generate_synthetic_forensic_dataset(random_seed=s); adv = G.build_corrected_adversarial_partition(s)
        X, y = df[F].values, df.label.values; A, ya, mode = adv[F].values, adv.label.values, adv.attackmode.str[:5].values
        tr, te = train_test_split(np.arange(len(y)), test_size=.25, random_state=s, stratify=y)
        ft, va = train_test_split(tr, test_size=.2, random_state=s, stratify=y[tr])
        def rec(group, name, score, thr, rank=True):
            pt, pa = score(X[te]), score(A); a, b = pt >= thr, pa >= thr
            d = dict(group=group, model=name, seed=s, tau=thr, std_auc=roc_auc_score(y[te],pt) if rank else np.nan, std_recall=a[y[te]==1].mean(), std_fpr=a[y[te]==0].mean(), std_precision=y[te][a].mean(),
                     adv_auc=roc_auc_score(ya,pa) if rank else np.nan, adv_recall=b[ya==1].mean(), adv_fpr=b[ya==0].mean())
            for m in "ABC": d["mode"+m] = b[mode=="Mode"+m].mean()
            rows.append(d); return pt, pa
        k = fit_rule(X[tr], y[tr]); rec("model", "Rule", lambda Z: rule(Z, k), .5, False); rows[-1]["rule"] = str(k)
        for name, m in (("Logistic regression", LogisticRegression(class_weight="balanced", max_iter=1000)), ("Gradient boosting", HistGradientBoostingClassifier(class_weight="balanced", random_state=s)), ("Random Forest", RF(s))):
            m.fit(X[ft], y[ft]); sc = lambda Z, m=m: m.predict_proba(Z)[:,1]; pt, pa = rec("model", name, sc, threshold(sc(X[va]), y[va]))
        for a, v in zip(roc, (y[te], pt, ya, pa)): roc[a].append(v)
        for name, cols, w in (("Full model",[0,1,2,3],"balanced"),("w/o hash_mismatch_flag",[1,2,3],"balanced"),("w/o transfer_count_24h",[0,2,3],"balanced"),("w/o out_of_order_flag",[0,1,3],"balanced"),("w/o rapid_reupload_count",[0,1,2],"balanced"),("Flags only",[0,2],"balanced"),("Counts only",[1,3],"balanced"),("w/o class-balanced weights",[0,1,2,3],None)):
            m = RF(s, w).fit(X[ft][:,cols], y[ft]); sc = lambda Z, m=m, c=cols: m.predict_proba(Z[:,c])[:,1]; rec("ablation", name, sc, threshold(sc(X[va]), y[va]))
    d = pd.DataFrame(rows); os.makedirs(out, exist_ok=True); d.to_csv(f"{out}/per_seed.csv", index=False)
    g = d.drop(columns=["seed","rule"]).groupby(["group","model"], sort=False); r = g.mean().round(3).astype(str)+" ± "+g.std().round(3).astype(str); r.to_csv(f"{out}/summary.csv"); print(r.to_string()); print(d.dropna(subset=["rule"])["rule"].value_counts())
    np.savez_compressed(f"{out}/roc.npz", **{k: np.concatenate(v) for k, v in roc.items()})
if __name__ == "__main__": main(sys.argv[1] if len(sys.argv) > 1 else "results")
