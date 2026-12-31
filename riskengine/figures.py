import sys, numpy as np, pandas as pd, matplotlib; matplotlib.use("Agg")
import matplotlib.pyplot as plt
from sklearn.metrics import roc_curve
R, O = sys.argv[1], sys.argv[2]
plt.rcParams.update({"font.family":"DejaVu Sans","font.size":9,"axes.spines.top":False,"axes.spines.right":False})
d = pd.read_csv(R+"/per_seed.csv"); z = np.load(R+"/roc.npz"); m = d[d.group=="model"]
f, a = plt.subplots(figsize=(4.2,3.6))
for k, ls, l in (("std","-","Random Forest, standard test"),("adv","--","Random Forest, adversarial")):
    x, y, _ = roc_curve(z[k+"_y"], z[k+"_p"]); a.plot(x, y, "k"+ls, lw=1.3, label=l)
r = m[m.model=="Rule"]
a.plot(r.std_fpr.mean(), r.std_recall.mean(), "ko", ms=6, label="Rule, standard test"); a.plot(r.adv_fpr.mean(), r.adv_recall.mean(), "o", mfc="white", mec="k", ms=6, label="Rule, adversarial")
a.set(xlabel="False-positive rate", ylabel="Recall", xlim=(-.01,1), ylim=(0,1.02)); a.legend(frameon=False, loc="lower right"); f.tight_layout(); f.savefig(O+"/Fig2.png", dpi=400); f.savefig(O+"/Fig2.pdf")
def bars(sub, order, cols, labels, name, w, rot=0):
    f, a = plt.subplots(figsize=(w,3.3)); n = len(cols); G = ["#222222","#888888","#DDDDDD"][:n]
    for i, (c, l) in enumerate(zip(cols, labels)):
        g = sub.groupby("model")[c]; mu, sd = g.mean()[order], g.std()[order]
        lo = np.minimum(sd, mu); hi = np.minimum(sd, 1-mu)
        a.bar(np.arange(len(order))+(i-(n-1)/2)*.26, mu, .25, yerr=[lo,hi], color=G[i], edgecolor="k", lw=.6, capsize=2, error_kw={"lw":.8}, label=l)
    a.set_xticks(range(len(order)), order, rotation=rot, ha="right" if rot else "center"); a.set(ylabel="Detection rate", ylim=(0,1.05)); a.legend(frameon=False, ncol=3, loc="lower center", bbox_to_anchor=(.5,1)); f.tight_layout(); f.savefig(O+f"/{name}.png", dpi=400); f.savefig(O+f"/{name}.pdf")
C = ["modeA","modeB","modeC"]; L = ["Mode A","Mode B","Mode C (mid-range drift)"]
bars(m, ["Rule","Logistic regression","Gradient boosting","Random Forest"], C, L, "Fig3", 6)
b = d[d.group=="ablation"]; bars(b, list(dict.fromkeys(b.model)), C, L, "Fig4", 6.6, 25)
m = d.copy(); m["f1"] = 2*m.std_precision*m.std_recall/(m.std_precision+m.std_recall); g = m.groupby(["group","model"], sort=False).f1; print((g.mean().round(3).astype(str)+" ± "+g.std().round(3).astype(str)).to_string())
