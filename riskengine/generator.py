import numpy as np
import pandas as pd
from joblib import dump
from sklearn.ensemble import RandomForestClassifier
from sklearn.metrics import (
    roc_auc_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)
from sklearn.model_selection import train_test_split
from statsmodels.stats.proportion import proportion_confint
RANDOM_SEED = 42
OPERATIONAL_THRESHOLD = 0.63
N_NORMAL = 5000
N_TAMPER = 2500
N_ADV = 1875
N_ADV_NORMAL = int(N_ADV * 2 / 3)
N_ADV_TAMPER = N_ADV - N_ADV_NORMAL
FEATURE_COLUMNS = [
    "hashmismatchflag",
    "transfercount24h",
    "outoforderflag",
    "rapidreuploadcount",
]
np.random.seed(RANDOM_SEED)
def _clip_nonnegative_int(arr):
    arr = np.asarray(arr)
    arr = np.round(arr).astype(int)
    return np.clip(arr, 0, None)
def generate_synthetic_forensic_dataset(n_normal=5000, n_tamper=2500, random_seed=42):
    rng = np.random.default_rng(random_seed)
    df_normal = pd.DataFrame({
        "hashmismatchflag": np.zeros(n_normal, dtype=int),
        "transfercount24h": rng.poisson(lam=2.0, size=n_normal),
        "outoforderflag": rng.binomial(n=1, p=0.02, size=n_normal),
        "rapidreuploadcount": rng.negative_binomial(n=1, p=0.8, size=n_normal),
        "label": np.zeros(n_normal, dtype=int),
        "attackmode": ["normal"] * n_normal,
    })
    n_per_attack = n_tamper // 4
    remainder = n_tamper - 4 * n_per_attack
    attack_sizes = [n_per_attack, n_per_attack, n_per_attack, n_per_attack + remainder]
    attack1 = pd.DataFrame({
        "hashmismatchflag": np.ones(attack_sizes[0], dtype=int),
        "transfercount24h": rng.poisson(lam=3.0, size=attack_sizes[0]),
        "outoforderflag": rng.binomial(n=1, p=0.02, size=attack_sizes[0]),
        "rapidreuploadcount": rng.negative_binomial(n=1, p=0.8, size=attack_sizes[0]),
        "label": np.ones(attack_sizes[0], dtype=int),
        "attackmode": ["attack1_hash_alteration"] * attack_sizes[0],
    })
    attack2 = pd.DataFrame({
        "hashmismatchflag": np.zeros(attack_sizes[1], dtype=int),
        "transfercount24h": rng.poisson(lam=8.5, size=attack_sizes[1]),
        "outoforderflag": rng.binomial(n=1, p=0.02, size=attack_sizes[1]),
        "rapidreuploadcount": rng.negative_binomial(n=1, p=0.8, size=attack_sizes[1]),
        "label": np.ones(attack_sizes[1], dtype=int),
        "attackmode": ["attack2_missing_custody_steps"] * attack_sizes[1],
    })
    attack3 = pd.DataFrame({
        "hashmismatchflag": np.zeros(attack_sizes[2], dtype=int),
        "transfercount24h": rng.poisson(lam=2.0, size=attack_sizes[2]),
        "outoforderflag": np.ones(attack_sizes[2], dtype=int),
        "rapidreuploadcount": rng.poisson(lam=1.0, size=attack_sizes[2]),
        "label": np.ones(attack_sizes[2], dtype=int),
        "attackmode": ["attack3_out_of_order_transfer"] * attack_sizes[2],
    })
    attack4 = pd.DataFrame({
        "hashmismatchflag": np.zeros(attack_sizes[3], dtype=int),
        "transfercount24h": rng.poisson(lam=2.0, size=attack_sizes[3]),
        "outoforderflag": rng.binomial(n=1, p=0.02, size=attack_sizes[3]),
        "rapidreuploadcount": _clip_nonnegative_int(rng.uniform(4, 12, size=attack_sizes[3])),
        "label": np.ones(attack_sizes[3], dtype=int),
        "attackmode": ["attack4_rapid_reupload"] * attack_sizes[3],
    })
    df = pd.concat([df_normal, attack1, attack2, attack3, attack4], ignore_index=True)
    return df.sample(frac=1.0, random_state=random_seed).reset_index(drop=True)
def build_corrected_adversarial_partition(random_seed=42, n_adv=1875):
    rng = np.random.default_rng(random_seed + 1000)
    n_adv_normal = int(n_adv * 2 / 3)
    n_adv_tamper = n_adv - n_adv_normal
    df_adv_normal = pd.DataFrame({
        "hashmismatchflag": np.zeros(n_adv_normal, dtype=int),
        "transfercount24h": rng.poisson(lam=2.0, size=n_adv_normal),
        "outoforderflag": rng.binomial(n=1, p=0.02, size=n_adv_normal),
        "rapidreuploadcount": rng.negative_binomial(n=1, p=0.8, size=n_adv_normal),
        "label": np.zeros(n_adv_normal, dtype=int),
        "attackmode": ["adv_normal"] * n_adv_normal,
    })
    n_mode = n_adv_tamper // 3
    remainder = n_adv_tamper - 3 * n_mode
    mode_sizes = [n_mode, n_mode, n_mode + remainder]
    mode_a = pd.DataFrame({
        "hashmismatchflag": np.zeros(mode_sizes[0], dtype=int),
        "transfercount24h": rng.poisson(lam=2.0, size=mode_sizes[0]),
        "outoforderflag": np.ones(mode_sizes[0], dtype=int),
        "rapidreuploadcount": _clip_nonnegative_int(rng.uniform(2, 3, size=mode_sizes[0])),
        "label": np.ones(mode_sizes[0], dtype=int),
        "attackmode": ["ModeA_behavioural_only"] * mode_sizes[0],
    })
    mode_b = pd.DataFrame({
        "hashmismatchflag": np.ones(mode_sizes[1], dtype=int),
        "transfercount24h": rng.poisson(lam=2.0, size=mode_sizes[1]),
        "outoforderflag": rng.binomial(n=1, p=0.02, size=mode_sizes[1]),
        "rapidreuploadcount": rng.negative_binomial(n=1, p=0.8, size=mode_sizes[1]),
        "label": np.ones(mode_sizes[1], dtype=int),
        "attackmode": ["ModeB_hash_only"] * mode_sizes[1],
    })
    mode_c = pd.DataFrame({
        "hashmismatchflag": np.zeros(mode_sizes[2], dtype=int),
        "transfercount24h": rng.poisson(lam=5.0, size=mode_sizes[2]),
        "outoforderflag": rng.binomial(n=1, p=0.02, size=mode_sizes[2]),
        "rapidreuploadcount": rng.negative_binomial(n=1, p=0.8, size=mode_sizes[2]),
        "label": np.ones(mode_sizes[2], dtype=int),
        "attackmode": ["ModeC_midrange_drift"] * mode_sizes[2],
    })
    df_adv_tamper = pd.concat([mode_a, mode_b, mode_c], ignore_index=True)
    df_adv = pd.concat([df_adv_normal, df_adv_tamper], ignore_index=True)
    return df_adv.sample(frac=1.0, random_state=random_seed).reset_index(drop=True)
def compute_metrics(y_true, y_prob, threshold):
    y_pred = (y_prob >= threshold).astype(int)
    precision = precision_score(y_true, y_pred, zero_division=0)
    recall = recall_score(y_true, y_pred, zero_division=0)
    f1 = f1_score(y_true, y_pred, zero_division=0)
    auc = roc_auc_score(y_true, y_prob)
    tn, fp, fn, tp = confusion_matrix(y_true, y_pred).ravel()
    fpr = fp / (fp + tn) if (fp + tn) > 0 else float("nan")
    ci_low, ci_high = proportion_confint(tp, tp + fn, method="wilson", alpha=0.05)
    return {
        "auc": auc,
        "precision": precision,
        "recall": recall,
        "f1": f1,
        "tp": tp,
        "fp": fp,
        "fn": fn,
        "tn": tn,
        "fpr": fpr,
        "recall_ci_low": ci_low,
        "recall_ci_high": ci_high,
    }
def print_metrics_block(title, metrics):
    print(f"\n{title}")
    print("-" * len(title))
    print(f"AUC: {metrics['auc']:.3f}")
    print(f"Precision (tamper): {metrics['precision']:.3f}")
    print(f"Recall (tamper): {metrics['recall']:.3f}")
    print(f"Recall 95% CI (Wilson): ({metrics['recall_ci_low']:.3f}, {metrics['recall_ci_high']:.3f})")
    print(f"F1 (tamper): {metrics['f1']:.3f}")
    print(f"False positive rate: {metrics['fpr']:.3f}")
    print(f"Operating threshold: {OPERATIONAL_THRESHOLD:.2f}")
    print(f"Confusion matrix TP, FP, FN, TN: {metrics['tp']}, {metrics['fp']}, {metrics['fn']}, {metrics['tn']}")
def evaluate_per_mode(df_adv, y_prob, threshold):
    y_pred = (y_prob >= threshold).astype(int)
    eval_df = df_adv.copy()
    eval_df["pred"] = y_pred
    tamper_only = eval_df[eval_df["label"] == 1].copy()
    print("\nPer-Mode Detection on adv")
    print("-------------------------")
    for mode_name in ["ModeA_behavioural_only", "ModeB_hash_only", "ModeC_midrange_drift"]:
        d = tamper_only[tamper_only["attackmode"] == mode_name]
        detected = int((d["pred"] == 1).sum())
        total = len(d)
        rate = detected / total if total > 0 else float("nan")
        ci_low, ci_high = proportion_confint(detected, total, method="wilson", alpha=0.05)
        print(f"{mode_name}: detected={detected}, total={total}, rate={rate:.3f}, wilson95=({ci_low:.3f}, {ci_high:.3f})")
def main():
    df = generate_synthetic_forensic_dataset(
        n_normal=N_NORMAL,
        n_tamper=N_TAMPER,
        random_seed=RANDOM_SEED,
    )
    X = df[FEATURE_COLUMNS]
    y = df["label"]
    X_train, X_test, y_train, y_test = train_test_split(
        X,
        y,
        test_size=0.25,
        random_state=RANDOM_SEED,
        stratify=y,
    )
    clf = RandomForestClassifier(
        n_estimators=100,
        class_weight="balanced",
        random_state=RANDOM_SEED,
    )
    clf.fit(X_train, y_train)
    y_test_prob = clf.predict_proba(X_test)[:, 1]
    test_metrics = compute_metrics(y_test, y_test_prob, OPERATIONAL_THRESHOLD)
    print_metrics_block("Standard Test Partition", test_metrics)
    fi = pd.DataFrame({
        "feature": FEATURE_COLUMNS,
        "importance": clf.feature_importances_,
    }).sort_values("importance", ascending=False)
    print("\nFeature Importances")
    print("-------------------")
    for _, row in fi.iterrows():
        print(f"{row['feature']}: {row['importance']:.4f}")
    df_adv = build_corrected_adversarial_partition(random_seed=RANDOM_SEED, n_adv=N_ADV)
    X_adv = df_adv[FEATURE_COLUMNS]
    y_adv = df_adv["label"]
    y_adv_prob = clf.predict_proba(X_adv)[:, 1]
    adv_metrics = compute_metrics(y_adv, y_adv_prob, OPERATIONAL_THRESHOLD)
    print_metrics_block("Corrected Adversarial Partition", adv_metrics)
    evaluate_per_mode(df_adv, y_adv_prob, OPERATIONAL_THRESHOLD)
    dump(clf, "results/rf_model_v2.joblib")
if __name__ == "__main__":
    main()
