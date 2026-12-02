"""
anomaly_detector.py
IsolationForest-based anomaly detection for issued certificates.

Python 3.8 compatible. Uses scikit-learn 1.3.2 and pandas 2.0.3.
"""

import json
import os
from typing import Any, Dict, Union

import numpy as np
import pandas as pd
from sklearn.ensemble import IsolationForest
from sklearn.metrics import confusion_matrix, f1_score, precision_score, recall_score

from db_connect import get_connection

FEATURE_COLS = [
    "hour_of_day",
    "is_weekend",
    "issued_in_same_10min",
    "institution_daily_count",
    "grade_z",
    "institution_hour_share",
]

# Mapping for letter grades if any non-numeric grades are encountered.
# Numeric grades (e.g. 8.70 on a 10-point scale) are used directly.
LETTER_GRADE_MAP = {
    "A+": 10.0,
    "A": 9.0,
    "A-": 8.5,
    "B+": 8.0,
    "B": 7.0,
    "B-": 6.5,
    "C+": 6.0,
    "C": 5.0,
    "D": 4.0,
    "F": 0.0,
}


def _to_numeric_grade(val: Any) -> float:
    if val is None or (isinstance(val, float) and np.isnan(val)):
        return np.nan
    try:
        return float(val)
    except (ValueError, TypeError):
        return LETTER_GRADE_MAP.get(str(val).strip().upper(), np.nan)


def load_features(conn_or_df: Union[Any, pd.DataFrame]) -> pd.DataFrame:
    """
    Build one feature row per certificate from `certificates` (or a DataFrame).
    Never reads synthetic_labels.csv.
    """
    if isinstance(conn_or_df, pd.DataFrame):
        df = conn_or_df.copy()
    else:
        query = """
            SELECT cert_id, student_id, institution_id, course_name, grade, issued_at
            FROM certificates
            ORDER BY cert_id ASC;
        """
        df = pd.read_sql(query, conn_or_df)

    if df.empty:
        return df

    df["issued_at"] = pd.to_datetime(df["issued_at"])
    df["hour_of_day"] = df["issued_at"].dt.hour.astype(int)
    df["is_weekend"] = (df["issued_at"].dt.dayofweek >= 5).astype(int)

    # issued_in_same_10min: count of certificates from the same institution within +-10 minutes
    ts_sec = (df["issued_at"].astype("int64") // 10**9).to_numpy()
    counts_10min = np.ones(len(df), dtype=int)
    for _inst_id, idx in df.groupby("institution_id").groups.items():
        idx_arr = np.array(list(idx), dtype=int)
        inst_ts = ts_sec[idx_arr]
        order = np.argsort(inst_ts)
        sorted_ts = inst_ts[order]
        left = np.searchsorted(sorted_ts, sorted_ts - 600, side="left")
        right = np.searchsorted(sorted_ts, sorted_ts + 600, side="right")
        counts_10min[idx_arr[order]] = right - left
    df["issued_in_same_10min"] = counts_10min

    # institution_daily_count: certificates from that institution on that calendar day
    df["_cal_day"] = df["issued_at"].dt.date
    df["institution_daily_count"] = df.groupby(["institution_id", "_cal_day"])["cert_id"].transform("count")

    # grade_z: z-score of numeric grade within its course
    df["_num_grade"] = df["grade"].apply(_to_numeric_grade)
    course_mean = df.groupby("course_name")["_num_grade"].transform("mean")
    course_std = df.groupby("course_name")["_num_grade"].transform("std").fillna(0.0)
    df["grade_z"] = np.where(
        course_std > 0,
        (df["_num_grade"] - course_mean) / course_std,
        0.0,
    )
    df["grade_z"] = df["grade_z"].fillna(0.0)

    # institution_hour_share: how unusual this institution's hour is vs its own history
    inst_total = df.groupby("institution_id")["cert_id"].transform("count")
    inst_hour = df.groupby(["institution_id", "hour_of_day"])["cert_id"].transform("count")
    df["institution_hour_share"] = inst_hour / inst_total

    df.drop(columns=["_cal_day", "_num_grade"], inplace=True)
    return df


def train_and_score(df: pd.DataFrame) -> pd.DataFrame:
    """
    Fit IsolationForest and append `score`, `is_anomaly`, and `reasons`.
    Higher `score` means more anomalous.
    """
    scored = df.copy()
    X = scored[FEATURE_COLS].to_numpy(dtype=float)

    model = IsolationForest(
        n_estimators=200,
        contamination=0.05,
        random_state=42,
    )
    preds = model.fit_predict(X)
    scored["score"] = -model.score_samples(X)
    scored["is_anomaly"] = (preds == -1).astype(int)

    # Human-readable reasons: top 2 most extreme features per row by |z|
    means = X.mean(axis=0)
    stds = X.std(axis=0)
    stds = np.where(stds > 0, stds, 1.0)
    z_matrix = np.abs((X - means) / stds)

    reasons_list = []
    for row_idx in range(len(scored)):
        top2 = np.argsort(z_matrix[row_idx])[::-1][:2]
        parts = [f"{FEATURE_COLS[j]}={scored.iloc[row_idx][FEATURE_COLS[j]]:.2f}" for j in top2]
        reasons_list.append(", ".join(parts))
    scored["reasons"] = reasons_list
    return scored


def save_scores(conn: Any, df: pd.DataFrame) -> None:
    """Write anomaly scores to `anomaly_scores` using REPLACE."""
    cur = conn.cursor()
    rows = [
        (
            int(r["cert_id"]),
            float(r["score"]),
            int(r["is_anomaly"]),
            str(r["reasons"])[:255],
            "iforest-v1",
        )
        for _, r in df.iterrows()
    ]
    cur.executemany(
        """
        REPLACE INTO anomaly_scores (cert_id, score, is_anomaly, reasons, model_version)
        VALUES (%s, %s, %s, %s, %s);
        """,
        rows,
    )
    conn.commit()
    cur.close()


def evaluate(df: pd.DataFrame, labels_csv: str = "synthetic_labels.csv") -> Dict[str, Any]:
    """Evaluate predictions against synthetic_labels.csv."""
    labels = pd.read_csv(labels_csv)
    merged = df.merge(labels, on="cert_id", how="inner")

    y_true = merged["is_injected"].astype(int).to_numpy()
    y_pred = merged["is_anomaly"].astype(int).to_numpy()

    tn, fp, fn, tp = confusion_matrix(y_true, y_pred, labels=[0, 1]).ravel()
    precision = float(precision_score(y_true, y_pred, zero_division=0))
    recall = float(recall_score(y_true, y_pred, zero_division=0))
    f1 = float(f1_score(y_true, y_pred, zero_division=0))
    fpr = float(fp / (fp + tn)) if (fp + tn) > 0 else 0.0

    recall_by_kind = {}
    for kind, grp in merged[merged["is_injected"] == 1].groupby("kind"):
        recall_by_kind[str(kind)] = float(grp["is_anomaly"].mean())

    return {
        "evaluated_rows": int(len(merged)),
        "precision": round(precision, 4),
        "recall": round(recall, 4),
        "f1": round(f1, 4),
        "false_positive_rate": round(fpr, 4),
        "confusion_matrix": {"tn": int(tn), "fp": int(fp), "fn": int(fn), "tp": int(tp)},
        "recall_by_kind": {k: round(v, 4) for k, v in recall_by_kind.items()},
    }


def main():
    conn = get_connection()
    try:
        df = load_features(conn)
        scored = train_and_score(df)
        save_scores(conn, scored)
    finally:
        conn.close()

    print(f"Scored {len(scored)} certificates ({int(scored['is_anomaly'].sum())} flagged).")

    if os.path.exists("synthetic_labels.csv"):
        metrics = evaluate(scored, "synthetic_labels.csv")
        print("\n=== Evaluation Metrics ===")
        for k in ("evaluated_rows", "precision", "recall", "f1", "false_positive_rate"):
            print(f"  {k:22s}: {metrics[k]}")
        print(f"  confusion_matrix      : {metrics['confusion_matrix']}")
        print("  recall_by_kind:")
        for kind, r in metrics["recall_by_kind"].items():
            print(f"    {kind:20s}: {r}")
        with open("evaluation_results.json", "w", encoding="utf-8") as f:
            json.dump(metrics, f, indent=2)
        print("\nSaved evaluation_results.json")

    print("\n=== Top 10 Highest-Scoring Certificates ===")
    top10 = scored.sort_values("score", ascending=False).head(10)
    for _, r in top10.iterrows():
        print(
            f"  cert_id={int(r['cert_id'])} inst={int(r['institution_id'])} "
            f"score={r['score']:.4f} anomaly={int(r['is_anomaly'])} reasons=[{r['reasons']}]"
        )


if __name__ == "__main__":
    main()
