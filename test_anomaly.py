"""
test_anomaly.py
Tests load_features and train_and_score on a tiny hand-made DataFrame of
20 normal rows and 2 obvious outliers, asserting both outliers are flagged.
"""

import datetime
import pandas as pd
from anomaly_detector import load_features, train_and_score


def test_outliers_flagged():
    rows = []
    base_day = datetime.datetime(2026, 10, 5, 10, 0, 0)  # Monday 10:00
    for i in range(20):
        day = base_day + datetime.timedelta(days=i % 5, hours=i % 4)
        rows.append({
            "cert_id": i + 1,
            "student_id": i + 1,
            "institution_id": 1,
            "course_name": "B.Tech CS",
            "grade": 7.50 + (i % 3) * 0.2,
            "issued_at": day,
        })

    # Outlier 1: off-hours weekend + extreme grade
    rows.append({
        "cert_id": 21,
        "student_id": 21,
        "institution_id": 1,
        "course_name": "B.Tech CS",
        "grade": 10.00,
        "issued_at": datetime.datetime(2026, 10, 11, 2, 30, 0),  # Sunday 02:30 AM
    })

    # Outlier 2: off-hours weekend + very low grade
    rows.append({
        "cert_id": 22,
        "student_id": 22,
        "institution_id": 1,
        "course_name": "B.Tech CS",
        "grade": 4.00,
        "issued_at": datetime.datetime(2026, 10, 10, 3, 15, 0),  # Saturday 03:15 AM
    })

    raw_df = pd.DataFrame(rows)
    feat_df = load_features(raw_df)
    scored_df = train_and_score(feat_df)

    flagged_ids = set(scored_df.loc[scored_df["is_anomaly"] == 1, "cert_id"].tolist())
    assert 21 in flagged_ids, f"Outlier 21 was not flagged! Flagged: {flagged_ids}"
    assert 22 in flagged_ids, f"Outlier 22 was not flagged! Flagged: {flagged_ids}"
    print(f"PASS  Both outliers flagged: {sorted(flagged_ids)}")


if __name__ == "__main__":
    test_outliers_flagged()
