"""
generate_synthetic_data.py
Generates 400 normal certificates + ~5% injected anomalies (burst, off_hours, grade_outlier)
exclusively through ledger.issue_with_ledger(), and writes synthetic_labels.csv.

Python 3.8 compatible. Reproducible via random.seed(42).
Refuses to run if synthetic_labels.csv already exists unless --force is passed.
"""

import argparse
import csv
import datetime
import os
import random
import sys
from collections import defaultdict

from db_connect import get_connection
from ledger import issue_with_ledger, verify_chain

LABELS_PATH = "synthetic_labels.csv"


def _load_db_catalog():
    conn = get_connection()
    try:
        cur = conn.cursor()
        cur.execute("SELECT institution_id FROM institutions ORDER BY institution_id;")
        institution_ids = [r[0] for r in cur.fetchall()]

        cur.execute("SELECT student_id FROM students ORDER BY student_id;")
        student_ids = [r[0] for r in cur.fetchall()]

        cur.execute(
            """
            SELECT course_name, AVG(grade), COALESCE(STDDEV(grade), 0.5)
            FROM certificates
            WHERE grade IS NOT NULL
            GROUP BY course_name
            ORDER BY AVG(grade) ASC;
            """
        )
        courses = [
            (row[0], float(row[1]), max(0.25, float(row[2])))
            for row in cur.fetchall()
        ]
    finally:
        conn.close()

    if not institution_ids or not student_ids:
        raise RuntimeError("Database must contain existing institutions and students.")
    if not courses:
        courses = [("B.Tech Computer Science", 7.8, 0.6)]
    return institution_ids, student_ids, courses


def _clamp_grade(val: float) -> float:
    return round(max(4.0, min(10.0, val)), 2)


def main():
    parser = argparse.ArgumentParser(description="Generate synthetic ledger certificates.")
    parser.add_argument("--force", action="store_true", help="Overwrite existing synthetic_labels.csv")
    args = parser.parse_args()

    if os.path.exists(LABELS_PATH) and not args.force:
        print(
            f"Refusing to run: {LABELS_PATH} already exists. Pass --force to re-run.",
            file=sys.stderr,
        )
        sys.exit(1)

    random.seed(42)
    institution_ids, student_ids, courses = _load_db_catalog()

    now = datetime.datetime.now().replace(microsecond=0)
    weekdays = [
        (now - datetime.timedelta(days=d)).date()
        for d in range(1, 91)
        if (now - datetime.timedelta(days=d)).weekday() < 5
    ]

    labels = []
    daily_counts = defaultdict(int)  # (institution_id, date) -> count (cap at 6/day)

    # 1. Normal traffic: 400 certificates
    normal_created = 0
    while normal_created < 400:
        inst_id = random.choice(institution_ids)
        day = random.choice(weekdays)
        if daily_counts[(inst_id, day)] >= 6:
            continue
        daily_counts[(inst_id, day)] += 1

        student_id = random.choice(student_ids)
        course_name, mean_g, std_g = random.choice(courses)
        grade = _clamp_grade(random.gauss(mean_g, std_g))

        hour = random.randint(9, 17)
        minute = random.randint(0, 59)
        second = random.randint(0, 59)
        issued_at = datetime.datetime.combine(day, datetime.time(hour, minute, second))
        issue_date = datetime.datetime.combine(day, datetime.time(0, 0, 0))

        cert_id = issue_with_ledger(
            student_id=student_id,
            institution_id=inst_id,
            course_name=course_name,
            grade=grade,
            issue_date=issue_date,
            issued_at=issued_at,
        )
        labels.append((cert_id, 0, "normal"))
        normal_created += 1

    # 2. Injected anomalies (~5% of total: 15 burst + 3 off_hours + 3 grade_outlier = 21)
    injected_created = 0

    # 2a. burst: one institution issues 15 certificates within 10 minutes
    burst_inst = institution_ids[0]
    burst_day = random.choice(weekdays)
    burst_start = datetime.datetime.combine(burst_day, datetime.time(14, 0, 0))
    for i in range(15):
        student_id = random.choice(student_ids)
        course_name, mean_g, std_g = random.choice(courses)
        grade = _clamp_grade(random.gauss(mean_g, std_g))
        issued_at = burst_start + datetime.timedelta(seconds=i * 35)
        issue_date = datetime.datetime.combine(burst_day, datetime.time(0, 0, 0))

        cert_id = issue_with_ledger(
            student_id=student_id,
            institution_id=burst_inst,
            course_name=course_name,
            grade=grade,
            issue_date=issue_date,
            issued_at=issued_at,
        )
        labels.append((cert_id, 1, "burst"))
        injected_created += 1

    # 2b. off_hours: 3 certificates issued between 01:00 and 04:00
    for _ in range(3):
        inst_id = random.choice(institution_ids)
        student_id = random.choice(student_ids)
        day = random.choice(weekdays)
        course_name, mean_g, std_g = random.choice(courses)
        grade = _clamp_grade(random.gauss(mean_g, std_g))
        issued_at = datetime.datetime.combine(
            day, datetime.time(random.randint(1, 3), random.randint(0, 59), random.randint(0, 59))
        )
        issue_date = datetime.datetime.combine(day, datetime.time(0, 0, 0))

        cert_id = issue_with_ledger(
            student_id=student_id,
            institution_id=inst_id,
            course_name=course_name,
            grade=grade,
            issue_date=issue_date,
            issued_at=issued_at,
        )
        labels.append((cert_id, 1, "off_hours"))
        injected_created += 1

    # 2c. grade_outlier: top grade for the course with the lowest typical grade, repeated
    low_course_name, _, _ = courses[0]
    for _ in range(3):
        inst_id = random.choice(institution_ids)
        student_id = random.choice(student_ids)
        day = random.choice(weekdays)
        issued_at = datetime.datetime.combine(
            day, datetime.time(random.randint(9, 17), random.randint(0, 59), 0)
        )
        issue_date = datetime.datetime.combine(day, datetime.time(0, 0, 0))

        cert_id = issue_with_ledger(
            student_id=student_id,
            institution_id=inst_id,
            course_name=low_course_name,
            grade=10.00,
            issue_date=issue_date,
            issued_at=issued_at,
        )
        labels.append((cert_id, 1, "grade_outlier"))
        injected_created += 1

    with open(LABELS_PATH, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["cert_id", "is_injected", "kind"])
        writer.writerows(labels)

    print(f"Normal certificates created: {normal_created}")
    print(f"Injected anomaly certificates created: {injected_created}")
    print(f"Labels written to {LABELS_PATH}")
    print("verify_chain() result:", verify_chain())


if __name__ == "__main__":
    main()
