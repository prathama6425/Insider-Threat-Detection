import pandas as pd
import numpy as np
import random
from datetime import datetime, timedelta
from sklearn.ensemble import IsolationForest
from sklearn.svm import OneClassSVM
from sklearn.neighbors import LocalOutlierFactor
import os

os.makedirs("data", exist_ok=True)
os.makedirs("reports", exist_ok=True)

# ---------------- CONFIG ---------------- #

USERS = [f"user{i}" for i in range(1,101)]
DEPARTMENTS = ["HR","Finance","Engineering","Security","Sales"]

INTERNAL_IPS = [f"10.0.0.{i}" for i in range(1,200)]
EXTERNAL_IPS = ["185.22.14.9","91.200.12.7","45.77.88.2"]

FILES_NORMAL = ["report.pdf","notes.txt","design.docx"]
FILES_SENSITIVE = ["finance.xlsx","payroll.xlsx","client_db.csv"]

ACTIONS = ["login","logout","file_access","download","failed_login"]

# ---------------- LOG GENERATION ---------------- #

events = []

start = datetime.now() - timedelta(days=14)

for _ in range(30000):

    user = random.choice(USERS)
    department = random.choice(DEPARTMENTS)

    timestamp = start + timedelta(minutes=random.randint(0,20000))
    hour = timestamp.hour

    if 8 <= hour <= 18:
        ip = random.choice(INTERNAL_IPS)
        action = random.choice(ACTIONS[:-1])
        file = random.choice(FILES_NORMAL)
    else:
        ip = random.choice(EXTERNAL_IPS)
        action = random.choice(ACTIONS)
        file = random.choice(FILES_SENSITIVE + FILES_NORMAL)

    events.append({
        "timestamp": timestamp,
        "user": user,
        "department": department,
        "action": action,
        "resource": file,
        "ip": ip
    })

logs = pd.DataFrame(events)
logs.to_csv("data/logs.csv",index=False)

print("Logs generated")

# ---------------- FEATURE ENGINEERING ---------------- #

logs["timestamp"] = pd.to_datetime(logs["timestamp"])
logs["hour"] = logs["timestamp"].dt.hour
logs["day"] = logs["timestamp"].dt.dayofweek

action_map = {
"login":1,
"logout":2,
"file_access":3,
"download":4,
"failed_login":5
}

logs["action_code"] = logs["action"].map(action_map)

sensitive_files = FILES_SENSITIVE
logs["sensitive"] = logs["resource"].isin(sensitive_files).astype(int)

logs["ip_count"] = logs.groupby(["user","ip"])["ip"].transform("count")
logs["ip_rarity"] = 1/logs["ip_count"]

alerts = []

# ---------------- ML ANALYSIS ---------------- #

for user in logs["user"].unique():

    user_logs = logs[logs["user"]==user]

    features = user_logs[[
        "hour","day","action_code","sensitive","ip_rarity"
    ]]

    # Isolation Forest
    iso = IsolationForest(contamination=0.12)
    iso_pred = iso.fit_predict(features)

    # One-Class SVM
    svm = OneClassSVM(nu=0.1)
    svm_pred = svm.fit_predict(features)

    # Local Outlier Factor
    lof = LocalOutlierFactor(n_neighbors=20, contamination=0.12)
    lof_pred = lof.fit_predict(features)

    user_logs = user_logs.copy()

    user_logs["iso"] = iso_pred
    user_logs["svm"] = svm_pred
    user_logs["lof"] = lof_pred

    for _,row in user_logs.iterrows():

        # consensus anomaly
        if row["iso"]==-1 and row["svm"]==-1 and row["lof"]==-1:

            risk = 50
            reasons = ["ML consensus anomaly"]

            if row["hour"] < 6 or row["hour"] > 22:
                risk += 15
                reasons.append("Odd login hour")

            if row["sensitive"] == 1:
                risk += 20
                reasons.append("Sensitive data access")

            if row["action"] == "failed_login":
                risk += 15
                reasons.append("Failed login")

            alerts.append({
                "user":row["user"],
                "timestamp":row["timestamp"],
                "department":row["department"],
                "action":row["action"],
                "risk_score":risk,
                "severity":"High" if risk>80 else "Medium",
                "reasons":"; ".join(reasons)
            })

alerts = pd.DataFrame(alerts)

alerts.to_csv("reports/alerts.csv",index=False)

print("Threat analysis complete")