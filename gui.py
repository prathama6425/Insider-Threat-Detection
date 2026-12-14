import streamlit as st
import pandas as pd
import plotly.express as px
import plotly.graph_objects as go

st.set_page_config(layout="wide")

st.title("🛡️ Insider Threat Detection SIEM")

alerts = pd.read_csv("reports/alerts.csv")

alerts["timestamp"] = pd.to_datetime(alerts["timestamp"])
alerts["date"] = alerts["timestamp"].dt.date

# ---------------- SIDEBAR FILTER ---------------- #

st.sidebar.header("Filters")

risk_filter = st.sidebar.slider(
"Minimum Risk Score",
50,100,60
)

alerts = alerts[alerts["risk_score"]>=risk_filter]

# ---------------- KPI METRICS ---------------- #

c1,c2,c3,c4 = st.columns(4)

c1.metric("Total Alerts",len(alerts))
c2.metric("High Severity",len(alerts[alerts["severity"]=="High"]))
c3.metric("Users Involved",alerts["user"].nunique())
c4.metric("Departments Affected",alerts["department"].nunique())

st.divider()

# ---------------- RISK GAUGE ---------------- #

avg_risk = alerts["risk_score"].mean()

fig = go.Figure(go.Indicator(
mode="gauge+number",
value=avg_risk,
title={"text":"Average Threat Score"},
gauge={
"axis":{"range":[0,100]},
"bar":{"color":"red"}
}
))

st.plotly_chart(fig,width="stretch")

# ---------------- ALERT TABLE ---------------- #

st.subheader("Recent Alerts")

st.dataframe(
alerts.sort_values("timestamp",ascending=False).head(50),
width="stretch"
)

# ---------------- RISK DISTRIBUTION ---------------- #

st.subheader("Risk Score Distribution")

fig = px.histogram(
alerts,
x="risk_score",
color="severity"
)

st.plotly_chart(fig,width="stretch")

# ---------------- ALERT TREND ---------------- #

st.subheader("Alert Timeline")

trend = alerts.groupby("date").size().reset_index(name="alerts")

fig = px.line(
trend,
x="date",
y="alerts",
markers=True
)

st.plotly_chart(fig,width="stretch")

# ---------------- TOP USERS ---------------- #

st.subheader("Top Risky Users")

top_users = alerts.groupby("user")["risk_score"].mean().reset_index()

top_users = top_users.sort_values(
"risk_score",
ascending=False
).head(10)

fig = px.bar(
top_users,
x="user",
y="risk_score"
)

st.plotly_chart(fig,width="stretch")

# ---------------- DEPARTMENT HEATMAP ---------------- #

st.subheader("Department Threat Activity")

heat = alerts.groupby(["department","severity"]).size().reset_index(name="count")

fig = px.density_heatmap(
heat,
x="department",
y="severity",
z="count"
)

st.plotly_chart(fig,width="stretch")