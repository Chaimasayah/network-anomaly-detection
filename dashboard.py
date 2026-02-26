import pandas as pd
import streamlit as st
import time
from sklearn.preprocessing import StandardScaler
from sklearn.ensemble import IsolationForest

# =============================
# CONFIG
# =============================
BATCH_SIZE = 20
REFRESH_TIME = 10

st.set_page_config(layout="wide")
st.title("🛡️ Intelligent Network Anomaly Detection System")

# =============================
# LOAD DATA
# =============================
df = pd.read_csv("data.csv")

# =============================
# CLEANING
# =============================
threshold = 0.7 * len(df)
df = df.dropna(axis=1, thresh=threshold)

num_cols = df.select_dtypes(include=['float64','int64']).columns
df[num_cols] = df[num_cols].fillna(0)

# =============================
# FEATURES
# =============================
features = [
    'tcp.packets.sent','bytes.rcvd','packets.sent',
    'flows.as_server','flows.as_client','packets.rcvd',
    'score','udp.packets.sent','other_ip.packets.sent'
]

X = df[features]
X_scaled = StandardScaler().fit_transform(X)

# =============================
# ANOMALY DETECTION
# =============================
model = IsolationForest(contamination=0.01, random_state=42)
df["anomaly"] = model.fit_predict(X_scaled)

# =============================
# CLASSIFICATION
# =============================
def classify(row):
    if row['bytes.rcvd'] > 1e6:
        return "High Traffic"
    elif row['other_ip.packets.sent'] > 100:
        return "External Communication"
    elif row['flows.as_client'] > 1000:
        return "Network Scan"
    elif row['tcp.packets.sent'] > 2000:
        return "Possible DDoS"
    else:
        return "Suspicious Activity"

df["Anomaly_Type"] = df.apply(classify, axis=1)

# =============================
# RISK SCORE
# =============================
def risk_score(row):
    score = 0
    if row['bytes.rcvd'] > 1e6: score += 40
    if row['flows.as_client'] > 1000: score += 30
    if row['other_ip.packets.sent'] > 100: score += 20
    if row['tcp.packets.sent'] > 2000: score += 10
    return min(score,100)

df["Risk_Score"] = df.apply(risk_score, axis=1)

# =============================
# RECOMMENDATIONS
# =============================
def recommendation(row):
    if row["Risk_Score"] > 80:
        return "🚨 Immediate Isolation Recommended"
    elif row["Risk_Score"] > 50:
        return "⚠️ Monitor Closely"
    elif row["Risk_Score"] > 20:
        return "🔍 Investigate"
    else:
        return "✅ Normal"

df["Action"] = df.apply(recommendation, axis=1)

# =============================
# REAL TIME SIMULATION
# =============================
if "rows_to_show" not in st.session_state:
    st.session_state.rows_to_show = BATCH_SIZE

display_df = df.head(st.session_state.rows_to_show)

# =============================
# METRICS
# =============================
total_logs = len(display_df)
anomalies = display_df[display_df["anomaly"] == -1]
total_anomalies = len(anomalies)
avg_risk = int(display_df["Risk_Score"].mean())

c1,c2,c3,c4 = st.columns(4)

c1.metric("📄 Logs", total_logs)
c2.metric("🚨 Anomalies", total_anomalies)
c3.metric("📊 Avg Risk", avg_risk)
c4.metric("🖥️ Unique Hosts", display_df["ip"].nunique() if "ip" in df else "N/A")

st.divider()

# =============================
# FILTER
# =============================
view = st.radio("View :", ["All Logs","Anomalies Only"], horizontal=True)

if view == "Anomalies Only":
    table = anomalies
else:
    table = display_df

st.dataframe(table, use_container_width=True)

st.divider()

# =============================
# INTERACTIVE DETAILS
# =============================
st.subheader("🔎 Anomaly Investigation Panel")

if len(anomalies) > 0:

    selected = st.selectbox("Select anomaly", anomalies.index)

    row = anomalies.loc[selected]

    col1, col2 = st.columns([1,2])

    with col1:
        st.write("### Basic Info")
        st.write("IP :", row.get("ip","N/A"))
        st.write("Type :", row["Anomaly_Type"])
        st.write("Risk Score :", row["Risk_Score"])
        st.write("Recommended Action :", row["Action"])

    with col2:
        st.write("### Traffic Behaviour")
        st.bar_chart(row[features])

else:
    st.success("No anomalies detected")

# =============================
# RISK DISTRIBUTION CHART
# =============================
st.subheader("📊 Risk Distribution")

st.bar_chart(display_df["Risk_Score"].value_counts())

# =============================
# AUTO REFRESH
# =============================
time.sleep(REFRESH_TIME)

st.session_state.rows_to_show = min(
    st.session_state.rows_to_show + BATCH_SIZE,
    len(df)
)

st.rerun()