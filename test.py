import json
import pandas as pd

with open('exported_data.json', 'r') as f:
    data = json.load(f)

rows = []

for host, values in data["hosts"].items():
    row = {"host": host}
    row.update(values)
    rows.append(row)

df = pd.DataFrame(rows)
df.to_csv("data.csv", index=False)

print("Conversion terminée !")
