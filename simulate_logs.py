import pandas as pd
import random
import time

file = "data.csv"

while True:
    df = pd.read_csv(file)

    new_row = {
        "bytes": random.randint(1000, 1000000),
        "duration": random.randint(1, 500),
        "packets": random.randint(10, 500),
        "src_ip": "192.168.1." + str(random.randint(1, 254)),
        "dst_ip": "8.8.8.8"
    }

    df = df.append(new_row, ignore_index=True)
    df.to_csv(file, index=False)

    print("New log added")
    time.sleep(5)