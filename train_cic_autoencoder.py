import os
os.environ["TF_ENABLE_ONEDNN_OPTS"] = "0"

from datasets import load_dataset
import numpy as np
import tensorflow as tf
from tensorflow.keras import layers, models
from sklearn.preprocessing import StandardScaler
import joblib
from tqdm import tqdm

MAX_SAMPLES = 10_000       # 👈 10k samples
EPOCHS = 20
BATCH_SIZE = 512

RAW_FEATURES = [
    " Total Fwd Packets",
    " Flow Duration",
    "Flow Bytes/s",
    " Flow Packets/s",
    " Flow IAT Mean",
    " Flow IAT Std",
    "Fwd PSH Flags",
    " RST Flag Count"
]

def extract_features(row):
    return [
        row[" Total Fwd Packets"] or 0.0,
        row[" Flow Duration"] or 0.0,
        row["Flow Bytes/s"] or 0.0,
        row[" Flow Packets/s"] or 0.0,
        row[" Flow IAT Mean"] or 0.0,
        row[" Flow IAT Std"] or 0.0,
        row["Fwd PSH Flags"] or 0.0,
        row[" RST Flag Count"] or 0.0,
        row[" Flow Duration"] or 0.0,  # reused
        0.0  # silence_ratio placeholder
    ]

print("[+] Loading CIC-IDS2017 dataset...")
ds = load_dataset("c01dsnap/CIC-IDS2017", split="train")

X_list = []
for row in tqdm(ds, total=len(ds)):
    if row[" Label"] != "BENIGN":
        continue
    X_list.append(extract_features(row))
    if len(X_list) >= MAX_SAMPLES:
        break

X = np.array(X_list, dtype=np.float32)
del X_list

X = np.nan_to_num(X, nan=0.0, posinf=0.0, neginf=0.0)
X = np.clip(X, -1e6, 1e6)  # prevent float32 overflow

print(f"[+] Using {X.shape[0]} BENIGN samples")
print("[+] Feature matrix shape:", X.shape)

scaler = StandardScaler()
X_scaled = scaler.fit_transform(X)
joblib.dump(scaler, "scaler.pkl")
print("[+] Scaler saved as scaler.pkl")

INPUT_DIM = X_scaled.shape[1]
LATENT_DIM = 10

def build_autoencoder():
    inp = layers.Input(shape=(INPUT_DIM,))
    x = layers.Dense(64, activation="relu")(inp)
    x = layers.BatchNormalization()(x)
    x = layers.Dense(32, activation="relu")(x)
    latent = layers.Dense(LATENT_DIM, activation="relu")(x)

    x = layers.Dense(32, activation="relu")(latent)
    x = layers.Dense(64, activation="relu")(x)
    out = layers.Dense(INPUT_DIM)(x)

    model = models.Model(inp, out)
    model.compile(
        optimizer=tf.keras.optimizers.Adam(1e-3),
        loss="mse"
    )
    return model

ae = build_autoencoder()
ae.summary()

print("[+] Training autoencoder...")
ae.fit(
    X_scaled, X_scaled,
    epochs=EPOCHS,
    batch_size=BATCH_SIZE,
    shuffle=True,
    validation_split=0.1
)

ae.save("logsentinel_base.h5")
print("[+] Base autoencoder saved: logsentinel_base.h5")

encoder_model = models.Model(ae.input, ae.layers[3].output)  # latent layer output
X_latent = encoder_model.predict(X_scaled)
np.save("X_latent_train.npy", X_latent)
print("[+] Latent features saved for classifier")
