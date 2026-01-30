import numpy as np
import pandas as pd
from tensorflow.keras.models import load_model
from sklearn.preprocessing import LabelEncoder
from tensorflow.keras.utils import to_categorical

# -----------------------------
# LOAD MODEL
# -----------------------------
model = load_model("unsw_classifier_adaptive.h5")

# -----------------------------
# LOAD LATENT FEATURES
# -----------------------------
X_test = np.load("X_unsw_encoded_test.npy")

# -----------------------------
# LOAD LABELS
# -----------------------------
test_df = pd.read_csv(r"D:\UNSW_NB15_testing-set.csv")
y_test = test_df["label"].values

# -----------------------------
# ENCODE LABELS (same as training)
# -----------------------------
le = LabelEncoder()
le.fit(test_df["label"].values)  # fit on test labels for consistency

y_test_enc = le.transform(y_test)
y_test_cat = to_categorical(y_test_enc, num_classes=model.output_shape[1])

# -----------------------------
# EVALUATE
# -----------------------------
loss, accuracy = model.evaluate(X_test, y_test_cat, verbose=1)

print(f"\nTest Accuracy: {accuracy * 100:.2f}%")
print(f"Test Loss: {loss:.4f}")
