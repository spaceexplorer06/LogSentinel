import numpy as np
import pandas as pd
from sklearn.preprocessing import LabelEncoder
from tensorflow.keras.models import Sequential
from tensorflow.keras.layers import Dense, Dropout, Input
from tensorflow.keras.utils import to_categorical
from tensorflow.keras.callbacks import EarlyStopping
from tensorflow.keras.models import load_model

X_train = np.load("X_unsw_encoded_train.npy")  # latent features (10-dim)
X_test  = np.load("X_unsw_encoded_test.npy")

latent_dim = X_train.shape[1]
print(f"Detected latent dimension: {latent_dim}")

train_df = pd.read_csv(r"D:\UNSW_NB15_training-set.csv")
test_df  = pd.read_csv(r"D:\UNSW_NB15_testing-set.csv")

y_train = train_df["label"].values
y_test  = test_df["label"].values

le = LabelEncoder()
y_train_enc = le.fit_transform(y_train)
y_test_enc  = le.transform(y_test)

num_classes = len(np.unique(y_train_enc))
y_train_cat = to_categorical(y_train_enc, num_classes)
y_test_cat  = to_categorical(y_test_enc, num_classes)

model = Sequential([
    Input(shape=(latent_dim,)),        # match the latent feature dim
    Dense(128, activation="relu"),
    Dropout(0.3),
    Dense(64, activation="relu"),
    Dropout(0.3),
    Dense(num_classes, activation="softmax")
])

model.compile(
    optimizer="adam",
    loss="categorical_crossentropy",
    metrics=["accuracy"]
)

early_stop = EarlyStopping(
    monitor="val_loss",
    patience=5,
    restore_best_weights=True
)

model.fit(
    X_train, y_train_cat,
    validation_split=0.2,
    epochs=40,
    batch_size=128,
    callbacks=[early_stop]
)


loss, acc = model.evaluate(X_test, y_test_cat)
print(f"Test Accuracy: {acc * 100:.2f}%")


model.save("unsw_classifier_adaptive.h5")
print("Saved as unsw_classifier_adaptive.h5")
