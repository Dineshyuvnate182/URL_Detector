import pandas as pd
import numpy as np
from sklearn.preprocessing import StandardScaler
from sklearn.model_selection import train_test_split
import joblib
import os

def load_and_preprocess_data(dataset_path: str, output_dir: str):
    """
    Loads dataset, drops unused features to match what the Sandbox can extract,
    scales data, and saves ready-to-train tensors.
    """
    print(f"Loading dataset from: {dataset_path}")
    df = pd.read_csv(dataset_path)

    print("Cleaning data...")
    # Drop completely unused metadata and string labels
    # We drop 'type' to prevent target leakage. 'label' is the target.
    columns_to_drop = ['url', 'domain', 'Date_inspection', 'type']
    df = df.drop(columns=[col for col in columns_to_drop if col in df.columns])

    # Subset the features to only what our Sandbox can realistically extract
    # This prevents the "84 zeroes" problem in Random Forest inference.
    FEATURES_USED = [
        'url_len', 'letters', 'digits', '@', '?', '-', '=', '.', '#', '%', '+', '$', '!', '*', ',', '//',
        'abnormal_url', 'https', 'having_ip_address', 'phish_has_redirect', 'web_password_fields', 'web_has_login'
    ]

    # Keep only the features we want, plus the target ('label')
    columns_to_keep = FEATURES_USED + ['label']
    df = df[[col for col in columns_to_keep if col in df.columns]]

    # Drop missing values
    print("Handling missing values...")
    df.dropna(subset=['label'], inplace=True) # Cannot impute target easily
    df.fillna(df.median(numeric_only=True), inplace=True) # Median imputation for remaining features

    # Separate X and y
    y = df['label'].values
    X = df.drop(columns=['label'])

    print(f"Data shape after cleaning: X={X.shape}, y={y.shape}")

    # Standard Scaling
    print("Scaling features...")
    scaler = StandardScaler()
    X_scaled = scaler.fit_transform(X)

    # Save the scaler for inference in the Sandbox
    os.makedirs(output_dir, exist_ok=True)
    scaler_path = os.path.join(output_dir, 'scaler.pkl')
    joblib.dump(scaler, scaler_path)
    print(f"Scaler saved to {scaler_path}")

    # Save processed features for training script
    np.save(os.path.join(output_dir, 'X.npy'), X_scaled)
    np.save(os.path.join(output_dir, 'y.npy'), y)
    print("Preprocessed arrays saved: X.npy, y.npy")

    # Save the feature names so predict.py knows exactly what order to use
    joblib.dump(X.columns.tolist(), os.path.join(output_dir, 'feature_names.pkl'))
    print(f"Feature Names saved! ({len(X.columns)} features)")

if __name__ == "__main__":
    # Assumes run from sandbox folder with dataset in root folder
    load_and_preprocess_data('../dataset_with_all_features v2.csv', './model_files')
