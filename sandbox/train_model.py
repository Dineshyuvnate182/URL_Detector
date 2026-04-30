import numpy as np
from sklearn.linear_model import LogisticRegression
from sklearn.ensemble import RandomForestClassifier
from sklearn.model_selection import train_test_split
from sklearn.metrics import accuracy_score, confusion_matrix, classification_report
import joblib
import os

def train_and_evaluate(X, y, output_dir):
    print("Splitting dataset into 80/20 train/test...")
    X_train, X_test, y_train, y_test = train_test_split(X, y, test_size=0.2, random_state=42)

    print(f"Train size: {len(X_train)}  |  Test size: {len(X_test)}")
    target_names = ['Benign (0)', 'Defacement (1)', 'Phishing (2)', 'Malware (3)']

    # 1. Baseline: Logistic Regression
    print("\n--- Training Logistic Regression ---")
    log_reg = LogisticRegression(max_iter=1000)
    log_reg.fit(X_train, y_train)
    y_pred_lr = log_reg.predict(X_test)
    acc_lr = accuracy_score(y_test, y_pred_lr)
    
    print(f"Logistic Regression Accuracy: {acc_lr * 100:.2f}%")
    print("Classification Report:")
    print(classification_report(y_test, y_pred_lr, zero_division=0))

    # 2. Advanced: Random Forest
    print("\n--- Training Random Forest Classifier (Optimized) ---")
    rf_clf = RandomForestClassifier(
        n_estimators=100, 
        max_depth=15,          # Pruning to reduce size and prevent overfitting
        min_samples_leaf=5,    # Generalization improvement
        class_weight='balanced', # Handle unbalanced datasets
        random_state=42, 
        n_jobs=-1
    )
    rf_clf.fit(X_train, y_train)
    y_pred_rf = rf_clf.predict(X_test)
    acc_rf = accuracy_score(y_test, y_pred_rf)

    print(f"Random Forest Accuracy: {acc_rf * 100:.2f}%")
    print("Confusion Matrix:")
    print(confusion_matrix(y_test, y_pred_rf))
    print("Classification Report:")
    print(classification_report(y_test, y_pred_rf, zero_division=0))

    # Determine Best Model (Expect RF to win)
    if acc_rf > acc_lr:
        best_model = rf_clf
        print("\n [WINNER] Random Forest won! Saving to model.pkl...")
    else:
        best_model = log_reg
        print("\n [WINNER] Logistic Regression won! Saving to model.pkl...")

    joblib.dump(best_model, os.path.join(output_dir, 'model.pkl'))
    print("Training Complete! Artifacts stored in:", output_dir)

if __name__ == "__main__":
    print("Loading preprocessed arrays...")
    X = np.load('./model_files/X.npy')
    y = np.load('./model_files/y.npy')
    
    train_and_evaluate(X, y, './model_files')
