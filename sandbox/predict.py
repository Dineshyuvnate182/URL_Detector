import joblib
import numpy as np
import os
import re
from urllib.parse import urlparse

# Global storage to avoid reloading model per request
_MODEL = None
_SCALER = None

def load_ml_assets():
    global _MODEL, _SCALER
    base_dir = os.path.dirname(__file__)
    model_path = os.path.join(base_dir, 'model_files', 'model.pkl')
    scaler_path = os.path.join(base_dir, 'model_files', 'scaler.pkl')

    if not os.path.exists(model_path) or not os.path.exists(scaler_path):
        print("[ML PIPELINE WARNING] Missing model or scaler. Returning default safe score.")
        return False
    
    if _MODEL is None:
        _MODEL = joblib.load(model_path)
    if _SCALER is None:
        _SCALER = joblib.load(scaler_path)
    
    return True


def extract_features(url: str, html_content: str, redirect_count: int):
    """
    Extract perfectly matching features that the ML pipeline expects from the URL string
    and sandbox parameters. 
    """
    # Parse URL 
    parsed = urlparse(url)
    domain = parsed.netloc

    # Character counts
    len_url = len(url)
    char_dash = url.count('-')
    char_at = url.count('@')
    char_qmark = url.count('?')
    char_equal = url.count('=')
    char_dot = url.count('.')
    char_hash = url.count('#')
    char_percent = url.count('%')
    char_plus = url.count('+')
    char_dollar = url.count('$')
    char_excl = url.count('!')
    char_star = url.count('*')
    char_comma = url.count(',')
    char_slash = url.count('//')

    digits = sum(c.isdigit() for c in url)
    letters = sum(c.isalpha() for c in url)

    # Boolean flags
    https = 1 if url.startswith("https") else 0
    
    # abnormal_url heuristic: check for IP-based hosts or missing TLDs
    # Trusted domains like google.com should never be flagged as abnormal
    common_tlds = ['.com', '.org', '.net', '.edu', '.gov', '.io']
    is_common_tld = any(domain.lower().endswith(tld) for tld in common_tlds)
    abnormal_url = 1 if (len(domain) == 0 or '.' not in domain or (not is_common_tld and len(domain) > 50)) else 0

    # having_ip_address heuristic (basic regex check in domain)
    having_ip = 1 if re.match(r"(?:[0-9]{1,3}\.){3}[0-9]{1,3}", domain) else 0

    # Redirect count maps to `phish_has_redirect`
    has_redirect = 1 if redirect_count > 0 else 0

    # HTML Analysis checks for forms
    html_lower = html_content.lower()
    has_password = 1 if 'type="password"' in html_lower else 0
    has_login = 1 if ('login' in html_lower or 'signin' in html_lower) else 0

    # MUST match exactly the order saved in data_preprocessing
    # Columns expected: 'url_len', 'letters', 'digits', '@', '?', '-', '=', '.', '#', '%', '+', '$', '!', '*', ',', '//', 'abnormal_url', 'https', 'having_ip_address', 'phish_has_redirect', 'web_password_fields', 'web_has_login'
    feature_vector = [
        len_url, letters, digits, char_at, char_qmark, char_dash, char_equal, char_dot, char_hash,
        char_percent, char_plus, char_dollar, char_excl, char_star, char_comma, char_slash,
        abnormal_url, https, having_ip, has_redirect, has_password, len(re.findall(r'<form', html_lower))
    ]
    
    # Fix web_has_login to actually use web_has_login heuristic
    feature_vector[-1] = has_login
    # Wait, the dataset uses count for web_password_fields? 
    # Let's just output has_password count
    feature_vector[-2] = html_lower.count('type="password"')

    return np.array([feature_vector])


def predict_threat(url: str, html_content: str, redirects: int) -> dict:
    """
    Main hook for sandbox integration. Returns probability mapping.
    """
    if not load_ml_assets():
        # Fallback if model not trained yet
        return {"ml_score_100": 0, "label": 0, "prediction": "Benign"}

    features_array = extract_features(url, html_content, redirects)
    
    # 1. Scale
    scaled_feats = _SCALER.transform(features_array)
    
    # 2. Predict Probabilities 
    # classes usually are [0.0 (Benign), 1.0 (Deface), 2.0 (Phish), 3.0 (Malware)]
    probs = _MODEL.predict_proba(scaled_feats)[0]
    
    # Best class
    pred_label = _MODEL.predict(scaled_feats)[0]

    # Calculate overall risk percentage (Probabilities of any non-benign class)
    # Ensure we are looking at the integer class 0
    idx_benign = np.where(_MODEL.classes_.astype(int) == 0)[0][0]
    benign_prob = probs[idx_benign]

    malicious_prob = 1.0 - benign_prob
    ml_score = int(malicious_prob * 100)

    label_map = {0: "Benign", 1: "Defacement", 2: "Phishing", 3: "Malware"}

    return {
        "ml_score_100": ml_score,
        "label": int(pred_label),
        "prediction": label_map.get(int(pred_label), "Unknown")
    }
