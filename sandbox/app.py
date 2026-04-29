from flask import Flask, request, jsonify
import predict
import numpy as np
import traceback

app = Flask(__name__)

# Preload models on startup
predict.load_ml_assets()

@app.route('/predict', methods=['POST'])
def predict_api():
    try:
        data = request.json
        if not data:
            return jsonify({"error": "No JSON payload provided"}), 400

        # Data must contain feature_vector of length 22
        feature_vector = data.get('features')
        
        if not feature_vector or len(feature_vector) != 22:
            return jsonify({"error": "feature_vector must be length 22", "received": len(feature_vector) if feature_vector else 0}), 400

        features_array = np.array([feature_vector], dtype=float)

        predict.load_ml_assets()
        
        if predict._MODEL is None or predict._SCALER is None:
            return jsonify({"ml_score_100": 0, "prediction": "Benign", "error": f"Model still None after load? model_path exists. _MODEL type: {type(predict._MODEL)}"}), 200

        # Scale
        scaled_feats = predict._SCALER.transform(features_array)
        
        # Predict Probabilities 
        probs = predict._MODEL.predict_proba(scaled_feats)[0]
        pred_label = predict._MODEL.predict(scaled_feats)[0]

        # Best guess: Class 0 is usually Benign.
        idx_benign = np.where(predict._MODEL.classes_ == 0)[0][0]
        benign_prob = probs[idx_benign]

        malicious_prob = 1.0 - benign_prob
        ml_score = int(malicious_prob * 100)

        label_map = {0: "Benign", 1: "Defacement", 2: "Phishing", 3: "Malware"}

        return jsonify({
            "ml_score_100": ml_score,
            "label": int(pred_label),
            "prediction": label_map.get(int(pred_label), "Unknown")
        })

    except Exception as e:
        traceback.print_exc()
        return jsonify({"error": str(e)}), 500

if __name__ == '__main__':
    # When deployed in Docker, gunicorn will wrap this.
    app.run(host='0.0.0.0', port=5001)
